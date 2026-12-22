package scan

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/queue"
)

// TestFeedbackCommentCaps: the PR comment list is read one comment at a time under jsonstream's per-value caps. A
// comment over the cap before Berite's own fails the feedback (nothing posted twice); once Berite's own comment is
// found, the rest of the page, even past the 16 MiB read cap, no longer matters and the comment is edited.
func TestFeedbackCommentCaps(t *testing.T) {
	for _, c := range []struct {
		name     string
		comments func() []fcomment
		edits    int
		err      string
	}{
		{"own comment, then a page over 16 MiB", func() []fcomment {
			return []fcomment{{1, summaryMarker + " old", forgeUser}, {2, strings.Repeat("x", 17<<20), "mallory"}}
		}, 1, ""},
		{"a comment over the cap, then the own one", func() []fcomment {
			return []fcomment{{1, strings.Repeat("x", 1<<20+1), "mallory"}, {2, summaryMarker + " old", forgeUser}}
		}, 0, "over 1 MiB"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, ctx, owner := gitDBService(t)
			project, token := owner+"/app", "fake-"+randHex(16)
			f := fakeForge(t, "github", token, project, 5)
			h := s.host("github")
			h.API, h.Token = f.URL, token
			var repoID, id int64
			if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, "https://github.com/"+project).Scan(&repoID); err != nil {
				t.Fatal(err)
			}
			sha := randHex(20)
			if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, $4, $4, 5, 'done')
				RETURNING id`, "https://github.com/"+project, scanners, repoID, sha).Scan(&id); err != nil {
				t.Fatal(err)
			}
			f.comments = c.comments()
			err := s.postFeedback(ctx, id, false)
			f.mu.Lock()
			defer f.mu.Unlock()
			// over the cap: no retry either, since every retry reads the same comment
			if (c.err == "") != (err == nil) || err != nil && (!strings.Contains(err.Error(), c.err) || !errors.Is(err, queue.ErrNoRetry)) ||
				f.edits != c.edits || f.creates != 0 || len(f.statuses) != 1 {
				t.Errorf("err %v, %d edited, %d created, %d statuses", err, f.edits, f.creates, len(f.statuses))
			}
		})
	}
}

// TestFeedbackRetry: a feedback that fails on the network is queued for the queue's retries, and that job posts it; a
// token the forge rejects queues nothing (a retry gets the same 401).
func TestFeedbackRetry(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	project, token := owner+"/app", "fake-"+randHex(16)
	f := fakeForge(t, "github", token, project, 5)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	h := s.host("github")
	h.API, h.Token = down.URL, token
	var repoID, id int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, "https://github.com/"+project).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	sha := randHex(20)
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, $4, $4, 5, 'done')
		RETURNING id`, "https://github.com/"+project, scanners, repoID, sha).Scan(&id); err != nil {
		t.Fatal(err)
	}
	jobs := func() [][]byte {
		rows, _ := s.Pool.Query(ctx, `DELETE FROM job WHERE kind = $1 AND payload->>'scan_id' = $2 RETURNING payload`, FeedbackJob, strconv.FormatInt(id, 10))
		payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal(err)
		}
		return payloads
	}
	s.feedback(ctx, id)
	tries := 0
	s.Pool.QueryRow(ctx, `SELECT max_attempts FROM job WHERE kind = $1 AND payload->>'scan_id' = $2`, FeedbackJob, strconv.FormatInt(id, 10)).Scan(&tries)
	if wait := 30 * (1<<(max(tries, 1)-1) - 1); wait < 3600 {
		t.Errorf("%d attempts end after %d s, before an hourly rate limit resets", tries, wait)
	}
	queued := jobs()
	if len(queued) != 1 {
		t.Fatalf("%d retries queued after a network failure, want 1", len(queued))
	}
	h.API = f.URL
	if err := s.RunFeedback(ctx, queued[0]); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	if len(f.statuses) != 1 || f.creates != 1 {
		t.Errorf("the retry posted %d statuses and %d comments, want 1 and 1", len(f.statuses), f.creates)
	}
	f.mu.Unlock()
	h.Token = "fake-" + randHex(16)
	s.feedback(ctx, id)
	n := len(jobs())
	f.mu.Lock()
	defer f.mu.Unlock()
	if n != 0 || f.bad == 0 {
		t.Errorf("a rejected token: %d retries queued (want 0), %d requests refused", n, f.bad)
	}
}

// TestFeedbackGitLabFork: a status on an MR inside the project names its branch; when GitLab refuses the status (a
// fork's commit), the comment is still posted and the error is final: a retry would get the same answer.
func TestFeedbackGitLabFork(t *testing.T) {
	for _, fork := range []bool{false, true} {
		s, ctx, owner := gitDBService(t)
		project, token := owner+"/app", "fake-"+randHex(16)
		f := fakeForge(t, "gitlab", token, project, 4)
		f.fork = fork
		h := s.host("gitlab")
		h.API, h.Token = f.URL+"/api/v4", token
		var repoID, id int64
		if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('gitlab', $1) RETURNING id`, "https://gitlab.test/"+project).Scan(&repoID); err != nil {
			t.Fatal(err)
		}
		sha := randHex(20)
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, $4, $4, 4, 'done')
			RETURNING id`, "https://gitlab.test/"+project, scanners, repoID, sha).Scan(&id); err != nil {
			t.Fatal(err)
		}
		err := s.postFeedback(ctx, id, false)
		f.mu.Lock()
		if fork && (!errors.Is(err, queue.ErrNoRetry) || len(f.statuses) != 0 || f.creates != 1) {
			t.Errorf("fork: err %v, statuses %v, %d comments; want a final error, no status, 1 comment", err, f.statuses, f.creates)
		}
		if !fork && (err != nil || len(f.statuses) != 1 || f.statuses[0]["ref"] != "feature" || f.creates != 1) {
			t.Errorf("same project: err %v, statuses %v, %d comments; want a status on branch feature and 1 comment", err, f.statuses, f.creates)
		}
		f.mu.Unlock()
	}
}
