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

// TestStartFeedback: a PR/MR scan sets its commit's status to pending (GitLab: running, on the MR's branch) as it starts,
// before its result. A failure to post it changes nothing else, and an older scan of the same commit leaves the newer
// one's status alone.
func TestStartFeedback(t *testing.T) {
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		t.Run(provider, func(t *testing.T) {
			s, ctx, owner := gitDBService(t)
			project := owner + "/app"
			repoURL := map[string]string{"github": "https://github.com/", "gitlab": "https://gitlab.test/", "gitea": "https://gitea.test/"}[provider] + project
			token := "fake-" + randHex(16)
			f := fakeForge(t, provider, token, project, 5)
			h := s.host(provider)
			h.API, h.Token = f.URL+map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider], token
			s.PublicURL = "https://berite.example"
			var repoID int64
			if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ($1, $2) RETURNING id`, provider, repoURL).Scan(&repoID); err != nil {
				t.Fatal(err)
			}
			scan := func(sha string) (id int64) {
				t.Helper()
				if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, pr) VALUES ($1, $2, $3, $4, 5) RETURNING id`,
					repoURL, scanners, repoID, sha).Scan(&id); err != nil {
					t.Fatal(err)
				}
				return id
			}
			run := func(id int64) { // no clone network: the scan fails at once, for good
				t.Helper()
				s.RunJob(ctx, []byte(`{"scan_id":`+strconv.FormatInt(id, 10)+`}`))
				var st string
				if s.Pool.QueryRow(ctx, `SELECT status || ':' || error FROM scan WHERE id = $1`, id).Scan(&st); st != "failed:git_network" {
					t.Fatalf("scan ended %q", st)
				}
			}
			pending, failed := "pending", "error"
			if provider == "gitlab" {
				pending, failed = "running", "failed"
			}

			sha := randHex(20)
			id := scan(sha)
			run(id)
			f.mu.Lock()
			if len(f.statuses) != 2 || f.creates != 1 || f.statuses[0]["state"] != pending || f.statuses[0]["description"] != "Berite is scanning this commit" ||
				f.statuses[0]["sha"] != sha || f.statuses[0]["target_url"] != "https://berite.example/app/#/scans/"+strconv.FormatInt(id, 10) ||
				(f.statuses[0]["ref"] == "feature") != (provider == "gitlab") || f.statuses[1]["state"] != failed || f.statuses[1]["sha"] != sha {
				t.Errorf("statuses %v, %d comments; want %s, then %s, and one comment", f.statuses, f.creates, pending, failed)
			}
			f.statuses = nil
			f.mu.Unlock()

			// two scans of one commit: only the newer one owns the status
			sha = randHex(20)
			older, newer := scan(sha), scan(sha)
			s.startFeedback(ctx, older)
			s.startFeedback(ctx, newer)
			f.mu.Lock()
			if len(f.statuses) != 1 || f.statuses[0]["target_url"] != "https://berite.example/app/#/scans/"+strconv.FormatInt(newer, 10) {
				t.Errorf("two scans of one commit: %v, want the newer scan's status only", f.statuses)
			}
			f.mu.Unlock()
			logs := captureLogs(t)
			s.startFeedback(ctx, newer) // its second attempt
			if l := logs.String(); strings.Contains(l, "not posted") {
				t.Errorf("a scan's second attempt logs %s", l)
			}

			// refused, unreachable, or a fork's MR: only logged, no retry queued
			h.Token = "fake-" + randHex(16)
			s.startFeedback(ctx, newer)
			h.Token, f.fork = token, true
			s.startFeedback(ctx, newer)
			f.Close()
			s.startFeedback(ctx, newer)
			var jobs int
			s.Pool.QueryRow(ctx, `SELECT count(*) FROM job WHERE kind = $1 AND payload->>'scan_id' = $2`, FeedbackJob, strconv.FormatInt(newer, 10)).Scan(&jobs)
			if n := strings.Count(logs.String(), "pending status not posted"); jobs != 0 || f.bad == 0 || n != 3 {
				t.Errorf("a pending status that can't be posted: %d retries queued, %d refused, logged %d times, want 0, some and 3", jobs, f.bad, n)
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
