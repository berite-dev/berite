package scan

import (
	"strings"
	"testing"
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
			if (c.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.err) || f.edits != c.edits || f.creates != 0 || len(f.statuses) != 1 {
				t.Errorf("err %v, %d edited, %d created, %d statuses", err, f.edits, f.creates, len(f.statuses))
			}
		})
	}
}
