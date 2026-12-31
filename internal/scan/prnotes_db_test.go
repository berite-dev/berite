package scan

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestFeedbackAIHints: BERITE_AI_PR_NOTES against fake forges and a fake model, as berite_worker. Off: no AI request
// at all. On: the status and the comment are posted as with it off, the triage of each top new finding is queued only
// then, and the comment is edited once the last answer is in, with one escaped hint per finding and the footer; no
// second status. A stored answer is reused without a call. Failed answers read "AI hint unavailable", the cap pauses
// the hints. Hints that arrive after a newer commit's scan are dropped.
func TestFeedbackAIHints(t *testing.T) {
	for _, provider := range []string{"github", "gitlab", "gitea"} {
		t.Run(provider, func(t *testing.T) {
			s, ctx, owner := gitDBService(t)
			project, base := owner+"/app", "https://github.com/"
			switch provider {
			case "gitlab":
				project, base = owner+"/sub/app", "https://gitlab.test/"
			case "gitea":
				base = "https://gitea.test/"
			}
			token := "fake-" + randHex(16)
			f := fakeForge(t, provider, token, project, 5)
			h := s.host(provider)
			h.API, h.Token = f.URL+map[string]string{"gitlab": "/api/v4", "gitea": "/api/v1"}[provider], token
			model := &fakeAI{}
			reason := `Only test data. See [x](https://evil.example/a) @alice #1 <b>!</b>` + "\u202e"
			valid := func(string) (int, string) {
				return 200, `{"verdict":"false_positive","reason":"` + strings.ReplaceAll(reason, `"`, `\"`) + `"}`
			}
			model.set(valid)
			srv := httptest.NewServer(model)
			t.Cleanup(srv.Close)
			s.AI = aiEnv(srv.URL+"/v1", "", "5s")
			calls := func() int {
				model.mu.Lock()
				defer model.mu.Unlock()
				return len(model.bodies)
			}

			ownerPool := s.Pool
			var repoID int64
			if err := ownerPool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ($1, $2) RETURNING id`, provider, base+project).Scan(&repoID); err != nil {
				t.Fatal(err)
			}
			// jobs ($1 = the PR's asset) are this test's AI jobs: other tests leave theirs in the shared table
			jobs := `FROM job WHERE kind = '` + AIJobKind + `' AND payload->>'id' IN (SELECT r.id::text FROM ai_result r
				JOIN finding f ON f.id = r.finding_id WHERE f.asset = $1)`
			t.Cleanup(func() {
				s.Pool = ownerPool
				ownerPool.Exec(context.Background(), `DELETE `+jobs, base+project+"#pr/5")
			})
			s.Pool = rolePool(t, ctx, "berite_worker")
			secret := up{key: randHex(8), kind: "secret", scanner: "gitleaks", ruleID: "aws-access-token", title: "AWS key", file: "config.py", line: 1, severity: "high"}
			dep := up{key: randHex(8), kind: "dependency", scanner: "grype", ruleID: "CVE-2021-23337", title: "Command injection in lodash",
				file: "package-lock.json", severity: "medium", purl: "pkg:npm/lodash@4.17.15"}
			// scan stores a done scan of a new commit of PR 5 with findings, as run does
			scan := func(findings ...up) int64 {
				t.Helper()
				sha := randHex(20)
				var id int64
				if err := ownerPool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, $4, $4, 5, 'done')
					RETURNING id`, base+project, scanners, repoID, sha).Scan(&id); err != nil {
					t.Fatal(err)
				}
				for _, u := range findings {
					u.key += "#pr/5"
					if _, err := ownerPool.Exec(ctx, upsertFinding, upArgs(u, base+project+"#pr/5", id)...); err != nil {
						t.Fatal(err)
					}
				}
				return id
			}
			// runAI runs the queued AI jobs as the AI worker would
			runAI := func() {
				t.Helper()
				rows, _ := ownerPool.Query(ctx, `DELETE `+jobs+` RETURNING payload`, base+project+"#pr/5")
				var payloads [][]byte
				for rows.Next() {
					var p []byte
					rows.Scan(&p)
					payloads = append(payloads, p)
				}
				rows.Close()
				for _, p := range payloads {
					if err := s.RunAI(ctx, p); err != nil {
						t.Fatal(err)
					}
				}
			}
			state := func() (statuses []string, comment string) {
				f.mu.Lock()
				defer f.mu.Unlock()
				for _, st := range f.statuses {
					statuses = append(statuses, st["state"]+":"+st["description"])
				}
				for _, c := range f.comments {
					if c.User == forgeUser {
						comment = c.Body
					}
				}
				return statuses, comment
			}

			// Off: the status and comment as always, no request to the model, nothing queued.
			s.feedback(ctx, scan(secret, dep))
			offSt, offBody := state()
			var queued int
			ownerPool.QueryRow(ctx, `SELECT count(*) `+jobs, base+project+"#pr/5").Scan(&queued)
			if calls() != 0 || queued != 0 || len(offSt) != 1 || strings.Contains(offBody, "AI") {
				t.Fatalf("notes off: %d AI calls, %d jobs, statuses %q, comment:\n%s", calls(), queued, offSt, offBody)
			}

			// On: the same status, the comment at once without hints, then edited when both answers are in.
			s.AI.PRNotes = true
			on := scan(secret, dep)
			s.feedback(ctx, on)
			st, body := state()
			ownerPool.QueryRow(ctx, `SELECT count(*) `+jobs, base+project+"#pr/5").Scan(&queued)
			if len(st) != 2 || st[1] != offSt[0] || queued != 2 || calls() != 0 || strings.Contains(body, "AI") {
				t.Fatalf("notes on, before the answers: statuses %q, %d jobs, %d calls, comment:\n%s", st, queued, calls(), body)
			}
			logged := -1 // nobody asked for the hints
			if ownerPool.QueryRow(ctx, `SELECT count(*) FROM audit WHERE action = 'ai.ask' AND thing LIKE '%' || $1`, base+project+"#pr/5").Scan(&logged); logged != 0 {
				t.Errorf("the hints have %d lines in the log, want none", logged)
			}
			runAI()
			st, body = state()
			hint := `AI (test\-model): likely a false positive. Only test data\. See x 1 \!`
			if len(st) != 2 || calls() != 2 || !strings.Contains(body, "| Severity | Kind | Finding | Where | AI hint |\n|---|---|---|---|---|\n") ||
				!strings.Contains(body, "| high | secret | `AWS key` | `config.py:1` | "+hint+" |\n") || strings.Count(body, hint) != 2 ||
				!strings.Contains(body, "\nAI hints are suggestions from test\\-model; they don't change the check.\n") {
				t.Fatalf("notes on, after the answers: statuses %q, %d calls, comment:\n%s", st, calls(), body)
			}
			for _, bad := range []string{"evil", "@alice", "<b>", "\u202e", "](", "#1"} {
				if strings.Contains(body, bad) {
					t.Errorf("comment has %q:\n%s", bad, body)
				}
			}

			// The same scan again: both answers stored, so no call and the hints are there at once.
			s.feedback(ctx, on)
			if _, again := state(); calls() != 2 || again != body {
				t.Errorf("stored answers: %d calls, comment:\n%s", calls(), again)
			}

			// A failed answer, then the cap.
			model.set(func(string) (int, string) { return 200, "not JSON" })
			s.feedback(ctx, scan(secret, dep))
			runAI()
			if _, body := state(); strings.Count(body, "| AI hint unavailable |") != 2 || !strings.Contains(body, "AI hints are suggestions from") {
				t.Errorf("invalid answers: comment:\n%s", body)
			}
			s.AI.MonthlyTokens = 1
			n := calls()
			s.feedback(ctx, scan(secret, dep))
			runAI()
			if _, body := state(); calls() != n || strings.Count(body, "| AI hint unavailable |") != 2 ||
				!strings.Contains(body, "AI hints are paused this month: the AI token cap is reached. They don't change the check.") {
				t.Errorf("cap reached: %d calls (want %d), comment:\n%s", calls(), n, body)
			}
			s.AI.MonthlyTokens = 1_000_000
			model.set(valid)

			// A newer commit with the same findings while the answers are still pending: it reuses the pending requests,
			// whose answers are for the older code, so it asks again and its comment gets its own answers.
			s.feedback(ctx, scan(secret, dep))
			s.feedback(ctx, scan(secret, dep))
			n = calls()
			runAI() // the older code's answers
			ownerPool.QueryRow(ctx, `SELECT count(*) `+jobs, base+project+"#pr/5").Scan(&queued)
			runAI()
			if _, body := state(); queued != 2 || calls() != n+4 || strings.Count(body, hint) != 2 {
				t.Errorf("newer commit while pending: %d jobs asked again, %d calls (want %d), comment:\n%s", queued, calls(), n+4, body)
			}

			// Late hints: a newer commit's scan posts its comment before the older scan's answers come in.
			s.feedback(ctx, scan(secret, dep))
			newer := scan()
			s.feedback(ctx, newer)
			st, before := state()
			f.mu.Lock()
			edits := f.edits
			f.mu.Unlock()
			n = calls()
			runAI()
			f.mu.Lock()
			late := f.edits
			f.mu.Unlock()
			if _, after := state(); calls() != n+2 || late != edits || after != before || strings.Contains(after, "AI") {
				t.Errorf("late hints: %d calls (want %d), %d edits (want %d), comment:\n%s", calls(), n+2, late, edits, after)
			}
			var stored int
			ownerPool.QueryRow(ctx, `SELECT count(*) FROM ai_result r JOIN finding f ON f.id = r.finding_id WHERE f.asset = $1 AND r.status = 'done'`,
				base+project+"#pr/5").Scan(&stored)
			if all, _ := state(); stored == 0 || len(all) != len(st) {
				t.Errorf("late hints: %d answers stored, statuses %q then %q", stored, st, all)
			}
			nEdits := func() int {
				f.mu.Lock()
				defer f.mu.Unlock()
				return f.edits
			}

			// A worker died during one request: the other answer waits for it, the sweep fails it and edits the comment.
			s.feedback(ctx, scan(secret, dep))
			rows, _ := ownerPool.Query(ctx, `DELETE `+jobs+` RETURNING payload`, base+project+"#pr/5")
			var payloads [][]byte
			for rows.Next() {
				var p []byte
				rows.Scan(&p)
				payloads = append(payloads, p)
			}
			rows.Close()
			e := nEdits()
			if len(payloads) != 2 {
				t.Fatalf("swept request: %d jobs, want 2", len(payloads))
			}
			if err := s.RunAI(ctx, payloads[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := s.FailStaleAI(ctx); err != nil {
				t.Fatal(err)
			}
			if _, body := state(); nEdits() != e+1 || strings.Count(body, hint) != 1 || strings.Count(body, "| AI hint unavailable |") != 1 {
				t.Errorf("swept request: %d edits (want %d), comment:\n%s", nEdits(), e+1, body)
			}

			// The PR/MR is merged or closed (its findings fixed) before the answers come in: its comment stays.
			s.feedback(ctx, scan(secret, dep))
			_, before = state()
			e = nEdits()
			if _, err := ownerPool.Exec(ctx, `UPDATE finding SET status = 'fixed', fixed_at = now() WHERE asset = $1`, base+project+"#pr/5"); err != nil {
				t.Fatal(err)
			}
			runAI()
			if _, after := state(); nEdits() != e || after != before {
				t.Errorf("closed PR/MR: %d edits (want %d), comment:\n%s", nEdits(), e, after)
			}
		})
	}
}

// TestAISnippetSecret: a repository or PR/MR scan keeps no files, so a code finding's prompt can only carry its stored
// snippet. When the asset has a secret, here in another file and later seen by a newer scan, the snippet can repeat
// the secret's value without the key a masking rule needs, so no code is sent.
func TestAISnippetSecret(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	model := &fakeAI{}
	model.set(func(string) (int, string) { return 200, `{"verdict":"unsure","reason":"x"}` })
	srv := httptest.NewServer(model)
	t.Cleanup(srv.Close)
	s.AI = aiEnv(srv.URL+"/v1", "", "5s")
	pw := "Zq" + randHex(9)
	repoURL := "https://gitea.test/" + owner + "/app"
	asset := repoURL + "#pr/3"
	var repoID, scanID int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('gitea', $1) RETURNING id`, repoURL).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, 'x', 'x', 3, 'done') RETURNING id`,
		repoURL, scanners, repoID).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Pool.Exec(context.Background(), `DELETE FROM job WHERE kind = $1 AND payload->>'id' IN (SELECT r.id::text FROM ai_result r JOIN finding f ON f.id = r.finding_id WHERE f.asset = $2)`, AIJobKind, asset)
	})
	add := func(u up) {
		if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset, scanID)...); err != nil {
			t.Fatal(err)
		}
	}
	sast := newSAST(sastReport{ruleID: "B602", cwe: []string{"CWE-78"}}, `    return subprocess.call("deploy " + cmd + " --db-pass " + "`+pw+`", shell=True)`)
	add(up{key: "sast-" + randHex(4), kind: "sast", scanner: "bandit", ruleID: "B602", title: "shell", file: "app/views.py", line: 11, severity: "high", snippet: sast.snippet, cwe: []string{"CWE-78"}})
	var id int64
	if err := s.Pool.QueryRow(ctx, `SELECT id FROM finding WHERE asset = $1 AND kind = 'sast'`, asset).Scan(&id); err != nil {
		t.Fatal(err)
	}
	prompt := func() string {
		var rec aiRecord
		if _, err := s.requestAI(ctx, id, "triage", true, &rec); err != nil {
			t.Fatal(err)
		}
		if err := s.RunAI(ctx, []byte(`{"id":`+strconv.FormatInt(rec.ID, 10)+`}`)); err != nil {
			t.Fatal(err)
		}
		model.mu.Lock()
		defer model.mu.Unlock()
		return model.prompts[len(model.prompts)-1]
	}
	if p := prompt(); !strings.Contains(p, "subprocess.call") {
		t.Fatalf("no secret in the scan: the stored snippet was not sent: %q", p)
	}
	secret := up{key: "sec-" + randHex(4), kind: "secret", scanner: "gitleaks", ruleID: "generic-api-key", title: "generic-api-key", file: "app/settings.py", line: 15, severity: "high"}
	add(secret)
	if p := prompt(); strings.Contains(p, pw) || strings.Contains(p, "subprocess.call") {
		t.Errorf("a secret in the scan: the snippet still went to the model (value in it: %v)", strings.Contains(p, pw))
	}
	// A newer scan sees the secret again (its last scan moves on), the code finding keeps the older scan.
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, 'y', 'y', 3, 'done') RETURNING id`,
		repoURL, scanners, repoID).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	add(secret)
	if p := prompt(); strings.Contains(p, pw) || strings.Contains(p, "subprocess.call") {
		t.Errorf("a secret seen again by a newer scan: the older finding's snippet went to the model (value in it: %v)", strings.Contains(p, pw))
	}
}
