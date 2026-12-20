package scan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/berite-dev/berite/internal/ai"
)

// randText is n random characters from set, made at run time so no secret-looking string is committed.
func randText(set string, n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = set[int(b[i])%len(set)]
	}
	return string(b)
}

// fakeAI is an OpenAI-compatible endpoint that records every request and answers with reply.
type fakeAI struct {
	mu      sync.Mutex
	bodies  []string // raw request bodies
	prompts []string // their messages, decoded
	auth    []string
	reply   func(system string) (status int, content string)
	usage   string
}

func (f *fakeAI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var req struct{ Messages []struct{ Content string } }
	json.Unmarshal(b, &req)
	f.mu.Lock()
	f.bodies, f.auth = append(f.bodies, string(b)), append(f.auth, r.Header.Get("Authorization"))
	f.prompts = append(f.prompts, req.Messages[0].Content+"\n"+req.Messages[1].Content)
	reply, usage := f.reply, f.usage
	f.mu.Unlock()
	status, content := reply(req.Messages[0].Content)
	if status != 200 {
		http.Error(w, content, status)
		return
	}
	c, _ := json.Marshal(content)
	io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":`+string(c)+`}}]`+usage+`}`)
}

func (f *fakeAI) set(reply func(string) (int, string)) {
	f.mu.Lock()
	f.reply = reply
	f.mu.Unlock()
}

func aiEnv(base, key, timeout string) ai.Config {
	c, err := ai.ParseConfig(func(k string) string {
		return map[string]string{"BERITE_AI_BASE_URL": base, "BERITE_AI_MODEL": "test-model", "BERITE_AI_API_KEY": key,
			"BERITE_AI_PROXY": "off", "BERITE_AI_TIMEOUT": timeout}[k]
	})
	if err != nil {
		panic(err)
	}
	return c
}

// TestAIAssist drives the two routes and the worker job against a fake model: each action, the stored answer,
// asking again, the failures (invalid answer, wrong schema, timeout, endpoint down, cap), masking, the key staying
// out of logs, API and DB, the finding left as it was, 409 while off, and the sweep of requests a dead worker left.
func TestAIAssist(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, ctx := vexDB(t, root)
	s.Root = root
	asset := filepath.Join(root, "proj")
	aws := "AKIA" + randText("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16) // Gitleaks' aws-access-token shape
	own := randText("ab", 14)                                        // below every entropy floor: only the finding knows it
	key := randText("abcdefghijklmnopqrstuvwxyz0123456789", 32)
	login := randText("abcdefgh", 12)                                 // a credential rule's literal: no other rule knows it
	pin, salt := randText("0123456789", 6), randText("abcdefgh-", 14) // .env values under keys that don't look secret
	aws2 := "AKIA" + randText("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
	cert := []string{randText("ab", 14), randText("ab", 14), randText("ab", 14)} // a quoted .env value over 3 lines
	files := map[string]string{
		".env.production": "APP=web\nCERT=\"" + cert[0] + "\n" + cert[1] + "\n" + cert[2] + "\"\n# was " + cert[1] + "\nDEBUG=1\n",
		"app/run.py": "import subprocess\nAWS_ID = \"" + aws + "\"\n\n\ndef run(request):\n    name = request.args.get('name')\n" +
			"    subprocess.call('echo ' + name, shell=True)\n",
		"config.py":    "DEBUG = False\n# db\npassword = \"" + own + "\"\n\n\n# the old one was " + own + "\n",
		"app/login.py": "import logging\n\nDEFAULT_LOGIN = \"" + login + "\"\n\n\nlogging.info(\"default login is " + login + "\")\n",
		".env":         "ADMIN_PIN=" + pin + "\nSIGNING_SALT=" + salt + "\nAWS_ACCESS_KEY_ID=" + aws2 + "\n# ADMIN_PIN=" + pin + "\n",
		"main.tf":      "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
	}
	for name, body := range files {
		p := filepath.Join(asset, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var scanID int64
	if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'test', 'done') RETURNING id`, asset).Scan(&scanID); err != nil {
		t.Fatal(err)
	}
	insert := func(kind, rule, title, fileLine, purl string) (id int64) {
		t.Helper()
		file, line, _ := strings.Cut(fileLine, ":")
		if err := s.Pool.QueryRow(ctx, `INSERT INTO finding (key, asset, kind, scanner, rule_id, title, file, line, purl, severity, last_seen_scan_id, fixed_in)
			VALUES ($1, $2, $3, 'test', $4, $5, $6, NULLIF($7, '')::int, NULLIF($8, ''), 'high', $9, $10) RETURNING id`,
			asset+kind+fileLine, asset, kind, rule, title, file, line, purl, scanID, []string{"2.20.0"}).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ids := map[string]int64{}
	for _, f := range []struct{ kind, rule, title, file, purl string }{
		{"sast", "B602", "subprocess call with shell=True identified, security issue.", "app/run.py:7", ""},
		{"secret", "generic-api-key", "generic-api-key", "config.py:3", ""},
		{"iac", "AVD-AWS-0092", "S3 Access Block: public ACL", "main.tf:2", ""},
		{"dependency", "CVE-2018-18074", "Insufficiently Protected Credentials in Requests", "requirements.txt", "pkg:pypi/requests@2.19.0"},
	} {
		ids[f.kind] = insert(f.kind, f.rule, f.title, f.file, f.purl)
	}
	if _, err := s.Pool.Exec(ctx, `INSERT INTO finding_source (finding_id, scanner, rule_id, last_seen_scan_id) VALUES ($1, 'bandit', 'B602', $2)`,
		ids["sast"], scanID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Pool.Exec(context.Background(), `DELETE FROM job WHERE kind = $1 AND payload->>'id' IN (SELECT id::text FROM ai_result r
			JOIN finding f ON f.id = r.finding_id WHERE starts_with(f.asset, $2))`, AIJobKind, root)
	})
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	fake := &fakeAI{usage: `,"usage":{"prompt_tokens":100,"completion_tokens":20}`}
	text := func(string) (int, string) { return 200, "It is command injection." }
	verdict := func(system string) (int, string) {
		if strings.Contains(system, "Task: judge") {
			return 200, `{"verdict": "false_positive", "reason": "Only test data."}`
		}
		return text(system)
	}
	fake.set(verdict)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s.AI = aiEnv(srv.URL+"/v1", key, "")

	var api bytes.Buffer // every API body, for the key check
	ask := func(fid int64, action, query string) (int, aiRecord) {
		t.Helper()
		r := httptest.NewRequest("POST", "/v1/findings/x/ai/"+action+query, nil)
		r.SetPathValue("id", strconv.FormatInt(fid, 10))
		r.SetPathValue("action", action)
		w := httptest.NewRecorder()
		s.AIAsk(w, r)
		api.Write(w.Body.Bytes())
		var rec aiRecord
		json.Unmarshal(w.Body.Bytes(), &rec)
		return w.Code, rec
	}
	results := func(fid int64) []aiRecord {
		t.Helper()
		var out struct{ Results []aiRecord }
		w := call(t, s.AIResults, "/v1/findings/x/ai", "id", strconv.FormatInt(fid, 10))
		api.Write(w.Body.Bytes())
		json.Unmarshal(w.Body.Bytes(), &out)
		return out.Results
	}
	// run runs the queued job of rec as the AI worker would and returns the stored record
	run := func(rec aiRecord) aiRecord {
		t.Helper()
		var payload []byte
		var maxTries int
		if err := s.Pool.QueryRow(ctx, `DELETE FROM job WHERE kind = $1 AND payload->>'id' = $2 RETURNING payload, max_attempts`,
			AIJobKind, strconv.FormatInt(rec.ID, 10)).Scan(&payload, &maxTries); err != nil || maxTries != 1 {
			t.Fatalf("job of request %d: %v, max_attempts %d", rec.ID, err, maxTries)
		}
		if err := s.RunAI(ctx, payload); err != nil {
			t.Fatal(err)
		}
		for _, r := range results(rec.FindingID) {
			if r.ID == rec.ID {
				return r
			}
		}
		t.Fatalf("request %d not the latest of its action", rec.ID)
		return aiRecord{}
	}
	var before string
	s.Pool.QueryRow(ctx, `SELECT row_to_json(f)::text FROM finding f WHERE id = $1`, ids["secret"]).Scan(&before)

	t.Run("each action", func(t *testing.T) {
		for _, kind := range []string{"sast", "secret", "iac", "dependency"} {
			for _, action := range ai.Actions {
				code, rec := ask(ids[kind], action, "")
				if code != 202 || rec.Status != "pending" || rec.Model != "test-model" || rec.ScanID != scanID {
					t.Fatalf("%s %s: %d %+v", kind, action, code, rec)
				}
				if again, same := ask(ids[kind], action, "?again=1"); again != 202 || same.ID != rec.ID {
					t.Errorf("%s %s: a second ask while pending: %d, id %d, want the pending %d", kind, action, again, same.ID, rec.ID)
				}
				got := run(rec)
				if got.Status != "done" || got.Tokens == nil || *got.Tokens != 120 || got.DurationMS == nil || got.FinishedAt == nil || got.Output == nil {
					t.Fatalf("%s %s: %+v", kind, action, got)
				}
				if action == "triage" && (got.Triage == nil || *got.Triage != (ai.Triage{Verdict: "false_positive", Reason: "Only test data."})) {
					t.Errorf("%s triage: %+v", kind, got.Triage)
				}
			}
			if rs := results(ids[kind]); len(rs) != 3 || rs[0].Action != "explain" || rs[1].Action != "fix" || rs[2].Action != "triage" {
				t.Errorf("%s: GET results %+v", kind, rs)
			}
		}
		var sha string
		s.Pool.QueryRow(ctx, `SELECT prompt_sha256 FROM ai_result WHERE finding_id = $1 LIMIT 1`, ids["sast"]).Scan(&sha)
		if len(sha) != 64 {
			t.Errorf("prompt_sha256 %q", sha)
		}
	})

	t.Run("stored answer and again", func(t *testing.T) {
		code, rec := ask(ids["sast"], "explain", "")
		if code != 200 || rec.Status != "done" {
			t.Fatalf("stored answer: %d %+v", code, rec)
		}
		code, again := ask(ids["sast"], "explain", "?again=1")
		if code != 202 || again.ID == rec.ID {
			t.Fatalf("again: %d %+v", code, again)
		}
		run(again)
		if code, _ := ask(ids["sast"], "explain", "?again=yes"); code != 400 {
			t.Errorf("again=yes: %d", code)
		}
	})

	t.Run("prompt content and masking", func(t *testing.T) {
		fake.mu.Lock()
		bodies, prompts := strings.Join(fake.bodies, "\n"), strings.Join(fake.prompts, "\n")
		auth := fake.auth
		fake.mu.Unlock()
		for name, s := range map[string]string{"Gitleaks-shaped secret": aws, "secret finding's own value": own} {
			if strings.Contains(bodies, s) {
				t.Errorf("%s reached the model", name)
			}
		}
		for _, want := range []string{`AWS_ID = "[redacted]"`, `password = "[redacted]"`, `subprocess.call('echo ' + name, shell=True)`,
			">     7 |", "Location: main.tf line 2", "Package: pkg:pypi/requests@2.19.0", "Fixed in: 2.20.0", "Reported by: bandit B602"} {
			if !strings.Contains(prompts, want) {
				t.Errorf("no prompt has %q", want)
			}
		}
		if !strings.Contains(bodies, `"response_format":{"type":"json_object"}`) {
			t.Error("no triage request asks for a JSON object")
		}
		for _, a := range auth {
			if a != "Bearer "+key {
				t.Fatalf("Authorization %q", a)
			}
		}
	})

	// sent asks explain again for finding id, runs it and returns what the model got
	sent := func(t *testing.T, id int64) string {
		t.Helper()
		_, rec := ask(id, "explain", "?again=1")
		if got := run(rec); got.Status != "done" {
			t.Fatalf("finding %d: %+v", id, got)
		}
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return fake.bodies[len(fake.bodies)-1] + "\n" + fake.prompts[len(fake.prompts)-1]
	}
	t.Run("a masked value repeated without its key", func(t *testing.T) {
		if body := sent(t, ids["secret"]); strings.Contains(body, own) || !strings.Contains(body, "# the old one was [redacted]") {
			t.Errorf("the secret's value 3 lines below its finding reached the model:\n%s", body)
		}
		if body := sent(t, insert("sast", "B105", "hardcoded password", "app/login.py:3", "")); strings.Contains(body, login) ||
			!strings.Contains(body, `default login is [redacted]`) {
			t.Errorf("the credential literal 3 lines below its finding reached the model:\n%s", body)
		}
	})
	t.Run("a secret of the asset repeated in another file without its key", func(t *testing.T) {
		db := "import subprocess\n\n\ndef backup(name):\n    conn = connect(\"db\", \"app\", \"" + own + "\")\n" +
			"    subprocess.call(\"pg_dump \" + name, shell=True)\n"
		if err := os.WriteFile(filepath.Join(asset, "app/db.py"), []byte(db), 0o644); err != nil {
			t.Fatal(err)
		}
		if body := sent(t, insert("sast", "B602", "subprocess call", "app/db.py:6", "")); strings.Contains(body, own) ||
			!strings.Contains(body, `connect(\"db\", \"app\", \"[redacted]\")`) {
			t.Errorf("config.py's secret reached the model in db.py's code:\n%s", body)
		}
	})
	t.Run("dotenv values", func(t *testing.T) {
		body := sent(t, insert("secret", "aws-access-token", "aws-access-token", ".env:3", ""))
		for name, v := range map[string]string{"ADMIN_PIN": pin, "SIGNING_SALT": salt, "AWS_ACCESS_KEY_ID": aws2} {
			if strings.Contains(body, v) {
				t.Errorf("the value of %s reached the model", name)
			}
		}
		for _, want := range []string{"ADMIN_PIN=[redacted]", "SIGNING_SALT=[redacted]", "# ADMIN_PIN=[redacted]"} {
			if !strings.Contains(body, want) {
				t.Errorf("no %q in:\n%s", want, body)
			}
		}
	})
	t.Run("dotenv value over several lines", func(t *testing.T) {
		body := sent(t, insert("sast", "B602", "subprocess call", ".env.production:3", ""))
		for i, v := range cert {
			if strings.Contains(body, v) {
				t.Errorf("line %d of the CERT value reached the model", i+1)
			}
		}
		for _, want := range []string{"    2 | CERT=[redacted]", ">     3 | [redacted]\n", "    4 | [redacted]\"\n", "    5 | # was [redacted]\n",
			"    6 | DEBUG=[redacted]"} {
			if !strings.Contains(body, want) {
				t.Errorf("no %q in:\n%s", want, body)
			}
		}
	})
	t.Run("control characters in a triage reason", func(t *testing.T) {
		fake.set(func(string) (int, string) {
			return 200, `{"verdict": "unsure", "reason": "` + strings.Repeat(`\u0001`, 400) + `"}`
		})
		_, rec := ask(ids["iac"], "triage", "?again=1")
		got := run(rec) // GET must answer 200
		fake.set(verdict)
		if got.Status != "done" || got.Triage == nil || got.Triage.Verdict != "unsure" || len(got.Triage.Reason) != 400 ||
			strings.ContainsFunc(got.Triage.Reason, unicode.IsControl) {
			t.Errorf("%+v %+v", got, got.Triage)
		}
	})

	failed := func(t *testing.T, fid int64, action, class string) {
		t.Helper()
		_, rec := ask(fid, action, "?again=1")
		got := run(rec)
		if got.Status != "failed" || got.Error == nil || *got.Error != class || got.Message == nil || *got.Message == "" || got.Output != nil || got.Triage != nil {
			t.Errorf("%s: %+v, want failed %s", action, got, class)
		}
	}
	t.Run("invalid JSON", func(t *testing.T) {
		n := len(fake.bodies)
		fake.set(func(string) (int, string) { return 200, "The verdict is true_positive." })
		failed(t, ids["sast"], "triage", "invalid_answer")
		if len(fake.bodies) != n+1 {
			t.Errorf("%d calls, want 1: an invalid answer is not retried", len(fake.bodies)-n)
		}
	})
	t.Run("wrong schema", func(t *testing.T) {
		fake.set(func(string) (int, string) { return 200, `{"verdict": "probably", "why": "x"}` })
		failed(t, ids["sast"], "triage", "invalid_answer")
	})
	t.Run("endpoint error", func(t *testing.T) {
		fake.set(func(string) (int, string) { return 500, "boom " + key })
		failed(t, ids["iac"], "fix", ai.ErrEndpoint)
	})
	t.Run("timeout", func(t *testing.T) {
		fake.set(func(string) (int, string) { time.Sleep(1500 * time.Millisecond); return 200, "late" })
		s.AI = aiEnv(srv.URL+"/v1", key, "1s")
		failed(t, ids["iac"], "explain", ai.ErrTimeout)
		s.AI = aiEnv(srv.URL+"/v1", key, "")
		fake.set(verdict)
	})
	t.Run("endpoint down", func(t *testing.T) {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		ln.Close()
		s.AI = aiEnv("http://"+ln.Addr().String()+"/v1", key, "")
		failed(t, ids["iac"], "explain", ai.ErrUnreachable)
		s.AI = aiEnv(srv.URL+"/v1", key, "")
	})
	t.Run("cap reached", func(t *testing.T) {
		n := len(fake.bodies)
		s.AI.MonthlyTokens = 120 // this month's requests above used more
		failed(t, ids["dependency"], "explain", "cap_reached")
		s.AI.MonthlyTokens = 1_000_000
		if len(fake.bodies) != n {
			t.Error("the model was called over the cap")
		}
	})
	t.Run("timeouts count toward the cap", func(t *testing.T) {
		var used int64
		s.Pool.QueryRow(ctx, `SELECT coalesce(sum(prompt_tokens + completion_tokens), 0) FROM ai_result
			WHERE created_at >= date_trunc('month', now(), 'UTC')`).Scan(&used)
		fake.set(func(string) (int, string) { time.Sleep(1500 * time.Millisecond); return 200, "late" })
		s.AI = aiEnv(srv.URL+"/v1", key, "1s")
		s.AI.MonthlyTokens = used + 2*ai.MaxTokens // each timeout is charged its prompt/4 + MaxTokens
		n := len(fake.bodies)
		failed(t, ids["iac"], "explain", ai.ErrTimeout)
		failed(t, ids["iac"], "explain", ai.ErrTimeout)
		failed(t, ids["iac"], "explain", "cap_reached")
		s.AI = aiEnv(srv.URL+"/v1", key, "")
		fake.set(verdict)
		if len(fake.bodies) != n+2 {
			t.Errorf("%d calls, want 2 timeouts and then the cap", len(fake.bodies)-n)
		}
	})

	t.Run("finding unchanged", func(t *testing.T) {
		var after string
		s.Pool.QueryRow(ctx, `SELECT row_to_json(f)::text FROM finding f WHERE id = $1`, ids["secret"]).Scan(&after)
		if after != before || !strings.Contains(after, `"status":"open"`) {
			t.Errorf("finding changed by a false_positive verdict:\n%s\n%s", before, after)
		}
	})

	t.Run("key stays out", func(t *testing.T) {
		var rows string
		s.Pool.QueryRow(ctx, `SELECT coalesce(string_agg(row_to_json(r)::text, ''), '') FROM ai_result r
			JOIN finding f ON f.id = r.finding_id WHERE starts_with(f.asset, $1)`, root).Scan(&rows)
		if rows == "" || !strings.Contains(logs.String(), "ai: call failed") {
			t.Fatalf("nothing to check: %d DB bytes, logs %q", len(rows), logs.String())
		}
		for where, s := range map[string]string{"logs": logs.String(), "API": api.String(), "DB": rows} {
			if strings.Contains(s, key) {
				t.Errorf("the API key is in the %s", where)
			}
		}
	})

	t.Run("off", func(t *testing.T) {
		off := *s
		off.AI = ai.Config{}
		r := httptest.NewRequest("POST", "/v1/findings/x/ai/explain", nil)
		r.SetPathValue("id", strconv.FormatInt(ids["sast"], 10))
		r.SetPathValue("action", "explain")
		w := httptest.NewRecorder()
		off.AIAsk(w, r)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "BERITE_AI_BASE_URL") {
			t.Errorf("POST while off: %d %s", w.Code, w.Body)
		}
		if w := call(t, off.AIResults, "/v1/findings/x/ai", "id", strconv.FormatInt(ids["sast"], 10)); w.Body.String() != `{"results":[]}`+"\n" {
			t.Errorf("GET while off: %s", w.Body)
		}
	})

	t.Run("bad requests", func(t *testing.T) {
		for _, tc := range []struct {
			id, action string
			code       int
		}{{"0", "explain", 400}, {"x", "explain", 400}, {"9223372036854775807", "explain", 404}, {"1", "summarize", 404}} {
			r := httptest.NewRequest("POST", "/", nil)
			r.SetPathValue("id", tc.id)
			r.SetPathValue("action", tc.action)
			w := httptest.NewRecorder()
			s.AIAsk(w, r)
			if w.Code != tc.code {
				t.Errorf("POST %s/%s: %d %s, want %d", tc.id, tc.action, w.Code, w.Body, tc.code)
			}
		}
	})

	t.Run("sweep", func(t *testing.T) {
		var dead, live int64
		s.Pool.QueryRow(ctx, `INSERT INTO ai_result (finding_id, action, model, scan_id) VALUES ($1, 'explain', 'm', $2) RETURNING id`, ids["iac"], scanID).Scan(&dead)
		_, rec := ask(ids["iac"], "fix", "?again=1") // its job is queued: it stays pending
		live = rec.ID
		if _, err := s.FailStaleAI(ctx); err != nil {
			t.Fatal(err)
		}
		var st string
		s.Pool.QueryRow(ctx, `SELECT string_agg(status || ':' || coalesce(error, ''), ',' ORDER BY id) FROM ai_result WHERE id IN ($1, $2)`, dead, live).Scan(&st)
		if st != "failed:interrupted,pending:" {
			t.Errorf("after the sweep: %s", st)
		}
	})
}
