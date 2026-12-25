package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/migrations"
)

// TestTrivyIgnoreE2E: a commit that only adds an inline Trivy or tfsec ignore token to a misconfigured Terraform rule
// (a comment, words before it, a block comment, a string) makes the real Trivy drop the finding, and so does one past
// the walk's read cap; it must stay open, with an iac gap naming the file. Needs DATABASE_URL, BERITE_VULNDB_DIR (with
// the Trivy checks bundle) and Docker.
func TestTrivyIgnoreE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.OpengrepRules, _ = filepath.Abs("../../rules") // this tree's rules, not whichever the local image was built with
	tf := `resource "aws_security_group_rule" "r" {
  type              = "ingress"
  cidr_blocks       = ["0.0.0.0/0"]
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  security_group_id = "x"
  description       = "ssh"
}
`
	const id = "aws-ec2-no-public-ingress-sgr"
	pad := strings.Repeat("# padding\n", maxManifest/10+1)
	for _, c := range []struct{ name, before, after, example string }{
		{"plain", tf, "#tfsec:ignore:" + id + "\n" + tf, "tfsec:ignore:" + id},
		{"text", tf, "# reviewed by ops trivy:ignore:" + id + "\n" + tf, "trivy:ignore:" + id},
		{"block", tf, "/*\ntrivy:ignore:" + id + " */\n" + tf, "trivy:ignore:" + id},
		{"nbsp", tf, "# \u00a0trivy:ignore:" + id + "\n" + tf, "trivy:ignore:" + id}, // Trivy trims Unicode spaces too
		{"str", tf, strings.Replace(tf, `["0.0.0.0/0"]`, `["0.0.0.0/0", " trivy:ignore:`+id+` "]`, 1), "trivy:ignore:" + id},
		{"big", pad + tf, pad + "#tfsec:ignore:" + id + "\n" + tf, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo := filepath.Join(root, c.name)
			os.MkdirAll(repo, 0o700)
			write := func(body string) {
				if err := os.WriteFile(filepath.Join(repo, "main.tf"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			open := func() (n int) {
				s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding WHERE asset = $1 AND kind = 'iac' AND file = 'main.tf' AND status = 'open'", repo).Scan(&n)
				return n
			}
			write(c.before)
			sc := runScan(t, jobCtx(t), s, repo, false)
			before := open()
			if sc.Status != "done" || before == 0 {
				t.Fatalf("scan 1: %+v, %d open iac findings in main.tf", sc, before)
			}
			write(c.after)
			sc2 := runScan(t, jobCtx(t), s, repo, false)
			var gaps []coverageGap
			json.Unmarshal(sc2.CoverageGaps, &gaps)
			var gap *coverageGap
			for i, g := range gaps {
				if g.Check == "iac" {
					gap = &gaps[i]
				}
			}
			t.Logf("scan 2: by kind %s, fixed %d, %d open in main.tf (was %d), gaps %s", sc2.ByKind, *sc2.FixedFindings, open(), before, sc2.CoverageGaps)
			// str edits the flagged line itself: Opengrep reports that line anew (a new key) and Trivy, hidden by the
			// token, has no finding for it to join, so it opens next to the kept one
			wantOpen := before
			if c.name == "str" {
				wantOpen++
			}
			if sc2.Status != "done" || *sc2.FixedFindings != 0 || open() != wantOpen {
				t.Errorf("the ignore token fixed findings: %+v", sc2)
			}
			want := []string{c.example}
			if c.example == "" {
				want = []string{}
			}
			if gap == nil || gap.File != "main.tf" || gap.Count != len(want) || !slices.Equal(gap.Examples, want) {
				t.Errorf("iac gap %+v, want example %q", gap, want)
			}
		})
	}
}

// TestTrivyIgnoreReachE2E: a commit that only adds an inline Trivy ignore in one file makes the real Trivy drop another
// file's findings: above a Terraform module call the module's own, in a Helm helper the templates'. They stay open, with
// an iac gap at the file with the ignore; once the ignore is gone, a real fix closes them. Needs DATABASE_URL,
// BERITE_VULNDB_DIR and Docker.
func TestTrivyIgnoreReachE2E(t *testing.T) {
	root := t.TempDir()
	s, _ := e2eService(t, root)
	for _, c := range []struct {
		name, at, before, after, hit, fixed string // at: the file that gets the ignore; hit: the file with the findings; fixed: hit without them
		files                               map[string]string
	}{
		{"module", "main.tf", "module \"m\" {\n  source = \"./modules/m\"\n}\n", "# trivy:ignore:*\nmodule \"m\" {\n  source = \"./modules/m\"\n}\n",
			"modules/m/main.tf", "locals {\n  a = 1\n}\n", map[string]string{"modules/m/main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"x\"\n}\n"}},
		{"helm", "templates/_helpers.tpl", "{{- define \"c.note\" -}}\n# note\n{{- end }}\n", "{{- define \"c.note\" -}}\n# trivy:ignore:*\n{{- end }}\n",
			"templates/pod.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: p\n", map[string]string{"Chart.yaml": "apiVersion: v2\nname: c\nversion: 0.1.0\n",
				"templates/pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    {{- include \"c.note\" . | nindent 4 }}\n" +
					"    - name: a\n      image: nginx:1.27\n      securityContext:\n        privileged: true\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			repo := filepath.Join(root, c.name)
			writeFiles(t, repo, c.files)
			scan := func(file, body string) (sc scanRow, open int) {
				t.Helper()
				writeFiles(t, repo, map[string]string{file: body})
				if sc = runScan(t, jobCtx(t), s, repo, true); sc.Status != "done" {
					t.Fatalf("scan: %+v", sc)
				}
				return sc, trivyOpen(t, s, repo, c.hit)
			}
			_, before := scan(c.at, c.before)
			if before == 0 {
				t.Fatalf("no Trivy finding in %s", c.hit)
			}
			sc, open := scan(c.at, c.after)
			var gaps []coverageGap
			json.Unmarshal(sc.CoverageGaps, &gaps)
			if open != before || *sc.FixedFindings != 0 {
				t.Errorf("an ignore in %s: %d of %d findings of %s open, %d fixed", c.at, open, before, c.hit, *sc.FixedFindings)
			}
			if !slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.File == c.at && g.Check == "iac" && g.Reason == trivyReachReason }) {
				t.Errorf("gaps %+v, want one at %s", gaps, c.at)
			}
			writeFiles(t, repo, map[string]string{c.hit: c.fixed})
			if _, open := scan(c.at, c.before); open != 0 {
				t.Errorf("without the ignore, %d fixed findings of %s stay open", open, c.hit)
			}
		})
	}
}

// trivyOpen counts the open iac findings Trivy is a source of in file of asset.
func trivyOpen(t *testing.T, s *Service, asset, file string) (n int) {
	t.Helper()
	s.Pool.QueryRow(context.Background(), `SELECT count(*) FROM finding f WHERE asset = $1 AND file = $2 AND kind = 'iac'
		AND status = 'open' AND EXISTS (SELECT 1 FROM finding_source fs WHERE fs.finding_id = f.id AND fs.scanner = 'trivy')`, asset, file).Scan(&n)
	return n
}

// TestTrivyTopDirsE2E: Trivy checks top-level dev, proc and sys folders like any other, and its paths and
// resources (a CloudFormation one names its file) are the repo's. Needs DATABASE_URL, BERITE_VULNDB_DIR and Docker.
func TestTrivyTopDirsE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	repo := filepath.Join(root, "app")
	tf := "resource \"aws_security_group_rule\" \"r\" {\n  type = \"ingress\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n  from_port = 22\n  to_port = 22\n  protocol = \"tcp\"\n  security_group_id = \"x\"\n}\n"
	for n, b := range map[string]string{"prod/main.tf": tf, "dev/main.tf": tf, "sys/Dockerfile": "FROM alpine:3.20\nRUN apk add curl\n",
		"proc/pod.yaml":  "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n    image: nginx:1.27\n",
		"cfn/stack.yaml": "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"} {
		os.MkdirAll(filepath.Join(repo, filepath.Dir(n)), 0o700)
		os.WriteFile(filepath.Join(repo, n), []byte(b), 0o600)
	}
	if sc := runScan(t, jobCtx(t), s, repo, true); sc.Status != "done" {
		t.Fatalf("scan: %+v", sc)
	}
	for _, f := range []string{"prod/main.tf", "dev/main.tf", "sys/Dockerfile", "proc/pod.yaml", "cfn/stack.yaml"} {
		if trivyOpen(t, s, repo, f) == 0 {
			t.Errorf("%s: no Trivy finding", f)
		}
	}
	var res, got string
	s.Pool.QueryRow(ctx, `SELECT resource, key FROM finding WHERE asset = $1 AND file = 'cfn/stack.yaml' AND rule_id = 'AWS-0086'`, repo).Scan(&res, &got)
	if res != "cfn/stack.yaml:3-4" || got != s.fingerprint(key("iac", repo, "AWS-0086", "cfn/stack.yaml", res)) {
		t.Errorf("CloudFormation finding: resource %q, key %q", res, got)
	}
}

// TestTrivyUnreadE2E: a Dockerfile or Kubernetes manifest Trivy can't parse is left out of its results without an
// error; its open findings stay open, with an iac gap naming it, while a file Trivy read and passed is fixed. For a
// broken Terraform file, which only Trivy's log names, the findings of its whole folder stay open. Needs
// DATABASE_URL, BERITE_VULNDB_DIR and Docker.
func TestTrivyUnreadE2E(t *testing.T) {
	root := t.TempDir()
	s, _ := e2eService(t, root)
	repo := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(repo, "ok"), 0o700)
	docker, pod := "FROM alpine:3.20\nRUN apk add curl\n", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - name: c\n    image: nginx:1.27\n"
	// db/variables.tf has no finding, but main.tf's public database hangs on its default
	bucket, db, public := "resource \"aws_s3_bucket\" \"b\" {\n  bucket = \"b\"\n  acl    = \"public-read\"\n}\n", "resource \"aws_db_instance\" \"d\" {\n  identifier          = \"d\"\n  publicly_accessible = var.public\n}\n",
		"variable \"public\" {\n  type    = bool\n  default = true\n}\n"
	for _, d := range []string{"tf", "db", "gone"} {
		os.MkdirAll(filepath.Join(repo, d), 0o700)
	}
	write := func(files map[string]string) {
		for n, b := range files {
			if err := os.WriteFile(filepath.Join(repo, n), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(map[string]string{"Dockerfile": docker, "pod.yaml": pod, "ok/Dockerfile": docker, "tf/main.tf": bucket, "db/main.tf": db, "db/variables.tf": public, "gone/main.tf": bucket})
	if sc := runScan(t, jobCtx(t), s, repo, true); sc.Status != "done" {
		t.Fatalf("scan 1: %+v", sc)
	}
	before := map[string]int{}
	for _, f := range []string{"Dockerfile", "pod.yaml", "ok/Dockerfile", "tf/main.tf", "db/main.tf", "gone/main.tf"} {
		if before[f] = trivyOpen(t, s, repo, f); before[f] == 0 {
			t.Fatalf("scan 1: no Trivy finding in %s", f)
		}
	}
	// a typo in the first two, in tf/main.tf and in db/variables.tf; ok/Dockerfile and gone/main.tf are fixed for real
	write(map[string]string{"Dockerfile": docker + "RUNN x\n", "pod.yaml": pod + "  bad: [\n", "ok/Dockerfile": "FROM alpine:3.20\nUSER app\nHEALTHCHECK CMD true\n",
		"tf/main.tf": strings.TrimSuffix(bucket, "}\n"), "db/variables.tf": strings.TrimSuffix(public, "}\n"), "gone/main.tf": "locals {\n  a = 1\n}\n"})
	sc := runScan(t, jobCtx(t), s, repo, true)
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	var unread []string
	for _, g := range gaps {
		if g.Check == "iac" && (g.Reason == trivyUnreadReason || g.Reason == trivyTFReason) {
			unread = append(unread, g.File)
		}
	}
	t.Logf("scan 2: fixed %d, gaps %s", *sc.FixedFindings, sc.CoverageGaps)
	if sc.Status != "done" || !slices.Equal(unread, []string{"Dockerfile", "pod.yaml", "db/variables.tf", "tf/main.tf"}) {
		t.Errorf("scan 2: %s, unread gaps %q", sc.Status, unread)
	}
	for f, n := range before {
		if f == "ok/Dockerfile" || f == "gone/main.tf" {
			n = 0
		}
		if got := trivyOpen(t, s, repo, f); got != n {
			t.Errorf("%s: %d open Trivy findings, want %d", f, got, n)
		}
	}
}

// TestDASTOffTargetE2E runs the real ZAP and Nuclei against a target whose root redirects to another port of the
// same host, which is not on the allow-list: that port gets no request, and the target is still spidered. A target
// with a comma (Nuclei's list separator) is refused by the worker before any scanner runs. Needs DATABASE_URL,
// BERITE_VULNDB_DIR with dast/ from dbupdate, and Docker. Sends no request off this host.
func TestDASTOffTargetE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	network, gateway := dastNetwork(t, ctx)
	listen := func(h http.HandlerFunc) net.Listener {
		ln, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
		if err != nil {
			t.Fatal(err)
		}
		srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
		srv.Start()
		t.Cleanup(srv.Close)
		return ln
	}
	var offHits, targetHits atomic.Int64
	off := listen(func(w http.ResponseWriter, r *http.Request) {
		offHits.Add(1)
		t.Logf("off-target port got %s %s", r.Method, r.URL)
	})
	ln := listen(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if r.URL.Path == "/" {
			http.Redirect(w, r, "http://"+off.Addr().String()+"/redir", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><body><a href="/a">a</a></body></html>`)
	})
	target := "http://" + ln.Addr().String() + "/"
	comma := target + "x," + "http://" + off.Addr().String() + "/"
	t.Cleanup(func() {
		c := context.Background()
		s.Pool.Exec(c, "DELETE FROM finding WHERE asset = ANY($1)", []string{target, comma})
		s.Pool.Exec(c, "DELETE FROM scan WHERE path = ANY($1)", []string{target, comma})
	})
	var err error
	if s.DASTTargets, err = ParseTargets("http://" + ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	s.DASTNetwork, s.DASTRate, s.DASTMaxRequests = network, 150, 150*600
	s.Root = ""

	sc := runDASTScan(t, ctx, s, target)
	var zapFindings int
	s.Pool.QueryRow(ctx, "SELECT count(*) FROM finding f JOIN finding_source fs ON fs.finding_id = f.id WHERE f.asset = $1 AND fs.scanner = 'zap'", target).Scan(&zapFindings)
	t.Logf("scan %d: %s, target got %d requests, off-target port %d, %d findings from ZAP", sc.ID, sc.Status, targetHits.Load(), offHits.Load(), zapFindings)
	if sc.Status != "done" || offHits.Load() != 0 || targetHits.Load() < 2 || zapFindings == 0 {
		t.Errorf("redirect to another port: scan %s, off-target port got %d requests, target %d, ZAP findings %d (want done, 0, ≥ 2, > 0)",
			sc.Status, offHits.Load(), targetHits.Load(), zapFindings)
	}

	var sid int64
	s.Pool.QueryRow(ctx, "INSERT INTO scan (path, scanner, target) VALUES ($1, $2, $1) RETURNING id", comma, dastScanners).Scan(&sid)
	err = s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, sid))
	var st, class string
	s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", sid).Scan(&st, &class)
	if !errors.Is(err, queue.ErrNoRetry) || st != "failed" || class != "target_rejected" || offHits.Load() != 0 {
		t.Errorf("comma target: err %v, scan %s %s, off-target port got %d requests (want failed target_rejected, 0)", err, st, class, offHits.Load())
	}
}

// A PR/MR head whose IaC file carries an inline Trivy ignore can't pass the check: the status is error and the
// comment names the file. Without the gap the same scan is a success.
func TestPRStatusIaCGap(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	var repoID int64
	s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, "https://github.com/"+owner+"/app").Scan(&repoID)
	for _, tc := range []struct{ gaps, state string }{
		{`[{"file":"infra/main.tf","check":"iac","count":1,"examples":["trivy:ignore:*"],"reason":"` + trivyIgnoreReason + `"}]`, "error"},
		{`[]`, "success"},
	} {
		var id int64
		sha := randHex(20)
		if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status, coverage_gaps)
			VALUES ($1, $2, $3, $4, $4, 5, 'done', $5) RETURNING id`, "https://github.com/"+owner+"/app", scanners, repoID, sha, tc.gaps).Scan(&id); err != nil {
			t.Fatal(err)
		}
		state, desc, body, err := s.summary(ctx, id, "done", nil, sha, "")
		if err != nil || state != tc.state || strings.Contains(body, "main.tf") != (tc.state == "error") ||
			tc.state == "error" && !strings.Contains(desc, "Trivy may miss") {
			t.Errorf("gaps %s: state %s (%s), err %v\n%s", tc.gaps, state, desc, err, body)
		}
	}
}

// Folded gaps, from the scanners' lists to the posted status: a fold of files only Opengrep couldn't check leaves the
// status alone; one that stands for a gap of Trivy's makes it an error, and that file's open finding stays open.
func TestPRStatusFoldedIaCGaps(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	token, project := "fake-"+randHex(16), owner+"/app"
	f := fakeForge(t, "github", token, project, 5)
	h := s.host("github")
	h.API, h.Token = f.URL, token
	repo := "https://github.com/" + project
	asset := repo + "#pr/5"
	var repoID int64
	s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, repo).Scan(&repoID)
	var skipped []string
	for i := range 900 {
		skipped = append(skipped, fmt.Sprintf(`{"path": "/src/a%03d/%s", "reason": "exceeded_size_limit"}`, i, []string{"Dockerfile", "main.tf", "app.yaml"}[i%3]))
	}
	var og []coverageGap
	if err := parseOpengrep(strings.NewReader(`{"results": [], "errors": [], "paths": {"skipped": [`+strings.Join(skipped, ",")+`]}}`),
		func(sastReport) {}, func(g coverageGap) { og = append(og, g) }, nil); err != nil || len(og) != len(skipped) {
		t.Fatalf("%d Opengrep gaps, want %d: %v", len(og), len(skipped), err)
	}
	for _, tc := range []struct {
		name           string
		ignores        int // files with an inline Trivy ignore, z.tf the last
		state, finding string
	}{
		{"only Opengrep's", 0, "success", "fixed"},
		{"one of Trivy's", 1, "error", "open"},
		{"a fold of Trivy's own", 600, "error", "open"}, // trivyIgnoreGaps folds first, so no gap names z.tf
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i := range tc.ignores {
				name := strconv.Itoa(i) + ".tf"
				if i == tc.ignores-1 {
					name = "z.tf"
				}
				os.WriteFile(filepath.Join(dir, name), []byte("#trivy:ignore:aws-ec2-no-public-ingress-sgr\n"), 0o600)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			tv, err := trivyIgnoreGaps(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			scan := func() (id int64) {
				sha := randHex(20)
				if err := s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status) VALUES ($1, $2, $3, $4, $4, 5, 'running')
					RETURNING id`, repo, scanners, repoID, sha).Scan(&id); err != nil {
					t.Fatal(err)
				}
				return id
			}
			u := up{key: s.fingerprint(key("iac", asset, tc.name)), kind: "iac", scanner: "trivy", ruleID: "AWS-0107", title: "t", file: "z.tf", line: 1, severity: "low"}
			if _, err := s.Pool.Exec(ctx, upsertFinding, upArgs(u, asset, scan())...); err != nil {
				t.Fatal(err)
			}
			id := scan()
			var blind []string // as the scan does: the files of Trivy's gaps
			for _, g := range tv {
				blind = append(blind, g.File)
			}
			if err := s.keepOpen(ctx, id, asset, map[string][]string{"trivy": blind}); err != nil {
				t.Fatal(err)
			}
			if err := s.finish(ctx, id, asset, 0, nil, slices.Concat(og, tv)); err != nil {
				t.Fatal(err)
			}
			if err := s.postFeedback(ctx, id, false); err != nil {
				t.Fatal(err)
			}
			var stored []coverageGap
			var finding string
			if err := s.Pool.QueryRow(ctx, `SELECT coverage_gaps, (SELECT status FROM finding WHERE key = $2) FROM scan WHERE id = $1`, id, u.key).Scan(&stored, &finding); err != nil {
				t.Fatal(err)
			}
			total, folds := 0, []string{}
			for _, g := range stored {
				total += g.Count
				if g.File == "." {
					folds = append(folds, fmt.Sprintf("%q %s", g.Ecosystem, g.Reason))
				}
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			st := f.statuses[len(f.statuses)-1]
			if b, _ := json.Marshal(stored); st["state"] != tc.state || finding != tc.finding || len(folds) == 0 || total != len(og)+tc.ignores || len(b) > maxGapsJSON {
				t.Errorf("status %s (%s), want %s; finding %s, want %s; %d bytes, count %d, folds %q",
					st["state"], st["description"], tc.state, finding, tc.finding, len(b), total, folds)
			}
			// Trivy's fold counts its own gaps alone, so the comment's number is right
			if one := `"" ` + fmt.Sprintf(moreGapsReason, 1); tc.ignores == 1 && !slices.Contains(folds, one) {
				t.Errorf("folds %q, want %q", folds, one)
			}
		})
	}
}

// finish stores at most about maxGapsJSON of gaps, whatever the scan found; the migration trims rows stored before.
func TestFinishCapsGaps(t *testing.T) {
	root := t.TempDir()
	s, ctx := dbService(t, root)
	var gaps []coverageGap
	for i := range 20000 {
		gaps = append(gaps, coverageGap{File: strconv.Itoa(i) + ".js", Check: "code", Ecosystem: "JavaScript", Count: 1, Examples: []string{}, Reason: "could not be parsed"})
	}
	gaps = append(gaps, coverageGap{File: ".", Check: "code", Ecosystem: "Python", Examples: []string{}, Reason: "Bandit's report was over 64 MB"})
	var id int64
	s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, status) VALUES ($1, 'gitleaks', 'running') RETURNING id`, root+"/big").Scan(&id)
	if err := s.finish(ctx, id, root+"/big", 0, nil, gaps); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		var stored []coverageGap
		if err := s.Pool.QueryRow(ctx, `SELECT coverage_gaps FROM scan WHERE id = $1`, id).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(stored)
		n := 0
		for _, g := range stored {
			n += g.Count
		}
		if len(b) > maxGapsJSON || n != 20000 || !slices.ContainsFunc(stored, func(g coverageGap) bool { return g.Ecosystem == "Python" }) {
			t.Errorf("%s: %d bytes, %d gaps, count %d", what, len(b), len(stored), n)
		}
	}
	check("finish")
	big, _ := json.Marshal(gaps)
	s.Pool.Exec(ctx, `UPDATE scan SET coverage_gaps = $2 WHERE id = $1`, id, big)
	sql, err := fs.ReadFile(migrations.FS, "0022_coverage_gaps_cap.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool.Exec(ctx, string(sql)); err != nil {
		t.Fatal(err)
	}
	check("migration")
}

// FailStale ends a PR/MR scan whose last attempt died and posts its error status, so the check doesn't stay pending.
func TestFailStaleFeedback(t *testing.T) {
	s, ctx, owner := gitDBService(t)
	token, project := "fake-"+randHex(16), owner+"/app"
	f := fakeForge(t, "github", token, project, 5)
	h := s.host("github")
	h.API, h.Token = f.URL, token
	var repoID, id int64
	s.Pool.QueryRow(ctx, `INSERT INTO repo (provider, url) VALUES ('github', $1) RETURNING id`, "https://github.com/"+project).Scan(&repoID)
	sha := randHex(20)
	s.Pool.QueryRow(ctx, `INSERT INTO scan (path, scanner, repo_id, ref, commit_sha, pr, status, started_at) VALUES ($1, $2, $3, $4, $4, 5, 'running', now())
		RETURNING id`, "https://github.com/"+project, scanners, repoID, sha).Scan(&id)
	s.Pool.Exec(ctx, `INSERT INTO job (kind, payload, attempts, max_attempts, locked_until) VALUES ($1, $2, 3, 3, now() - interval '1 second')`,
		JobKind, fmt.Sprintf(`{"scan_id": %d}`, id))
	if _, err := s.FailStale(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.statuses) != 1 || f.statuses[0]["state"] != "error" || f.creates+f.edits != 1 {
		t.Errorf("provider got statuses %v and %d comments, want one error status and one comment", f.statuses, f.creates+f.edits)
	}
}

// A cloud run that started counts for BERITE_CLOUD_MIN_INTERVAL even if it was canceled or failed: it already
// reached the account.
func TestCloudIntervalStartedRuns(t *testing.T) {
	s, ctx := cloudDBService(t)
	var err error
	if s.Clouds, err = ParseClouds(func(k string) string {
		return map[string]string{"BERITE_AWS_ACCESS_KEY_ID": "a", "BERITE_AWS_SECRET_ACCESS_KEY": "b"}[k]
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReportClouds(ctx); err != nil {
		t.Fatal(err)
	}
	s.CloudMinInterval = time.Hour
	for _, end := range []string{"canceled", "failed"} {
		_, id := create(t, s, `{"cloud": "aws"}`)
		s.Pool.Exec(ctx, `UPDATE scan SET status = $2, started_at = now() - interval '30 seconds', finished_at = now() WHERE id = $1`, id, end)
		if c, _ := create(t, s, `{"cloud": "aws"}`); c != http.StatusTooManyRequests {
			t.Errorf("after a %s run that started: %d, want 429", end, c)
		}
		s.Pool.Exec(ctx, `UPDATE scan SET started_at = NULL WHERE id = $1`, id) // never started: no wait
		if c, nid := create(t, s, `{"cloud": "aws"}`); c != http.StatusAccepted {
			t.Errorf("after a %s run that never started: %d, want 202", end, c)
		} else {
			s.Pool.Exec(ctx, `UPDATE scan SET status = 'canceled', finished_at = now() WHERE id = $1`, nid)
		}
	}
}
