package scan

import (
	tarpkg "archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
)

// TestImageSecretsE2E: an image with a fake AWS key in a layer file, a fake GitHub token in ENV (so in the history
// too), a private key added in one layer and deleted in the next, and USER root. The scan reports each secret once
// without its value: at its path and layer, the deleted key included, or at "image config"; the root user is an iac
// finding there. A history Trivy can't parse or with an inline ignore comment gives a gap and keeps those findings
// open. The same tag rebuilt without them fixes them all. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and
// the Gitleaks, Syft, Grype, OSV-Scanner and Trivy images; the images are loaded from tarballs made here (no pull).
func TestImageSecretsE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	ref := "berite-imgsec-test/" + strings.ToLower(randHex(4)) + ":app"
	aws, sk, tok, pk := "AKIA"+randFrom(upperB32, 16), randFrom(alnum, 40), "ghp_"+randFrom(alnum, 36), fakePrivateKey()
	dir := func(name string) tarEntry { return tarEntry{name: name, typ: tarpkg.TypeDir} }
	layers := [][]tarEntry{{dir("app/"), dir("app/.aws/"), {name: "app/.aws/credentials",
		body: "[default]\naws_access_key_id = " + aws + "\naws_secret_access_key = " + sk + "\n"}},
		{dir("root/"), dir("root/.ssh/"), {name: "root/.ssh/id_ed25519", body: pk}},
		{dir("root/"), dir("root/.ssh/"), {name: "root/.ssh/.wh.id_ed25519"}}}
	planted := func(step string) []byte { // step goes into the history before the ENV line, if set
		hist := []map[string]any{{"created_by": "COPY credentials /app/.aws/credentials # buildkit"}}
		if step != "" {
			hist = append(hist, map[string]any{"created_by": step, "empty_layer": true})
		}
		hist = append(hist, map[string]any{"created_by": "ENV GITHUB_TOKEN=" + tok, "empty_layer": true},
			map[string]any{"created_by": "COPY id_ed25519 /root/.ssh/id_ed25519 # buildkit"},
			map[string]any{"created_by": "RUN /bin/sh -c rm /root/.ssh/id_ed25519 # buildkit"},
			map[string]any{"created_by": "USER root", "empty_layer": true})
		b, _ := imageTar(t, ref, map[string]any{"architecture": "amd64", "os": "linux", "history": hist,
			"config": map[string]any{"User": "root", "Env": []string{"PATH=/usr/bin:/bin", "GITHUB_TOKEN=" + tok}}}, layers...)
		return b
	}
	// The classic builder drops the quotes in history, so Trivy can't rebuild a Dockerfile from it.
	labeled := planted("/bin/sh -c #(nop)  LABEL description=My app image")
	ignored := planted("RUN /bin/sh -c true # trivy:ignore:DS-0031 # buildkit")
	clean, _ := imageTar(t, ref, map[string]any{"architecture": "amd64", "os": "linux",
		"config":  map[string]any{"User": "65534", "Env": []string{"PATH=/usr/bin:/bin"}},
		"history": []map[string]any{{"created_by": "COPY README /app/README # buildkit"}, {"created_by": "USER 65534", "empty_layer": true}}},
		[]tarEntry{dir("app/"), {name: "app/README", body: "nothing here\n"}})
	var ids []string
	t.Cleanup(func() {
		bg := context.Background()
		for _, id := range ids {
			dockerAPI(t, bg, "DELETE", "/images/"+id+"?force=1", nil, nil)
		}
		s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", ref)
		s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
		s.Pool.Exec(bg, "DELETE FROM scan WHERE path = $1", ref)
	})
	load := func(tarball []byte) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "POST", "http://docker/v1.45/images/load?quiet=1", bytes.NewReader(tarball))
		req.Header.Set("Content-Type", "application/x-tar")
		resp, err := (&http.Client{Transport: docker.Transport("/var/run/docker.sock")}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || bytes.Contains(b, []byte("errorDetail")) {
			t.Fatalf("docker load: %s %s", resp.Status, b)
		}
		var img struct{ ID string }
		dockerAPI(t, ctx, "GET", "/images/"+ref+"/json", nil, &img)
		if !slices.Contains(ids, img.ID) {
			ids = append(ids, img.ID)
		}
	}
	scan := func() (scanRow, []findingRow, string) {
		t.Helper()
		c, id := create(t, s, `{"image": "`+ref+`"}`)
		if c != http.StatusAccepted {
			t.Fatalf("create: %d", c)
		}
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10)) // run here, not by a worker
		start := time.Now()
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
			t.Fatalf("scan %d: %v", id, err)
		}
		t.Logf("image scan %d took %s", id, time.Since(start).Round(time.Millisecond))
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+strconv.FormatInt(id, 10), "id", strconv.FormatInt(id, 10)).Body.Bytes(), &sc)
		body := call(t, s.Findings, "/v1/findings?limit=1000&status=all").Body.String()
		var out struct{ Findings []findingRow }
		json.Unmarshal([]byte(body), &out)
		var mine []findingRow
		for _, f := range out.Findings {
			if f.Asset == ref && (f.Kind == "secret" || f.Kind == "iac") {
				mine = append(mine, f)
			}
		}
		return sc, mine, body
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	num := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	}
	find := func(fs []findingRow, kind, rule, file string) (hits []findingRow) {
		for _, f := range fs {
			if f.Kind == kind && f.RuleID == rule && f.File == file {
				hits = append(hits, f)
			}
		}
		return hits
	}
	configGap := func(sc scanRow) (g coverageGap) {
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		for _, g = range gaps {
			if g.File == imageConfig && g.Check == "iac" {
				return g
			}
		}
		return coverageGap{}
	}

	// An image config Trivy can't parse: done with a gap, not a silent 0-check pass.
	load(labeled)
	if sc, _, _ := scan(); sc.Status != "done" || !strings.Contains(configGap(sc).Reason, "could not parse the image history") {
		t.Errorf("unparsable history, first scan: %s %s", sc.Status, sc.CoverageGaps)
	}

	load(planted(""))
	sc, fs, body := scan()
	for _, f := range fs {
		t.Logf("%s %s %s line %d %q %s", f.Kind, f.RuleID, f.File, num(f.Line), str(f.Resource), f.Status)
	}
	if sc.Status != "done" || !strings.Contains(sc.Scanner, "gitleaks") || !strings.Contains(sc.Scanner, "trivy") {
		t.Fatalf("scan %+v", sc)
	}
	key := find(fs, "secret", "aws-access-token", "/app/.aws/credentials")
	if len(key) != 1 || key[0].Line == nil || *key[0].Line != 2 || !strings.HasPrefix(str(key[0].Resource), "layer 1 of 3, sha256:") {
		t.Errorf("AWS key in a layer file: %+v", key)
	}
	gone := find(fs, "secret", "private-key", "/root/.ssh/id_ed25519") // only in layer 2: layer 3 deletes it
	if len(gone) != 1 || !strings.HasPrefix(str(gone[0].Resource), "layer 2 of 3, sha256:") {
		t.Errorf("private key in a deleted layer: %+v", gone)
	}
	env := find(fs, "secret", "github-pat", imageConfig) // in ENV and in the history: one secret, one finding
	if len(env) != 1 || env[0].Line != nil || env[0].Resource != nil {
		t.Errorf("token in ENV: %+v", env)
	}
	if root := find(fs, "iac", "DS-0002", imageConfig); len(root) != 1 || root[0].Line != nil || root[0].Scanner != "trivy" {
		t.Errorf("USER root: %+v", root)
	}
	for _, v := range []string{aws, sk, tok, strings.Split(pk, "\n")[1]} {
		if strings.Contains(body, v) {
			t.Errorf("a planted secret is in the findings API response")
		}
	}

	// Gitleaks killed at its memory limit (16 MiB kills it at start): the scan still ends done with Trivy's results
	// and one blind secrets gap, and the image's secret findings stay open.
	defer func(m int64) { gitleaks.memory = m }(gitleaks.memory) // also when scan fails the test
	m := gitleaks.memory
	gitleaks.memory = 16 << 20
	sc, fs, _ = scan()
	gitleaks.memory = m
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	if sc.Status != "done" || !slices.ContainsFunc(gaps, func(g coverageGap) bool { return g.Check == "secrets" && g.Reason == "Gitleaks"+secretsOOMReason }) ||
		len(find(fs, "iac", "DS-0002", imageConfig)) != 1 || sc.FixedFindings == nil || *sc.FixedFindings != 0 {
		t.Errorf("Gitleaks out of memory: %+v gaps %s", sc, sc.CoverageGaps)
	}
	for _, f := range fs {
		if f.Kind == "secret" && f.Status != "open" {
			t.Errorf("Gitleaks out of memory: %s %s is %s", f.RuleID, f.File, f.Status)
		}
	}

	// A broken checks bundle fails the image scan like a folder scan, not retried, and USER root stays open: an empty
	// bundle before any scanner runs, a bundle without checks once Trivy has run 0 of them.
	vdb := t.TempDir()
	for _, d := range []string{"grype", "osv"} {
		os.Symlink(filepath.Join(s.VulnDB, d), filepath.Join(vdb, d))
	}
	stamp, _ := os.ReadFile(filepath.Join(s.VulnDB, "updated"))
	os.WriteFile(filepath.Join(vdb, "updated"), stamp, 0o600)
	good := s.VulnDB
	s.VulnDB = vdb
	for _, c := range []struct {
		name, cause string
		files       int
	}{{"empty bundle", "trivy checks bundle incomplete", 0}, {"bundle without checks", "trivy ran 0 checks", minRegoFiles}} {
		fakeBundle(t, vdb, c.files, minRegoFiles)
		_, id := create(t, s, `{"image": "`+ref+`"}`)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", strconv.FormatInt(id, 10))
		err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id))
		var st, class, status string
		s.Pool.QueryRow(ctx, "SELECT status, error FROM scan WHERE id = $1", id).Scan(&st, &class)
		s.Pool.QueryRow(ctx, `SELECT status FROM finding WHERE asset = $1 AND rule_id = 'DS-0002'`, ref).Scan(&status)
		if !errors.Is(err, queue.ErrNoRetry) || !strings.Contains(fmt.Sprint(err), c.cause) || st != "failed" || class != "vulndb_missing" || status != "open" {
			t.Errorf("%s: err %v, scan %s %s, DS-0002 %s (want failed vulndb_missing, open)", c.name, err, st, class, status)
		}
	}
	s.VulnDB = good

	// Rescans that Trivy can't fully check keep its image config findings open, with a gap: an unparsable history
	// (not vulndb_missing), and an inline ignore comment in the history.
	for _, c := range []struct {
		name    string
		tarball []byte
		rule    string
		example string
	}{{"unparsable history", labeled, "DS-0002", ""}, {"ignore comment", ignored, "DS-0031", "trivy:ignore:DS-0031"}} {
		load(c.tarball)
		sc, fs, _ := scan()
		g := configGap(sc)
		if hits := find(fs, "iac", c.rule, imageConfig); sc.Status != "done" || g.Reason == "" ||
			c.example != "" && !slices.Contains(g.Examples, c.example) || len(hits) != 1 || hits[0].Status != "open" {
			t.Errorf("%s: scan %s, gap %+v, %s %+v", c.name, sc.Status, g, c.rule, hits)
		}
	}

	// rebuilt without them: every planted finding is fixed
	load(clean)
	sc2, fs2, _ := scan()
	for _, want := range []findingRow{{Kind: "secret", RuleID: "aws-access-token", File: "/app/.aws/credentials"},
		{Kind: "secret", RuleID: "private-key", File: "/root/.ssh/id_ed25519"}, {Kind: "secret", RuleID: "github-pat", File: imageConfig},
		{Kind: "iac", RuleID: "DS-0002", File: imageConfig}} {
		if hits := find(fs2, want.Kind, want.RuleID, want.File); len(hits) != 1 || hits[0].Status != "fixed" {
			t.Errorf("rebuilt image, %s %s: %+v", want.RuleID, want.File, hits)
		}
	}
	if sc2.Status != "done" || sc2.FixedFindings == nil || *sc2.FixedFindings < 4 {
		t.Errorf("rebuilt image scan %+v", sc2)
	}
}

// TestGitleaksManyResults: Gitleaks writes its report as it goes. Its own SARIF report, built whole in memory, got
// Gitleaks killed at its 1 GiB limit on an image with about 40,000 results; here 2,500 results under ~3 KB paths
// against a 128 MiB limit kill that one, and the streamed report reports every token. Needs DATABASE_URL,
// BERITE_VULNDB_DIR, Docker and the Gitleaks and Trivy images.
func TestGitleaksManyResults(t *testing.T) {
	const n = 2500
	s, ctx := e2eService(t, t.TempDir())
	defer func(m int64) { gitleaks.memory = m }(gitleaks.memory)
	gitleaks.memory = 128 << 20
	deep := strings.Repeat(strings.Repeat("t", 250)+"/", 11)
	var layer []tarEntry
	for i := range n {
		layer = append(layer, tarEntry{name: fmt.Sprintf("app/%s%05d.txt", deep, i), body: "token = ghp_" + randFrom(alnum, 36) + "\n"})
	}
	img, _ := imageTar(t, "berite-gl-test:app", map[string]any{"architecture": "amd64", "os": "linux"}, layer)
	blob := t.TempDir()
	tar := filepath.Join(blob, "image.tar")
	if err := os.WriteFile(tar, img, 0o600); err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	_, _, _, err := s.imageChecks(ctx, "berite-gl-test:app", blob, tar, fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), maxImageBytes, func(u up) error {
		count[u.scanner+" "+u.ruleID]++
		return nil
	})
	t.Logf("queued %v", count)
	if err != nil || count["gitleaks github-pat"] != n {
		t.Errorf("err %v, %d github-pat results (want nil, %d)", err, count["gitleaks github-pat"], n)
	}
}
