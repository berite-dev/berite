package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// D69 c0 test images: pulled once by hand (`docker pull debian:10 debian:13 node:16.20.2-alpine3.18`); the test never pulls.
const eolDebian, currentDebian, eolNode = "debian:10", "debian:13", "node:16.20.2-alpine3.18"

// TestEOLImageE2E (D69 c0): an image scan of Debian 10 (end-of-life; Syft says 10.13, so it needs grypeDistro) gets
// exactly one vulnerabilities gap naming "debian 10" with as many packages as the SBOM has debs, in the scan JSON and
// the SARIF run properties, counted in unchecked_dependencies. Node 16 on Alpine 3.18.3 gets "alpine 3.18" counting its
// apks only, not its npm packages or the node binary (QA-D69-01/02). Debian 13 gets no gap and SARIF without run
// properties. Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the three images.
func TestEOLImageE2E(t *testing.T) {
	s, ctx := e2eService(t, t.TempDir())
	for _, c := range []struct {
		src, distro, purl string // distro "" = no gap; purl = the prefix of the distro's packages in the SBOM
	}{{eolDebian, "debian 10", "pkg:deb/"}, {eolNode, "alpine 3.18", "pkg:apk/"}, {currentDebian, "", ""}} {
		ref := "berite-d69-test/" + strings.ToLower(randHex(4)) + ":app"
		repo, tag, _ := strings.Cut(ref, ":")
		dockerAPI(t, ctx, "POST", "/images/"+c.src+"/tag?repo="+url.QueryEscape(repo)+"&tag="+tag, nil, nil) // fails if src is missing
		t.Cleanup(func() {
			bg := context.Background()
			dockerAPI(t, bg, "DELETE", "/images/"+ref+"?noprune=1", nil, nil) // untag only
			s.Pool.Exec(bg, "DELETE FROM finding WHERE asset = $1", ref)
			s.Pool.Exec(bg, "DELETE FROM job WHERE payload->>'scan_id' IN (SELECT id::text FROM scan WHERE path = $1)", ref)
			s.Pool.Exec(bg, "DELETE FROM scan WHERE path = $1", ref)
		})
		code, id := create(t, s, `{"image": "`+ref+`"}`)
		if code != 202 {
			t.Fatalf("%s: create %d", c.src, code)
		}
		sid := strconv.FormatInt(id, 10)
		s.Pool.Exec(ctx, "DELETE FROM job WHERE payload->>'scan_id' = $1", sid) // run here, not by a worker
		if err := s.RunJob(ctx, fmt.Appendf(nil, `{"scan_id":%d}`, id)); err != nil {
			t.Fatalf("%s: scan %d: %v", c.src, id, err)
		}
		var sc scanRow
		json.Unmarshal(call(t, s.Get, "/v1/scans/"+sid, "id", sid).Body.Bytes(), &sc)
		var gaps []coverageGap
		json.Unmarshal(sc.CoverageGaps, &gaps)
		blob := filepath.Join(s.BlobDir, "scans", sid)
		var sarif struct {
			Runs []struct {
				Properties *struct {
					CoverageGaps []coverageGap `json:"coverage_gaps"`
				}
			}
		}
		b, err := os.ReadFile(filepath.Join(blob, "findings.sarif"))
		if err == nil {
			err = json.Unmarshal(b, &sarif)
		}
		if err != nil || len(sarif.Runs) != 1 || sc.Status != "done" || *sc.Findings == 0 {
			t.Fatalf("%s: %v, scan %+v", c.src, err, sc)
		}
		if c.distro == "" {
			if len(gaps) != 0 || *sc.Unchecked != 0 || sarif.Runs[0].Properties != nil {
				t.Errorf("%s: gaps %s, unchecked %d, SARIF run properties %+v", c.src, sc.CoverageGaps, *sc.Unchecked, sarif.Runs[0].Properties)
			}
			continue
		}
		var bom struct{ Components []struct{ PURL string } }
		b, _ = os.ReadFile(filepath.Join(blob, "sbom.cdx.json"))
		json.Unmarshal(b, &bom)
		pkgs, all := 0, len(bom.Components)
		for _, p := range bom.Components {
			if strings.HasPrefix(p.PURL, c.purl) {
				pkgs++
			}
		}
		want := coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: c.distro, Count: pkgs,
			Reason: fmt.Sprintf("%s is end-of-life, so vulnerability data for its %d packages is incomplete", c.distro, pkgs)}
		if len(gaps) != 1 || pkgs < 10 || pkgs >= all || gaps[0].Count != pkgs || gaps[0].Ecosystem != want.Ecosystem || gaps[0].Reason != want.Reason ||
			gaps[0].File != "." || gaps[0].Check != "vulnerabilities" || len(gaps[0].Examples) != 5 || *sc.Unchecked != pkgs {
			t.Errorf("%s: gaps %s, unchecked %d, want %+v", c.src, sc.CoverageGaps, *sc.Unchecked, want)
		}
		if p := sarif.Runs[0].Properties; p == nil || len(p.CoverageGaps) != 1 || !gapEqual(p.CoverageGaps[0], gaps[0]) {
			t.Errorf("%s: SARIF run properties %+v", c.src, p)
		}
		t.Logf("%s: %d findings, gap %+v", c.src, *sc.Findings, gaps[0])
	}
}
