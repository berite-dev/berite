package scan

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestOpengrepVueScriptE2E: the JavaScript and TypeScript rules, taint included, run on the script blocks of Vue
// components: browser data reaching innerHTML inside <script setup lang="ts"> is reported on the component's path and
// line, as one finding (the Vue rules leave that check to the JavaScript rule); a component whose script Opengrep
// can't parse in full is a blind Vue gap; no folder gets a gap for unread scripts; the copies are gone after the scan,
// and a rescan changes nothing.
// Needs DATABASE_URL, BERITE_VULNDB_DIR, Docker and the image.
func TestOpengrepVueScriptE2E(t *testing.T) {
	root := t.TempDir()
	s, ctx := e2eService(t, root)
	s.Images["opengrep"] = os.Getenv("BERITE_OPENGREP_IMAGE")
	needImage(t, cmp.Or(s.Images["opengrep"], opengrep.image))
	s.OpengrepRules, _ = filepath.Abs("../../rules")
	s.SASTMinSeverity = "low"
	app := filepath.Join(root, "app")
	os.MkdirAll(filepath.Join(app, "src"), 0o700)
	for name, body := range map[string]string{
		// line 11: the sink
		"Page.vue": "<template>\n  <div id=\"out\"></div>\n</template>\n\n<script lang=\"ts\">\nexport default { name: 'Page' }\n</script>\n\n" +
			"<script setup lang=\"ts\">\nfunction show(): void {\n  document.getElementById('out')!.innerHTML = location.hash\n}\n</script>\n",
		"Broken.vue": "<template><p/></template>\n<script>\nconst = ;\nfunction run(x) { return x }\n</script>\n",
		"Plain.vue":  "<template><p>{{ a }}</p></template>\n",
	} {
		os.WriteFile(filepath.Join(app, "src", name), []byte(body), 0o600)
	}
	sc := runScan(t, ctx, s, app, true)
	var out struct {
		Findings []struct {
			Asset, Scanner, File string
			RuleID               string `json:"rule_id"`
			Line                 int
		}
	}
	json.Unmarshal(call(t, s.Findings, "/v1/findings?limit=1000&kind=sast&status=all").Body.Bytes(), &out)
	got := []string{}
	for _, f := range out.Findings {
		if f.Asset == app && f.Scanner == "opengrep" {
			got = append(got, fmt.Sprintf("%s %s:%d", f.RuleID, f.File, f.Line))
		}
	}
	var gaps []coverageGap
	json.Unmarshal(sc.CoverageGaps, &gaps)
	code := []string{}
	for _, g := range gaps {
		if g.Check == "code" {
			code = append(code, fmt.Sprintf("%s %s %v", g.File, g.Ecosystem, strings.HasSuffix(g.Reason, "stay open")))
		}
	}
	copies, _ := filepath.Glob(filepath.Join(s.BlobDir, "scans", "*", "vue"))
	at11 := slices.DeleteFunc(slices.Clone(got), func(f string) bool { return !strings.HasSuffix(f, " src/Page.vue:11") })
	if sc.Status != "done" || fmt.Sprint(at11) != "[berite.js.dom-xss-sink src/Page.vue:11]" ||
		fmt.Sprint(code) != "[src/Broken.vue Vue true]" || len(copies) != 0 {
		t.Fatalf("scan %+v: findings %v, code gaps %v (%s), copies left %v", sc, got, code, sc.CoverageGaps, copies)
	}
	t.Logf("findings %v, code gaps %s", got, sc.CoverageGaps)
	if sc2 := runScan(t, ctx, s, app, true); *sc2.NewFindings != 0 || *sc2.FixedFindings != 0 {
		t.Errorf("rescan %d: %+v", sc2.ID, sc2)
	}
}
