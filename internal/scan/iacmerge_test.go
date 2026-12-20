package scan

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestIaCEcosystem: the files whose Opengrep findings are iac: Dockerfiles, Terraform/OpenTofu/HCL and YAML, not
// Helm's .tpl, code files with an IaC word in their name, or lockfiles. A tree with only such a file runs Opengrep.
func TestIaCEcosystem(t *testing.T) {
	for p, want := range map[string]string{"Dockerfile": "Dockerfile", "build/Containerfile": "Dockerfile", "app.dockerfile": "Dockerfile",
		"Dockerfile.prod": "Dockerfile", "infra/main.tf": "Terraform", "x.tofu": "Terraform", "prod.tfvars": "Terraform",
		"terragrunt.hcl": "Terraform", "k8s/deploy.yaml": "YAML", ".github/workflows/ci.yml": "YAML", "compose.yaml": "YAML",
		"chart/templates/x.tpl": "", "dockerfile.js": "", "pnpm-lock.yaml": "", "a/b.lock.yml": "", "deploy.json": "",
		"main.go": "", "README.md": ""} {
		if got := iacEcosystem(p); got != want {
			t.Errorf("iacEcosystem(%s) = %q, want %q", p, got, want)
		}
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("a: \xff\n"), 0o600)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, og, _, invalid, _, _, _ := sastTargets(r); !og || !slices.Equal(invalid, []string{"bad.yaml"}) {
		t.Errorf("Dockerfile + bad.yaml: og %v, invalid %v", og, invalid)
	}
	if c, e := gapOf("k8s/a.yml"); c != "iac" || e != "YAML" {
		t.Errorf("gapOf(k8s/a.yml) = %s %s", c, e)
	}
	if c, e := gapOf("a.rb"); c != "code" || e != "Ruby" {
		t.Errorf("gapOf(a.rb) = %s %s", c, e)
	}
}

// TestOpengrepIaCParse: a rule's metadata.trivy (a list or one id, any case) comes through upper case; a file Opengrep
// could not read in part or at all is an iac gap naming its type when it is IaC, a code gap otherwise.
func TestOpengrepIaCParse(t *testing.T) {
	const out = `{"results": [
	{"check_id": "berite.dockerfile.x", "path": "/src/Dockerfile", "start": {"line": 4}, "extra": {"message": "Root. More.", "severity": "HIGH",
		"lines": "USER root", "metadata": {"trivy": ["ds-0002", "DS-0026"]}}},
	{"check_id": "berite.yaml.y", "path": "/src/k8s.yaml", "start": {"line": 2}, "extra": {"message": "Y.", "severity": "LOW",
		"lines": "privileged: true", "metadata": {"trivy": "KSV-0017"}}},
	{"check_id": "berite.js.z", "path": "/src/a.js", "start": {"line": 1}, "extra": {"message": "Z.", "severity": "LOW", "lines": "x", "metadata": {}}}],
	"errors": [{"level": "warn", "type": ["PartialParsing", []], "path": "/src/infra/main.tf", "message": "x"}],
	"paths": {"scanned": [], "skipped": [{"path": "/src/big.yaml", "reason": "exceeded_size_limit"}, {"path": "/src/pnpm-lock.yaml", "reason": "exceeded_size_limit"}]}}`
	var reps []sastReport
	var gaps []coverageGap
	if err := parseOpengrep(strings.NewReader(out), func(r sastReport) { reps = append(reps, r) }, func(g coverageGap) { gaps = append(gaps, g) }, nil); err != nil {
		t.Fatal(err)
	}
	if len(reps) != 3 || !slices.Equal(reps[0].trivy, []string{"DS-0002", "DS-0026"}) || !slices.Equal(reps[1].trivy, []string{"KSV-0017"}) || reps[2].trivy != nil {
		t.Errorf("reports: %+v", reps)
	}
	got := map[string]string{}
	for _, g := range gaps {
		got[g.File] = g.Check + " " + g.Ecosystem
		if !g.blind {
			t.Errorf("%s: not blind", g.File)
		}
	}
	if want := map[string]string{"infra/main.tf": "iac Terraform", "big.yaml": "iac YAML"}; !maps.Equal(got, want) {
		t.Errorf("gaps %v, want %v", got, want)
	}
}

// ruleTrivy finds a rule's metadata.trivy line; its value must be a one-line list ([DS-0002, AWS-0092]).
var (
	ruleTrivy = regexp.MustCompile(`(?m)^\s+trivy:(.*)$`)
	regoID    = regexp.MustCompile(`(?m)^#\s+id:\s*(\S+)\s*$`)
)

// ruleTrivyIDs maps every Trivy check id named in a metadata.trivy of a rule file (.yaml/.yml) under dirs to the files
// naming it.
func ruleTrivyIDs(dirs ...string) (map[string][]string, error) {
	named := map[string][]string{}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || (filepath.Ext(p) != ".yaml" && filepath.Ext(p) != ".yml") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range ruleTrivy.FindAllStringSubmatch(string(b), -1) {
				inner, ok := strings.CutPrefix(strings.TrimSpace(m[1]), "[")
				if inner, ok = strings.CutSuffix(inner, "]"); !ok || strings.TrimSpace(inner) == "" {
					return &fs.PathError{Op: "metadata.trivy must be a one-line list such as [DS-0002]", Path: p, Err: fs.ErrInvalid}
				}
				for id := range strings.SplitSeq(inner, ",") {
					id = strings.ToUpper(strings.Trim(strings.TrimSpace(id), `"'`))
					named[id] = append(named[id], p)
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return named, nil
}

// trivyChecks is the set of check ids (custom.id, what Trivy reports) in a checks bundle's Rego files.
func trivyChecks(dir string) (map[string]bool, error) {
	known := map[string]bool{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".rego" {
			return err
		}
		b, err := os.ReadFile(p)
		for _, m := range regoID.FindAllSubmatch(b, -1) {
			known[strings.ToUpper(string(m[1]))] = true
		}
		return err
	})
	return known, err
}

// TestRuleTrivyChecks: every Trivy check id a rule names in metadata.trivy (Berite's rules/ and the test rules) is
// one the pinned Trivy's checks bundle knows (BERITE_VULNDB_DIR/trivy, the bundle `berite dbupdate` fetches for it).
// A Trivy update that renames a check fails here instead of silently un-merging the findings. A named id the bundle
// lacks fails it, so does a metadata.trivy that is not a one-line list. Needs BERITE_VULNDB_DIR.
func TestRuleTrivyChecks(t *testing.T) {
	vulndb := os.Getenv("BERITE_VULNDB_DIR")
	if vulndb == "" {
		t.Skip("BERITE_VULNDB_DIR not set")
	}
	known, err := trivyChecks(filepath.Join(vulndb, "trivy", "policy", "content"))
	if err != nil || len(known) < 100 {
		t.Fatalf("checks bundle: %d ids, %v (run `berite dbupdate`)", len(known), err)
	}
	named, err := ruleTrivyIDs("../../rules", "testdata/iacmerge/rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(named["DS-0002"]) == 0 || len(named["AWS-0086"]) == 0 {
		t.Fatalf("the test rules' ids were not read: %v", named)
	}
	for _, id := range slices.Sorted(maps.Keys(named)) {
		if !known[id] {
			t.Errorf("%v: metadata.trivy names %s, which the pinned Trivy's checks bundle doesn't know (renamed or removed?)", named[id], id)
		}
	}
	// the parser itself: both list forms, and a malformed one is refused
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("rules:\n  - id: a\n    metadata:\n      trivy: ['ds-0002', \"AWS-0092\"]\n"), 0o600)
	if got, err := ruleTrivyIDs(dir); err != nil || len(got) != 2 || got["DS-0002"] == nil {
		t.Errorf("quoted list: %v %v", got, err)
	}
	os.WriteFile(filepath.Join(dir, "b.yaml"), []byte("rules:\n  - id: b\n    metadata:\n      trivy:\n        - DS-0002\n"), 0o600)
	if _, err := ruleTrivyIDs(dir); err == nil {
		t.Error("a block list was accepted")
	}
}
