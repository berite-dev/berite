package sarif

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestWrite pins the export byte for byte (testdata/golden.sarif; UPDATE_GOLDEN=1 rewrites it) and validates it
// against the vendored OASIS SARIF 2.1.0 schema (no network). One Berite run (D32): the dependency finding both
// grype and osv-scanner reported is one result, its scanners and their own ids in properties.sources. An ignored
// finding is a suppressed result (D34).
func TestWrite(t *testing.T) {
	tool := Tool{"Berite", "0.1.0", "https://github.com/berite-dev/berite"}
	dep := Out{RuleID: "CVE-2020-8203", Level: "error", Message: "Prototype Pollution in lodash (pkg:npm/lodash@4.17.15)",
		URI: "package-lock.json", Package: "pkg:npm/lodash@4.17.15", Fingerprint: "h1:" + strings.Repeat("ab", 32),
		Sources: []Source{{"grype", "0.121.0", "GHSA-p6mc-m468-83gw"}, {"osv-scanner", "2.7.0", "GHSA-p6mc-m468-83gw"}}}
	mal := Out{RuleID: "MAL-2026-1", Level: "error", Message: "Malicious code in evil (pkg:npm/evil@1.0.0)",
		Package: "pkg:npm/evil@1.0.0", Fingerprint: strings.Repeat("cd", 32), Sources: []Source{{"osv-scanner", "2.7.0", "MAL-2026-1"}}}
	secret := Out{RuleID: "aws-access-token", Level: "error", Message: "aws-access-token", URI: "cfg/app.yaml", Line: 2,
		Suppressed: "false_positive: test fixture, not a real key", Sources: []Source{{"gitleaks", "8.30.1", "aws-access-token"}}}
	var buf bytes.Buffer
	if err := Write(&buf, tool, nil, slices.Values([]Out{secret, dep, mal})); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		os.WriteFile("testdata/golden.sarif", buf.Bytes(), 0o644)
	}
	golden, err := os.ReadFile("testdata/golden.sarif")
	if err != nil || !bytes.Equal(buf.Bytes(), golden) {
		t.Fatalf("output differs from testdata/golden.sarif (%v):\n%s", err, buf.String())
	}
	if err := validate(t, buf.Bytes()); err != nil {
		t.Errorf("SARIF 2.1.0 schema: %v", err)
	}
	if validate(t, bytes.Replace(buf.Bytes(), []byte(`"level":"error"`), []byte(`"level":"fatal"`), 1)) == nil {
		t.Error("schema check accepts an invalid level") // proves the validator really runs
	}
	// D34: the ignored secret stays in, suppressed (the schema checks kind and status against its enums).
	if strings.Count(buf.String(), `"suppressions"`) != 1 ||
		!strings.Contains(buf.String(), `"suppressions":[{"kind":"external","status":"accepted","justification":"false_positive: test fixture, not a real key"}]`) {
		t.Error("want exactly the secret suppressed, kind external, status accepted, with its justification")
	}
	if validate(t, bytes.Replace(buf.Bytes(), []byte(`"status":"accepted"`), []byte(`"status":"ignored"`), 1)) == nil {
		t.Error("schema check accepts an invalid suppression status")
	}

	// Read back: one run, each fingerprint once (DefectDojo drops ids repeated across results, BUG-07).
	fps := map[string]int{}
	if err := Each(bytes.NewReader(golden), func(r *Result) error { fps[r.PartialFingerprints[FingerprintKey]]++; return nil }); err != nil {
		t.Fatal(err)
	}
	if fps[dep.Fingerprint] != 1 || len(fps) != 3 || strings.Count(string(golden), `"tool"`) != 1 {
		t.Errorf("fingerprints %v", fps)
	}

	// No results: still the one (empty) run, valid.
	buf.Reset()
	if err := Write(&buf, tool, nil, slices.Values([]Out(nil))); err != nil {
		t.Fatal(err)
	}
	if err := validate(t, buf.Bytes()); err != nil {
		t.Errorf("SARIF 2.1.0 schema, empty export: %v", err)
	}
	if n := strings.Count(buf.String(), `"tool"`); n != 1 {
		t.Errorf("empty export: %d runs", n)
	}

	// D69 c0: run properties (an EOL distro's coverage gap) stay schema-valid; nil writes none (checked above).
	buf.Reset()
	gaps := []map[string]any{{"check": "vulnerabilities", "ecosystem": "ubuntu 18.04", "count": 89}}
	if err := Write(&buf, tool, map[string]any{"coverage_gaps": gaps}, slices.Values([]Out{dep})); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results    []any
			Properties struct {
				CoverageGaps []struct{ Ecosystem string } `json:"coverage_gaps"`
			}
		}
	}
	if err := validate(t, buf.Bytes()); err != nil {
		t.Errorf("SARIF 2.1.0 schema, run properties: %v", err)
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil || len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 ||
		len(log.Runs[0].Properties.CoverageGaps) != 1 || log.Runs[0].Properties.CoverageGaps[0].Ecosystem != "ubuntu 18.04" {
		t.Errorf("run properties: %v %s", err, buf.String())
	}
}

func validate(t *testing.T, doc []byte) error {
	t.Helper()
	f, err := os.Open("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	schemaDoc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("sarif-schema-2.1.0.json", schemaDoc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return sch.Validate(inst)
}

func TestEach(t *testing.T) {
	// Two runs, unknown keys before/after results, a run without results, nested objects to skip.
	log := `{"$schema":"x","version":"2.1.0","runs":[
	  {"tool":{"driver":{"name":"gitleaks","rules":[{"id":"a","x":[1,{"y":2}]}]}},
	   "results":[
	     {"ruleId":"r1","message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/a.txt"},
	       "region":{"startLine":2,"startColumn":3,"endLine":2,"endColumn":9}}}],"partialFingerprints":{"k":"v"}},
	     {"ruleId":"r2","level":"warning"}
	   ],
	   "invocations":[{"executionSuccessful":true}]},
	  {"tool":{"driver":{"name":"empty"}}},
	  {"results":[{"ruleId":"r3"}]}
	],"trailing":{"a":[]}}`
	var got []string
	err := Each(strings.NewReader(log), func(r *Result) error {
		got = append(got, r.RuleID)
		if r.RuleID == "r1" {
			uri, reg := r.Location()
			if uri != "/src/a.txt" || reg != (Region{2, 3, 2, 9}) || r.PartialFingerprints["k"] != "v" {
				t.Errorf("r1 = %q %+v %v", uri, reg, r.PartialFingerprints)
			}
		}
		if r.RuleID == "r2" && (r.Level != "warning" || r.PartialFingerprints != nil) {
			t.Errorf("r2 leaked state from r1: %+v", r)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "r1,r2,r3" {
		t.Fatalf("got %v", got)
	}
}

func TestEachMalformed(t *testing.T) {
	for _, in := range []string{``, `[]`, `{"runs":{}}`, `{"runs":[{"results":[{"ruleId":`} {
		if err := Each(strings.NewReader(in), func(*Result) error { return nil }); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}
