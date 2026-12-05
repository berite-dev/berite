package sarif

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// TestImport: the SARIF import walk on hostile and odd inputs. Valid logs give their tools and results in order;
// everything else is an *InvalidError with a message a client can act on.
func TestImport(t *testing.T) {
	run := func(body string) (tools []string, rules []string, err error) {
		err = Import(strings.NewReader(body), func(tool string) error {
			tools = append(tools, tool)
			return nil
		}, func(tool string, r *Rule, f *Finding) error {
			title := ""
			if r != nil {
				title = r.ShortDescription.Text
			}
			rules = append(rules, tool+"/"+f.RuleID+"/"+title)
			return nil
		})
		return
	}
	deep := strings.Repeat(`{"a":`, jsonstream.MaxDepth) + "1" + strings.Repeat("}", jsonstream.MaxDepth)
	many := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[` +
		strings.TrimSuffix(strings.Repeat(`{"ruleId":"r"},`, MaxResults+1), ",") + `]}]}`
	bigPending := `{"version":"2.1.0","runs":[{"results":[` + strings.TrimSuffix(strings.Repeat(`{"ruleId":"r","message":{"text":"`+
		strings.Repeat("x", 512<<10)+`"}},`, 17), ",") + `],"tool":{"driver":{"name":"x"}}}]}`
	bigString := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + strings.Repeat("x", jsonstream.MaxString) + `"}}}]}`
	bigResult := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","properties":{"p":[` +
		strings.TrimSuffix(strings.Repeat(`"`+strings.Repeat("x", jsonstream.MaxString-8)+`",`, 3), ",") + `]}}]}]}`
	result := func(r string) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[` + r + `]}]}`
	}
	nRuns := func(n int, name string) string {
		return `{"version":"2.1.0","runs":[` + strings.TrimSuffix(strings.Repeat(`{"tool":{"driver":{"name":"`+name+`"}}},`, n), ",") + `]}`
	}
	tags := `{"properties":{"tags":[` + strings.Repeat(`"",`, jsonstream.MaxItems/2) + `""]}},`
	manyTags := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[` + strings.TrimSuffix(strings.Repeat(tags, 25), ",") + `]}}}]}`
	secret := strings.Repeat("S3CRET", 10)
	tools11 := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}}}`
	for i := range MaxTools {
		tools11 += fmt.Sprintf(`,{"tool":{"driver":{"name":"t%d"}}}`, i)
	}
	tools11 += `]}`
	spaces := strings.Repeat(" \n	", 1<<20)
	airy := `{` + spaces + `"version"` + spaces + `:"2.1.0", "runs":[{"tool":{"driver":{"name":"T  \n x"}},"results":[` + spaces + `{"ruleId":"a"}]}]}`
	for _, c := range []struct {
		name, body, err string
		tools, rules    []string
	}{
		{"tool first, rule by id and by driver index", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T","rules":[{"id":"a",
			"shortDescription":{"text":"A"}},{"id":"b"}]}},"results":[{"ruleId":"a"},{"ruleIndex":1},{"rule":{"id":"zz"}}]}]}`,
			"", []string{"T"}, []string{"T/a/A", "T/b/", "T/zz/"}},
		{"results before tool, version last (Semgrep's key order)", `{"runs":[{"results":[{"ruleId":"a"}],"tool":{"driver":{"rules":[{"id":"a",
			"shortDescription":{"text":"A"}}],"name":"S"}}}],"version":"2.1.0"}`, "", []string{"S"}, []string{"S/a/A"}},
		{"extension rules (CodeQL)", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL"},"extensions":[{"rules":[{"id":"py/x",
			"shortDescription":{"text":"X"}}]}]},"results":[{"ruleId":"py/x"}]}]}`, "", []string{"CodeQL"}, []string{"CodeQL/py/x/X"}},
		{"two runs", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"A"}},"results":[]},{"tool":{"driver":{"name":"B"}}}]}`,
			"", []string{"A", "B"}, nil},
		{"missing driver name", `{"version":"2.1.0","runs":[{"tool":{"driver":{"rules":[]}},"results":[]}]}`, "runs[0].tool.driver.name is required", nil, nil},
		{"blank driver name", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"  "}}}]}`, "runs[0].tool.driver.name is required", nil, nil},
		{"no tool at all", `{"version":"2.1.0","runs":[{"results":[{"ruleId":"a"}]}]}`, "runs[0].tool.driver.name is required", nil, nil},
		{"no rule id", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[{"message":{"text":"m"}}]}]}`, "runs[0].results[0]: no ruleId", nil, nil},
		{"wrong version", `{"version":"2.0.0","runs":[]}`, `version must be "2.1.0"`, nil, nil},
		{"no runs", `{"version":"2.1.0"}`, "at least one run", nil, nil},
		{"empty runs", `{"version":"2.1.0","runs":[]}`, "at least one run", nil, nil},
		{"too deep", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"properties":` + deep + `}]}`, "JSON nested deeper than 64 levels", nil, nil},
		{"brackets inside strings don't count", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"` + strings.Repeat(`[{\"`, 100) + `"}}}]}`,
			"", []string{strings.Repeat(`[{"`, 100)}, nil},
		{"too many results", many, fmt.Sprintf("more than %d results", MaxResults), nil, nil},
		{"too much before tool", bigPending, "results before \"tool\"", nil, nil},
		{"string over 1 MiB", bigString, "a JSON string over 1 MiB", nil, nil},
		{"result over 2 MiB", bigResult, "a JSON value over 2 MiB", nil, nil},
		{"whitespace runs (kept inside strings)", airy, "", []string{"T  \n x"}, []string{"T  \n x/a/"}},
		{"not an object", `[1,2]`, "expected an object", nil, nil},
		{"runs not an array", `{"version":"2.1.0","runs":{}}`, "expected an array", nil, nil},
		{"truncated", `{"version":"2.1.0","runs":[{"tool":`, "invalid SARIF", nil, nil},
		{"trailing data", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}}}]} {}`, "trailing data", nil, nil},
		{"empty body", ``, "invalid SARIF", nil, nil},
		{"too many items in a result", result(`{"ruleId":"r","locations":[` + strings.Repeat(`{},`, jsonstream.MaxItems+2000) + `{}]}`),
			fmt.Sprintf("over %d items", jsonstream.MaxItems), nil, nil},
		{"rules over the held budget (tags)", manyTags, "rules (and results before \"tool\") over 8 MiB", nil, nil},
		{"too many runs", nRuns(MaxRuns+1, "T"), fmt.Sprintf("more than %d runs", MaxRuns), nil, nil},
		{"20 runs of one tool", nRuns(MaxRuns, "T"), "", slices.Repeat([]string{"T"}, MaxRuns), nil},
		{"too many tools", tools11, fmt.Sprintf("more than %d tools", MaxTools), nil, nil},
		{"long literal", `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","n":` + strings.Repeat("1", jsonstream.MaxLiteral+1) + `}}}]}`,
			"literal over 64 bytes", nil, nil},
		{"type error quotes no value", `{"version":` + strings.Repeat("9", jsonstream.MaxLiteral) + `}`, "a number where string is expected", nil, nil},
		{"shape error quotes no string", `{"version":"2.1.0","runs":"` + secret + `"}`, "expected an array, got a string", nil, nil},
		{"syntax error", `{"version":"2.1.0","runs":[` + secret + `]}`, "malformed JSON near byte", nil, nil},
	} {
		tools, rules, err := run(c.body)
		var ie *InvalidError
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.err != "" && (!errors.As(err, &ie) || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: err %v, want *InvalidError with %q", c.name, err, c.err)
		case c.err == "" && (strings.Join(tools, "|") != strings.Join(c.tools, "|") || strings.Join(rules, "|") != strings.Join(c.rules, "|")):
			t.Errorf("%s: tools %q rules %q, want %q %q", c.name, tools, rules, c.tools, c.rules)
		case err != nil && (strings.Contains(err.Error(), "S3CRET") || strings.Contains(err.Error(), "99999") || len(err.Error()) > 200):
			t.Errorf("%s: the message quotes the input: %.300s", c.name, err)
		}
	}
	// A body that can't be read: the cause stays reachable (413/408 in the api), the message never shows it.
	cause := errors.New("read tcp 10.0.0.2:8080->10.0.0.1:1234: i/o timeout")
	err := Import(io.MultiReader(strings.NewReader(`{"version":"2.1.0","runs":[`), readerFunc(func([]byte) (int, error) { return 0, cause })),
		func(string) error { return nil }, func(string, *Rule, *Finding) error { return nil })
	if !errors.Is(err, cause) || strings.Contains(err.Error(), "tcp") {
		t.Errorf("read error: %v", err)
	}
	// A callback's own error comes back as it is, not as invalid SARIF.
	boom := errors.New("db down")
	err = Import(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}},"results":[{"ruleId":"a"}]}]}`),
		func(string) error { return nil }, func(string, *Rule, *Finding) error { return boom })
	if err != boom {
		t.Errorf("callback error: %v", err)
	}
	// 20 MiB of whitespace ahead of a value: json.Decoder would buffer all of it; the guard passes one byte per run.
	body := strings.Repeat(" ", 20<<20) + `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"T"}}}]}`
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, _, err := run(body); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 1<<20 {
		t.Errorf("20 MiB of whitespace allocated %d bytes", alloc)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// stream is prefix, item(0..n-1), suffix, generated as read (a 20 MiB hostile file without holding it).
func stream(prefix string, n int, item func(int) string, suffix string) io.Reader {
	i, buf := -1, []byte(prefix)
	return readerFunc(func(p []byte) (int, error) {
		for len(buf) == 0 {
			if i++; i > n {
				return 0, io.EOF
			} else if i == n {
				buf = []byte(suffix)
			} else {
				buf = append(buf[:0], item(i)...)
			}
		}
		k := copy(p, buf)
		buf = buf[k:]
		return k, nil
	})
}

// TestImportHeap: hostile 20 MiB files that would OOM an uncapped decoder are refused early, allocating little.
func TestImportHeap(t *testing.T) {
	const size = 20 << 20
	tool := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[`
	ones := strings.Repeat("1", 4096)
	// MiB allocated in all (default 64; -race allocates up to ~8x more). Uncapped: rules-empty ~720 MB, a 20 MiB
	// buffer and error string for bignum, > 100 MB held for rules-tags (its churn is decoding tags; held stays < 8 MiB).
	limit := map[string]uint64{"bignum": 1, "bignum-tool": 1, "bignum-version": 1, "locations-empty": 4, "rules-tags": 96}
	for _, c := range []struct {
		name string
		body io.Reader
		err  string
	}{
		{"rules-empty", stream(tool+`{}`, size/3, func(int) string { return `,{}` }, `]}}}]}`), "more than 20000 rules"},
		{"rules-sameid", stream(tool+`{"id":"a"}`, size/11, func(int) string { return `,{"id":"a"}` }, `]}}}]}`), "more than 20000 rules"},
		{"rules-unique", stream(tool+`{"id":"r"}`, size/18, func(i int) string { return fmt.Sprintf(`,{"id":"r%07d"}`, i) }, `]}}}]}`), "more than 20000 rules"},
		{"bignum", stream(`{"x":`, size/4096, func(int) string { return ones }, `}`), "literal over 64 bytes"},
		{"bignum-tool", stream(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","n":`, size/4096, func(int) string { return ones }, `}}}]}`), "literal over 64 bytes"},
		{"bignum-version", stream(`{"version":`, size/4096, func(int) string { return ones }, `}`), "literal over 64 bytes"},
		{"locations-empty", stream(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","locations":[{}`, size/3,
			func(int) string { return `,{}` }, `]}]}]}`), "over 50000 items"},
		// version and driver.name stay under the caps too (uncapped: a 16 → 32 MiB buffer before the type error)
		{"name-flood", stream(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":[[]`, size/3, func(int) string { return `,[]` }, `]}}}]}`), "over 50000 items"},
		{"version-flood", stream(`{"version":[[]`, size/3, func(int) string { return `,[]` }, `]}`), "over 50000 items"},
		{"rules-tags", stream(tool+`{}`, size/(jsonstream.MaxItems*3/2), func(int) string {
			return `,{"properties":{"tags":[""` + strings.Repeat(`,""`, jsonstream.MaxItems/2) + `]}}`
		},
			`]}}}]}`), "over 8 MiB"},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := Import(c.body, func(string) error { return nil }, func(string, *Rule, *Finding) error { return nil })
		runtime.ReadMemStats(&after)
		var ie *InvalidError
		if !errors.As(err, &ie) || !strings.Contains(err.Error(), c.err) || len(err.Error()) > 200 {
			t.Errorf("%s: %.300v, want %q", c.name, err, c.err)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > cmp.Or(limit[c.name], 64)<<20 {
			t.Errorf("%s allocated %d MiB", c.name, alloc>>20)
		} else {
			t.Logf("%s: %d KiB allocated, %v", c.name, alloc>>10, err)
		}
	}
}
