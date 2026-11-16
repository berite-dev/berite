package sarif

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Limits for an imported SARIF log (D41): it is untrusted input. The body cap (20 MiB) is the caller's.
const (
	MaxResults = 20000
	MaxRules   = 20000 // per run, driver + extensions (D41-02)
	MaxRuns    = 20    // D41-04
	MaxTools   = 10    // distinct tool.driver.name values (D41-04)
	MaxDepth   = 64    // nesting of objects/arrays; real SARIF (codeFlows included) stays under ~15
)

// InvalidError means the log is not usable SARIF 2.1.0; Error() is the message for the client (a 400). It never
// quotes the input or a decoder/network message (D41-02, D41-05); the cause is only for errors.As/Is and the log.
type InvalidError struct {
	msg string
	err error
}

func (e *InvalidError) Error() string { return "invalid SARIF: " + e.msg }
func (e *InvalidError) Unwrap() error { return e.err }

func invalid(format string, a ...any) error { return &InvalidError{msg: fmt.Sprintf(format, a...)} }

// Rule holds the reportingDescriptor fields Berite reads from tool.driver.rules / tool.extensions[].rules.
type Rule struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	HelpURI              string `json:"helpUri"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties    Props `json:"properties"`
	Relationships []struct {
		Target struct {
			ID            string `json:"id"`
			ToolComponent struct {
				Name string `json:"name"`
			} `json:"toolComponent"`
		} `json:"target"`
	} `json:"relationships"` // gosec names its CWE here (target id "22" in toolComponent "CWE")
}

// Props is the part of a property bag Berite reads: CodeQL/Semgrep put CWE tags, precision and
// security-severity (a number, as a string or not) there.
type Props struct {
	Tags             []string        `json:"tags"`
	Precision        string          `json:"precision"`
	Confidence       string          `json:"confidence"`
	SecuritySeverity json.RawMessage `json:"security-severity"`
}

// Severity is security-severity as a number; ok = false if absent or not a number.
func (p *Props) Severity() (float64, bool) {
	f, err := strconv.ParseFloat(strings.Trim(string(p.SecuritySeverity), `"`), 64)
	return f, err == nil && len(p.SecuritySeverity) > 0
}

// Finding is one imported result with the fields Berite reads.
type Finding struct {
	RuleID    string `json:"ruleId"`
	RuleIndex *int   `json:"ruleIndex"`
	Rule      struct {
		ID    string `json:"id"`
		Index *int   `json:"index"`
	} `json:"rule"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"` // text only: message.markdown is never read (D41)
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
				Snippet   struct {
					Text string `json:"text"`
				} `json:"snippet"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          Props             `json:"properties"`
}

// cbErr carries a callback's own error through the walk, so it is not reported as invalid SARIF.
type cbErr struct{ err error }

func (e cbErr) Error() string { return e.err.Error() }

// Import reads a SARIF 2.1.0 log from r one result at a time. Per run it calls run(tool) once its tool is read, then
// res(tool, rule, f) per result (rule = nil if the result names no known rule). tool.driver.name is required and the
// tool must come before the results in each run (every common writer does so; the tool is needed to read them).
// Nesting is capped at MaxDepth and results at MaxResults. Parse and validation errors are *InvalidError (wrapping an
// *http.MaxBytesError if r is a capped body that ran over); callback errors are returned as they are.
func Import(r io.Reader, run func(tool string) error, res func(tool string, rule *Rule, f *Finding) error) error {
	g := &guard{r: r, budget: -1}
	dec := json.NewDecoder(g)
	version, runs, n := "", 0, 0
	tools := map[string]bool{}
	runTool := func(tool string) error {
		if tools[tool] = true; len(tools) > MaxTools {
			return invalid("more than %d tools", MaxTools)
		}
		return run(tool)
	}
	err := jsonstream.Object(dec, func(k string) error {
		switch k {
		case "version":
			return decode(dec, g, &version) // D41-10: under the per-value cap too
		case "runs":
			return jsonstream.Array(dec, func() error {
				if runs++; runs > MaxRuns {
					return invalid("more than %d runs", MaxRuns)
				}
				return importRun(dec, g, runs-1, &n, runTool, res)
			})
		}
		return jsonstream.Skip(dec)
	})
	if err == nil {
		if _, err = dec.Token(); err == io.EOF {
			err = nil
		} else if err == nil {
			err = errors.New("trailing data after the JSON value")
		}
	}
	var cb cbErr
	var ie *InvalidError
	var te *json.UnmarshalTypeError
	var se *json.SyntaxError
	switch {
	case errors.As(err, &cb):
		return cb.err
	case errors.As(err, &ie):
		return err
	case g.rerr != nil: // the body could not be read: 413 or 408 by the caller (errors.As/Is on the cause)
		return &InvalidError{"the upload could not be read to the end", g.rerr}
	case errors.As(err, &te): // its Value can quote a whole number token (D41-02)
		kind, _, _ := strings.Cut(te.Value, " ")
		return &InvalidError{fmt.Sprintf("a %s where %s is expected, near byte %d", kind, te.Type, g.near(dec)), err}
	case errors.As(err, &se):
		return &InvalidError{fmt.Sprintf("malformed JSON near byte %d", g.near(dec)), err}
	case err != nil: // jsonstream's shape errors (they never quote a string), unexpected EOF, trailing data
		return &InvalidError{fmt.Sprintf("%v, near byte %d", err, g.near(dec)), err}
	case version != "2.1.0":
		return invalid("version must be \"2.1.0\"")
	case runs == 0:
		return invalid("runs must hold at least one run")
	}
	return nil
}

// MaxPending caps the JSON bytes of results held back because their run's tool comes after them (Semgrep writes keys
// in alphabetical order: "results" before "tool"), together with the run's rules (held for the whole run, D41-02).
const MaxPending = 8 << 20

func importRun(dec *json.Decoder, g *guard, i int, n *int, run func(string) error, res func(string, *Rule, *Finding) error) error {
	tool, seen := "", false
	byID := map[string]*Rule{}
	var driverRules []*Rule
	var pending []json.RawMessage
	held, rules := 0, 0
	addRule := func(r *Rule, driver bool) error {
		if rules++; rules > MaxRules {
			return invalid("runs[%d]: more than %d rules", i, MaxRules)
		}
		if held += r.size(); held > MaxPending {
			return invalid("runs[%d]: its rules (and results before \"tool\") over %d MiB", i, MaxPending>>20)
		}
		if driver {
			driverRules = append(driverRules, r)
		}
		if _, dup := byID[r.ID]; !dup && r.ID != "" {
			byID[r.ID] = r
		}
		return nil
	}
	emit := func(f *Finding, n int) error {
		id, idx := cmp.Or(f.RuleID, f.Rule.ID), cmp.Or(f.RuleIndex, f.Rule.Index)
		rule := byID[id]
		if rule == nil && idx != nil && *idx >= 0 && *idx < len(driverRules) {
			rule = driverRules[*idx]
		}
		if f.RuleID = cmp.Or(id, ruleID(rule)); f.RuleID == "" {
			return invalid("runs[%d].results[%d]: no ruleId", i, n)
		}
		if err := res(tool, rule, f); err != nil {
			return cbErr{err}
		}
		return nil
	}
	err := jsonstream.Object(dec, func(k string) error {
		switch k {
		case "tool":
			if err := importTool(dec, g, &tool, addRule); err != nil {
				return err
			}
			if strings.TrimSpace(tool) == "" {
				return invalid("runs[%d].tool.driver.name is required", i)
			}
			seen = true
			if err := run(tool); err != nil {
				return cbErr{err}
			}
			for j, raw := range pending { // held as raw JSON: ~3× smaller than decoded
				f := &Finding{}
				if err := json.Unmarshal(raw, f); err != nil {
					return err
				}
				pending[j] = nil
				if err := emit(f, j); err != nil {
					return err
				}
			}
			pending = nil
			return nil
		case "results":
			j := -1
			return jsonstream.Array(dec, func() error {
				j++
				if *n++; *n > MaxResults {
					return invalid("more than %d results", MaxResults)
				}
				if seen {
					f := &Finding{}
					if err := decode(dec, g, f); err != nil {
						return err
					}
					return emit(f, j)
				}
				var raw json.RawMessage
				if err := decode(dec, g, &raw); err != nil {
					return err
				}
				if held += len(raw); held > MaxPending {
					return invalid("runs[%d]: over %d MiB of results before \"tool\"; write \"tool\" first", i, MaxPending>>20)
				}
				pending = append(pending, raw)
				return nil
			})
		}
		return jsonstream.Skip(dec)
	})
	if err == nil && !seen {
		return invalid("runs[%d].tool.driver.name is required", i)
	}
	return err
}

// importTool reads tool.driver.name and the rules of the driver and its extensions (CodeQL keeps query-pack rules in
// tool.extensions[].rules); add keeps each rule.
func importTool(dec *json.Decoder, g *guard, name *string, add func(r *Rule, driver bool) error) error {
	rules := func(driver bool) error {
		return jsonstream.Array(dec, func() error {
			r := &Rule{}
			if err := decode(dec, g, r); err != nil {
				return err
			}
			return add(r, driver)
		})
	}
	component := func(driver bool) error {
		return jsonstream.Object(dec, func(k string) error {
			switch {
			case k == "rules":
				return rules(driver)
			case k == "name" && driver:
				return decode(dec, g, name)
			}
			return jsonstream.Skip(dec)
		})
	}
	return jsonstream.Object(dec, func(k string) error {
		switch k {
		case "driver":
			return component(true)
		case "extensions":
			return jsonstream.Array(dec, func() error { return component(false) })
		}
		return jsonstream.Skip(dec)
	})
}

func ruleID(r *Rule) string {
	if r == nil {
		return ""
	}
	return r.ID
}

// size is roughly the heap a decoded rule holds (struct, strings, tag headers).
func (r *Rule) size() int {
	n := 256 + len(r.ID) + len(r.Name) + len(r.ShortDescription.Text) + len(r.HelpURI) + len(r.DefaultConfiguration.Level) +
		len(r.Properties.Precision) + len(r.Properties.Confidence) + len(r.Properties.SecuritySeverity) + 16*cap(r.Properties.Tags) +
		48*cap(r.Relationships)
	for _, t := range r.Properties.Tags {
		n += len(t)
	}
	for _, rel := range r.Relationships {
		n += len(rel.Target.ID) + len(rel.Target.ToolComponent.Name)
	}
	return n
}

// Per-value caps that keep the decoder's buffer small (measured: 20 MiB of whitespace made the process peak at 97 MB,
// because json.Decoder keeps leading whitespace in its buffer). MaxString bytes per JSON string, MaxValue bytes per
// result or rule (each is decoded whole), MaxLiteral bytes per number/true/false/null (json.Decoder buffers a whole
// token: one 20 MiB number OOM-killed the api, D41-02), MaxItems commas per result or rule (a 2 MiB result of 700,000
// empty locations decodes to ~60 MB).
const (
	MaxString  = 1 << 20
	MaxValue   = 2 << 20
	MaxLiteral = 64
	MaxItems   = 50000
)

// guard sits between the body and the decoder: it fails once the JSON nests deeper than MaxDepth, a string runs over
// MaxString or a literal over MaxLiteral (brackets, quotes and literals counted outside strings), keeps one byte of
// each whitespace run outside strings (insignificant in JSON), and fails a value read under limit() once it runs over
// MaxValue bytes or MaxItems commas. Its own errors are *InvalidError; the body's read error is kept in rerr.
type guard struct {
	r                   io.Reader
	depth, str, lit     int
	inStr, slash, space bool
	budget, items       int   // bytes and commas left for the value being decoded; budget < 0 = no limit
	raw, out            int64 // bytes read from r, bytes passed on
	rerr                error
}

var (
	ErrTooDeep  = &InvalidError{msg: fmt.Sprintf("JSON nested deeper than %d levels", MaxDepth)}
	errString   = &InvalidError{msg: fmt.Sprintf("a JSON string over %d MiB", MaxString>>20)}
	errLiteral  = &InvalidError{msg: fmt.Sprintf("a JSON number or literal over %d bytes", MaxLiteral)}
	errValue    = &InvalidError{msg: fmt.Sprintf("a result or rule over %d MiB", MaxValue>>20)}
	errTooLarge = &InvalidError{msg: fmt.Sprintf("a result or rule with over %d items", MaxItems)}
)

// limit caps the bytes read until unlimit (one dec.Decode of a result or rule; the decoder's read-ahead counts too).
func (g *guard) limit()   { g.budget, g.items = MaxValue, MaxItems }
func (g *guard) unlimit() { g.budget = -1 }

// near is the body offset of the decoder's position, give or take the whitespace the guard dropped in its read-ahead.
func (g *guard) near(dec *json.Decoder) int64 { return g.raw - (g.out - dec.InputOffset()) }

func (g *guard) Read(p []byte) (int, error) {
	if len(p) > 4096 { // small reads: the decoder's read-ahead outside limit() stays small, so the caps hold per value
		p = p[:4096]
	}
	for {
		n, err := g.r.Read(p)
		g.raw += int64(n)
		if err != nil && err != io.EOF {
			g.rerr = err
		}
		w := 0
		for _, c := range p[:n] {
			switch {
			case g.slash:
				g.slash = false
			case g.inStr:
				g.slash, g.inStr = c == '\\', c != '"'
				if g.str++; g.str > MaxString {
					return 0, errString
				}
			case c == '"':
				g.inStr, g.str = true, 0
			case c == ' ' || c == '\t' || c == '\n' || c == '\r':
				g.lit = 0
				if g.space {
					continue
				}
				g.space = true
				p[w] = c
				w++
				continue
			case c == '{' || c == '[':
				if g.depth++; g.depth > MaxDepth {
					return 0, ErrTooDeep
				}
			case c == '}' || c == ']':
				g.depth--
			case c == ',':
				if g.items--; g.budget >= 0 && g.items < 0 {
					return 0, errTooLarge
				}
			case c != ':':
				if g.lit++; g.lit > MaxLiteral {
					return 0, errLiteral
				}
				g.space = false
				p[w] = c
				w++
				continue
			}
			g.lit, g.space = 0, false
			p[w] = c
			w++
		}
		g.out += int64(w)
		if g.budget >= 0 {
			if g.budget -= w; g.budget < 0 {
				return 0, errValue
			}
		}
		if w > 0 || err != nil {
			return w, err
		}
	}
}

// decode reads one value (a result, rule, version or tool name), at most MaxValue bytes of it.
func decode(dec *json.Decoder, g *guard, v any) error {
	g.limit()
	defer g.unlimit()
	return dec.Decode(v)
}
