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

// Limits for an imported SARIF log: it is untrusted input. The body cap (20 MiB) is the caller's.
const (
	MaxResults = 20000
	MaxRules   = 20000 // per run, driver + extensions
	MaxRuns    = 20
	MaxTools   = 10 // distinct tool.driver.name values
)

// InvalidError means the log is not usable SARIF 2.1.0; Error() is the message for the client (a 400). It never
// quotes the input or a decoder/network message; the cause is only for errors.As/Is and the log.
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
		Text string `json:"text"` // text only: message.markdown is never read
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
// Nesting is capped at jsonstream.MaxDepth and results at MaxResults. Parse and validation errors are *InvalidError (wrapping an
// *http.MaxBytesError if r is a capped body that ran over); callback errors are returned as they are.
func Import(r io.Reader, run func(tool string) error, res func(tool string, rule *Rule, f *Finding) error) error {
	g := &jsonstream.Guard{R: r}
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
			return g.Decode(dec, &version) // under the per-value cap too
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
	case g.Limit != nil:
		return &InvalidError{g.Limit.Error(), g.Limit}
	case errors.As(err, &ie):
		return err
	case g.ReadErr != nil: // the body could not be read: 413 or 408 by the caller (errors.As/Is on the cause)
		return &InvalidError{"the upload could not be read to the end", g.ReadErr}
	case errors.As(err, &te): // its Value can quote a whole number token
		kind, _, _ := strings.Cut(te.Value, " ")
		return &InvalidError{fmt.Sprintf("a %s where %s is expected, near byte %d", kind, te.Type, g.Near(dec)), err}
	case errors.As(err, &se):
		return &InvalidError{fmt.Sprintf("malformed JSON near byte %d", g.Near(dec)), err}
	case err != nil: // jsonstream's shape errors (they never quote a string), unexpected EOF, trailing data
		return &InvalidError{fmt.Sprintf("%v, near byte %d", err, g.Near(dec)), err}
	case version != "2.1.0":
		return invalid("version must be \"2.1.0\"")
	case runs == 0:
		return invalid("runs must hold at least one run")
	}
	return nil
}

// MaxPending caps the JSON bytes of results held back because their run's tool comes after them (Semgrep writes keys
// in alphabetical order: "results" before "tool"), together with the run's rules (held for the whole run).
const MaxPending = 8 << 20

func importRun(dec *json.Decoder, g *jsonstream.Guard, i int, n *int, run func(string) error, res func(string, *Rule, *Finding) error) error {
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
					if err := g.Decode(dec, f); err != nil {
						return err
					}
					return emit(f, j)
				}
				var raw json.RawMessage
				if err := g.Decode(dec, &raw); err != nil {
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
func importTool(dec *json.Decoder, g *jsonstream.Guard, name *string, add func(r *Rule, driver bool) error) error {
	rules := func(driver bool) error {
		return jsonstream.Array(dec, func() error {
			r := &Rule{}
			if err := g.Decode(dec, r); err != nil {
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
				return g.Decode(dec, name)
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
