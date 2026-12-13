package ai

import (
	_ "embed"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:generate go run gen_rules.go

// gitleaks_rules.json: Gitleaks' default rules (MIT) at the version the secrets scanner runs, from gen_rules.go.
//
//go:embed gitleaks_rules.json
var rulesJSON []byte

// Redacted replaces every masked secret: the marker Berite's stored snippets use too.
const Redacted = "[redacted]"

type rule struct {
	ID          string  `json:"id"`
	Regex       string  `json:"regex"`
	SecretGroup int     `json:"secret_group"`
	Entropy     float64 `json:"entropy"`
	re          *regexp.Regexp
}

// rules compiles the embedded rules once, on the first prompt; TestRules checks they all compile.
var rules = sync.OnceValue(func() []rule {
	var f struct{ Rules []rule }
	if err := json.Unmarshal(rulesJSON, &f); err != nil {
		panic("gitleaks_rules.json: " + err.Error())
	}
	for i := range f.Rules {
		f.Rules[i].re = regexp.MustCompile(f.Rules[i].Regex)
	}
	return f.Rules
})

// Mask replaces each secret any rule finds in s with Redacted. Like Gitleaks, a rule's secret is its secretGroup, or
// else its first non-empty group, or else the whole match, and a rule with an entropy floor skips secrets below it.
// Allowlists are not applied: hiding a harmless value costs less than sending a real one.
func Mask(s string) string {
	var spans [][2]int
	for _, r := range rules() {
		spans = append(spans, r.spans(s, true)...)
	}
	return cover(s, spans)
}

// MaskRule masks what the rule with this id matches in s around [from, to) (a finding's lines), entropy floor or
// not: the scanner reported that span as a secret. found is false when the id is unknown or nothing there matches.
func MaskRule(s, id string, from, to int) (out string, found bool) {
	i := slices.IndexFunc(rules(), func(r rule) bool { return r.ID == id })
	if i < 0 {
		return s, false
	}
	var spans [][2]int
	for _, sp := range rules()[i].spans(s, false) {
		if sp[0] < to && sp[1] > from {
			spans = append(spans, sp)
		}
	}
	return cover(s, spans), len(spans) > 0
}

func (r rule) spans(s string, entropy bool) (out [][2]int) {
	for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
		sp := [2]int{m[0], m[1]}
		if g := r.SecretGroup; g > 0 && 2*g+1 < len(m) && m[2*g] >= 0 {
			sp = [2]int{m[2*g], m[2*g+1]}
		} else if g == 0 {
			for j := 2; j+1 < len(m); j += 2 {
				if m[j] >= 0 && m[j+1] > m[j] {
					sp = [2]int{m[j], m[j+1]}
					break
				}
			}
		}
		if sp[1] > sp[0] && (!entropy || r.Entropy == 0 || shannon(s[sp[0]:sp[1]]) >= r.Entropy) {
			out = append(out, sp)
		}
	}
	return out
}

// cover replaces the spans (any order, overlaps allowed) with Redacted, keeping their line breaks so the lines
// around a multi-line secret keep their numbers. A span's value also goes wherever else it appears in s (Hide).
func cover(s string, spans [][2]int) string {
	if len(spans) == 0 {
		return s
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	out, last := make([]byte, 0, len(s)), 0
	var values []string
	for _, sp := range spans {
		values = append(values, s[sp[0]:sp[1]])
		if sp[1] <= last {
			continue
		}
		if sp[0] >= last {
			out = append(append(out, s[last:sp[0]]...), Redacted...)
		} else {
			sp[0] = last // overlaps the previous span: one Redacted for both
		}
		out = append(out, strings.Repeat("\n", strings.Count(s[sp[0]:sp[1]], "\n"))...)
		last = sp[1]
	}
	return Hide(string(append(out, s[last:]...)), values)
}

// Hide replaces every other appearance of each value (4 characters or more) in s with Redacted, keeping its line
// breaks: a secret's value repeated without its key or prefix (a comment, a log line) matches no rule there.
func Hide(s string, values []string) string {
	for _, v := range values {
		if len(v) >= 4 {
			s = strings.ReplaceAll(s, v, Redacted+strings.Repeat("\n", strings.Count(v, "\n")))
		}
	}
	return s
}

// shannon is the Shannon entropy of s in bits per byte, as Gitleaks computes it for its entropy floors.
func shannon(s string) float64 {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	e := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			e -= p * math.Log2(p)
		}
	}
	return e
}
