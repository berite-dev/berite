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
//go:generate go run gen_betterleaks.go

// gitleaks_rules.json and betterleaks_rules.json: the default rules (MIT) of both secrets scanners at the versions
// they run, from gen_rules.go and gen_betterleaks.go.
var (
	//go:embed gitleaks_rules.json
	rulesJSON []byte
	//go:embed betterleaks_rules.json
	betterleaksJSON []byte
)

// Redacted replaces every masked secret: the marker Berite's stored snippets use too.
const Redacted = "[redacted]"

type rule struct {
	ID          string  `json:"id"`
	Regex       string  `json:"regex"`
	SecretGroup int     `json:"secret_group"`
	Entropy     float64 `json:"entropy"`
	Hash        string  `json:"hash"` // Betterleaks' rule hash
	re          *regexp.Regexp
}

// rules compiles the embedded rules of both scanners once, on the first prompt; TestRules checks they all compile.
var rules = sync.OnceValue(func() []rule {
	var all []rule
	for i, b := range [][]byte{rulesJSON, betterleaksJSON} {
		var f struct{ Rules []rule }
		if err := json.Unmarshal(b, &f); err != nil {
			panic([]string{"gitleaks", "betterleaks"}[i] + "_rules.json: " + err.Error())
		}
		for _, r := range f.Rules {
			if r.Regex != "" { // a path-only rule matches file names, not text
				r.re = regexp.MustCompile(r.Regex)
				all = append(all, r)
			}
		}
	}
	return all
})

// betterleaksIDs maps Betterleaks' rule hashes to rule ids, path-only rules included.
var betterleaksIDs = sync.OnceValue(func() map[string]string {
	var f struct{ Rules []rule }
	if err := json.Unmarshal(betterleaksJSON, &f); err != nil {
		panic("betterleaks_rules.json: " + err.Error())
	}
	m := make(map[string]string, len(f.Rules))
	for _, r := range f.Rules {
		m[r.Hash] = r.ID
	}
	return m
})

// BetterleaksRule is the id of the Betterleaks rule with this rule hash ("" = not one of its default rules).
func BetterleaksRule(hash string) string { return betterleaksIDs()[hash] }

// Mask replaces each secret any rule finds in s, and each of values (Hide), with Redacted. Like the scanners, a rule's
// secret is its secretGroup, or else its first non-empty group, or else the whole match, and a rule with an entropy
// floor skips secrets below it. One pass, so a value a rule covers only in part leaves nothing behind.
// Allowlists and Betterleaks' filters (its entropy checks too) are not applied: hiding a harmless value costs less
// than sending a real one.
func Mask(s string, values ...string) string {
	var spans [][2]int
	for _, r := range rules() {
		spans = append(spans, r.spans(s, true)...)
	}
	return cover(s, spans, values)
}

// MaskRule masks what the rules with this id (one per scanner) match in s around [from, to) (a finding's lines),
// entropy floor or not: the scanner reported that span as a secret. values are hidden in the same pass (Mask). found
// is false when the id is unknown or nothing there matches.
func MaskRule(s, id string, from, to int, values ...string) (out string, found bool) {
	spans := ruleSpans(s, id, from, to)
	return cover(s, spans, values), len(spans) > 0
}

// RuleValues are the secrets MaskRule masks in s.
func RuleValues(s, id string, from, to int) (out []string) {
	for _, sp := range ruleSpans(s, id, from, to) {
		out = append(out, s[sp[0]:sp[1]])
	}
	return out
}

func ruleSpans(s, id string, from, to int) (spans [][2]int) {
	for _, r := range rules() {
		if r.ID != id {
			continue
		}
		for _, sp := range r.spans(s, false) {
			if sp[0] < to && sp[1] > from {
				spans = append(spans, sp)
			}
		}
	}
	return spans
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

// cover replaces the spans (any order, overlaps allowed) and every appearance of values with Redacted, keeping their
// line breaks so the lines around a multi-line secret keep their numbers. A span's value also goes wherever else it
// appears in s (Hide).
func cover(s string, spans [][2]int, values []string) string {
	values = slices.Clip(values) // the caller's slice
	for _, sp := range spans {
		values = append(values, s[sp[0]:sp[1]])
	}
	return replace(s, append(spans, find(s, values)...))
}

// Hide replaces every appearance of each value (4 characters or more) in s with Redacted, keeping its line breaks:
// a secret's value repeated without its key or prefix (a comment, a log line) matches no rule there. One pass over s,
// so a value inside a longer one or inside Redacted can't leave part of the longer one or grow the text.
func Hide(s string, values []string) string { return replace(s, find(s, values)) }

// find is every place in s where one of the values appears, overlapping places of one value joined.
func find(s string, values []string) (spans [][2]int) {
	seen := map[string]bool{}
	for _, v := range values {
		// a value inside Redacted is no secret, and would hit the markers s already has
		if len(v) < 4 || seen[v] || strings.Contains(Redacted, v) {
			continue
		}
		seen[v] = true
		for i, first := 0, len(spans); ; {
			j := strings.Index(s[i:], v)
			if j < 0 {
				break
			}
			if n := len(spans); n > first && spans[n-1][1] > i+j {
				spans[n-1][1] = i + j + len(v)
			} else {
				spans = append(spans, [2]int{i + j, i + j + len(v)})
			}
			i += j + 1
		}
	}
	return spans
}

// replace writes s with each span (any order, overlaps allowed) turned into one Redacted plus its line breaks.
func replace(s string, spans [][2]int) string {
	if len(spans) == 0 {
		return s
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	out, last := make([]byte, 0, len(s)), 0
	for _, sp := range spans {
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
	return string(append(out, s[last:]...))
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
