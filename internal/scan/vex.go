package scan

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// VEX: OpenVEX and CycloneDX VEX documents (untrusted) normalised into vexStatements, applied to
// dependency findings by package URL plus vulnerability id or alias.
const (
	maxVEXBody       = 5 << 20
	maxVEXValues     = 200_000 // JSON objects and arrays, so a small document can't decode into a huge one
	maxVEXItems      = 100_000 // array items in a document: a 3-byte {} or "" decodes to a 16-48 byte value
	maxVEXStatements = 10_000  // after a statement is split into one per package
	maxVEXAliases    = 100     // ids of one vulnerability
	maxVEXNote       = 500     // characters of a justification, note, action or author: the finding's note limit
	maxVEXID         = 256     // characters of a vulnerability id
	maxVEXDocID      = 1 << 10 // bytes: with the asset it stays under Postgres's btree row limit (UNIQUE (asset, doc_id))
	maxVEXStored     = 8 << 20 // bytes of ids, text and ranges a document stores: each package's row holds its statement's again
	maxVEXDocs       = 1_000   // documents per asset, its SBOM's included: a list holds each one's id and author
	maxVEXRange      = 4 << 10 // bytes of a vers range: applying re-parses it per matching finding
)

// vexDoc is one parsed VEX document; Unmatched counts the packages no statement could be made for (a CPE, a
// non-purl id, an unknown bom-ref, a version range that isn't vers).
type vexDoc struct {
	Format     string // openvex | cyclonedx
	DocID      string // OpenVEX @id, CycloneDX serialNumber
	Author     string
	Version    int
	Issued     time.Time // zero = not given
	Statements []vexStatement
	Unmatched  int
	stored     int // bytes of the statements' ids, text and ranges, against maxVEXStored
}

// vexStatement is one status for one package. PURL is normalised by vexPURL: without a version it covers every
// version, or the versions in Range (a vers range).
type vexStatement struct {
	Vulns                       []string // name first, then aliases
	PURL, Range                 string
	Status                      string // not_affected | affected | fixed | under_investigation
	Justification, Note, Action string
	TS                          time.Time
	Source                      string // upload | sbom | the repo file's path
	DocID                       int64  // its vex_document; 0 = a repo file
}

// vexError means the document is not usable VEX; Error() is the message for the client and never quotes the input.
type vexError struct{ msg string }

func (e *vexError) Error() string { return "invalid VEX: " + e.msg }

func invalidVEX(format string, a ...any) error { return &vexError{fmt.Sprintf(format, a...)} }

// The two formats share one struct: only the fields read are decoded, so unknown parts cost no memory.
// shortcut: a key given twice takes its last copy and keys match case-insensitively (encoding/json); refuse
// duplicates once VEX is read from a source less trusted than an admin upload or the target branch.
type vexJSON struct {
	// OpenVEX
	Context    string                  `json:"@context"`
	ID         string                  `json:"@id"`
	Author     string                  `json:"author"`
	Timestamp  string                  `json:"timestamp"`
	Statements vexArray[ovexStatement] `json:"statements"`
	Version    int                     `json:"version"` // both formats
	// CycloneDX
	BOMFormat    string `json:"bomFormat"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
		Authors   []struct {
			Name string `json:"name"`
		} `json:"authors"`
	} `json:"metadata"`
	Components      []cdxRef          `json:"components"`
	Vulnerabilities vexArray[cdxVuln] `json:"vulnerabilities"`
	refs            map[string]string // bom-ref → purl of an uploaded SBOM's components, read by its stream reader
}

// vexArray decodes a JSON array one element at a time and drops the empty ones ({}, or a CycloneDX vulnerability
// without an analysis, which says nothing), so a document of empty entries can't decode into a huge one.
type vexArray[T any] []T

func (a *vexArray[T]) UnmarshalJSON(b []byte) error {
	*a = nil // a key given twice keeps its last copy, as with a plain slice
	dec := json.NewDecoder(bytes.NewReader(b))
	var e, zero T
	return jsonstream.Array(dec, func() error {
		e = zero
		if err := dec.Decode(&e); err != nil {
			return err
		}
		if v, ok := any(&e).(*cdxVuln); reflect.ValueOf(e).IsZero() || ok && v.Analysis.State == "" {
			return nil
		}
		if len(*a) == maxVEXStatements {
			return invalidVEX("more than %d statements", maxVEXStatements)
		}
		*a = append(*a, e)
		return nil
	})
}

type ovexStatement struct {
	Vulnerability struct {
		Name    string   `json:"name"`
		Aliases []string `json:"aliases"`
	} `json:"vulnerability"`
	Products        []ovexProduct `json:"products"`
	Status          string        `json:"status"`
	Justification   string        `json:"justification"`
	ImpactStatement string        `json:"impact_statement"`
	ActionStatement string        `json:"action_statement"`
	StatusNotes     string        `json:"status_notes"`
	Timestamp       string        `json:"timestamp"`
}

type cdxVuln struct {
	ID         string `json:"id"`
	References []struct {
		ID string `json:"id"`
	} `json:"references"`
	Analysis struct {
		State         string   `json:"state"`
		Justification string   `json:"justification"`
		Response      []string `json:"response"`
		Detail        string   `json:"detail"`
		FirstIssued   string   `json:"firstIssued"`
		LastUpdated   string   `json:"lastUpdated"`
	} `json:"analysis"`
	Affects []struct {
		Ref      string `json:"ref"`
		Versions []struct {
			Version string `json:"version"`
			Range   string `json:"range"`
			Status  string `json:"status"`
		} `json:"versions"`
	} `json:"affects"`
}

type ovexProduct struct {
	ID          string `json:"@id"`
	Identifiers struct {
		PURL string `json:"purl"`
	} `json:"identifiers"`
	Subcomponents []ovexProduct `json:"subcomponents"`
}

type cdxRef struct {
	BOMRef     string   `json:"bom-ref"`
	PURL       string   `json:"purl"`
	Components []cdxRef `json:"components"`
}

var (
	vexStatuses = []string{"not_affected", "affected", "fixed", "under_investigation"}
	// CycloneDX analysis states as OpenVEX statuses (Trivy's mapping)
	cdxStates = map[string]string{"not_affected": "not_affected", "false_positive": "not_affected", "resolved": "fixed",
		"resolved_with_pedigree": "fixed", "exploitable": "affected", "in_triage": "under_investigation"}
)

// parseVEX reads one OpenVEX (v0.2.0) or CycloneDX VEX JSON document from r, at most maxVEXBody bytes. received
// stands in for a statement without any timestamp. JSON-LD ids and contexts are never dereferenced. Parse and
// validation errors are *vexError; a failed body read is returned as it is.
func parseVEX(r io.Reader, received time.Time) (*vexDoc, error) {
	g := &jsonstream.Guard{R: io.LimitReader(r, maxVEXBody+1), MaxOpens: maxVEXValues, MaxArrayItems: maxVEXItems}
	dec := json.NewDecoder(g)
	var v vexJSON
	err := dec.Decode(&v)
	if err == nil {
		if _, err = dec.Token(); err == io.EOF {
			return v.doc(received)
		} else if err == nil {
			err = invalidVEX("trailing data after the JSON value")
		}
	}
	var ve *vexError
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case g.Raw > maxVEXBody:
		return nil, invalidVEX("the document is over %d MiB", maxVEXBody>>20)
	case g.ReadErr != nil:
		return nil, g.ReadErr
	case g.Limit != nil:
		return nil, &vexError{g.Limit.Error()}
	case errors.As(err, &ve):
		return nil, err
	case g.First == 0:
		return nil, invalidVEX("the body is empty")
	case g.First == '[':
		return nil, invalidVEX("the document is not a JSON object")
	case errors.As(err, &syn):
		return nil, invalidVEX("malformed JSON near byte %d", g.Near(dec))
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, invalidVEX("the JSON ends early, near byte %d", g.Near(dec))
	case errors.As(err, &typ): // Field is a path of the struct's keys, never document text
		return nil, invalidVEX("wrong JSON type at %s", cmp.Or(typ.Field, "the top level"))
	}
	return nil, invalidVEX("malformed JSON near byte %d", g.Near(dec))
}

func (v *vexJSON) doc(received time.Time) (*vexDoc, error) {
	if v.Version < 0 || v.Version > math.MaxInt32 { // stored as a Postgres integer
		return nil, invalidVEX("version must be 0 to %d", math.MaxInt32)
	}
	d := &vexDoc{Version: v.Version}
	var err error
	switch {
	case v.BOMFormat == "CycloneDX":
		d.Format, d.DocID = "cyclonedx", v.SerialNumber
		if len(v.Metadata.Authors) > 0 {
			d.Author = v.Metadata.Authors[0].Name
		}
		if d.Issued, err = vexTime("metadata.timestamp", v.Metadata.Timestamp); err == nil {
			err = v.cyclonedx(d, cmp.Or(d.Issued, received))
		}
	case strings.HasPrefix(v.Context, "https://openvex.dev/ns"):
		d.Format, d.DocID, d.Author = "openvex", v.ID, v.Author
		if d.Issued, err = vexTime("timestamp", v.Timestamp); err == nil {
			err = v.openvex(d, cmp.Or(d.Issued, received))
		}
	default:
		return nil, invalidVEX("neither OpenVEX nor CycloneDX: no OpenVEX @context and no bomFormat CycloneDX")
	}
	if err != nil {
		return nil, err
	}
	// a timestamp after the document arrived would beat every later statement, the admin's own too
	for i := range d.Statements {
		if d.Statements[i].TS.After(received) {
			d.Statements[i].TS = received
		}
	}
	if d.Issued.After(received) {
		d.Issued = received
	}
	if !plainRef(d.DocID, maxVEXDocID) {
		return nil, invalidVEX("the document id is over %d bytes or has control characters", maxVEXDocID)
	}
	d.Author = clean(d.Author, maxVEXNote)
	return d, nil
}

func (v *vexJSON) openvex(d *vexDoc, issued time.Time) error {
	for i, s := range v.Statements {
		at := "statements[" + strconv.Itoa(i) + "]"
		if !slices.Contains(vexStatuses, s.Status) {
			return invalidVEX("%s.status must be not_affected, affected, fixed or under_investigation", at)
		}
		vulns, err := vexVulns(at+".vulnerability.name", s.Vulnerability.Name, s.Vulnerability.Aliases)
		if err != nil {
			return err
		}
		ts, err := vexTime(at+".timestamp", s.Timestamp)
		if err != nil {
			return err
		}
		st := vexStatement{Vulns: vulns, Status: s.Status, Justification: clean(s.Justification, maxVEXNote),
			Note: clean(cmp.Or(s.ImpactStatement, s.StatusNotes), maxVEXNote), Action: clean(s.ActionStatement, maxVEXNote),
			TS: cmp.Or(ts, issued)}
		if len(s.Products) == 0 {
			d.Unmatched++
		}
		for _, p := range s.Products {
			targets := p.Subcomponents // a product's subcomponents are the packages the statement is about
			if len(targets) == 0 {
				targets = []ovexProduct{p}
			}
			for _, t := range targets {
				purl := t.Identifiers.PURL
				if strings.HasPrefix(t.ID, "pkg:") {
					purl = t.ID
				}
				if err := d.add(st, purl, "", ""); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (v *vexJSON) cyclonedx(d *vexDoc, issued time.Time) error {
	refs := v.refs // bom-ref → purl, nested components included
	if refs == nil {
		refs = map[string]string{}
	}
	var walk func([]cdxRef)
	walk = func(cs []cdxRef) {
		for _, c := range cs {
			if c.BOMRef != "" {
				refs[c.BOMRef] = c.PURL
			}
			walk(c.Components)
		}
	}
	walk(v.Components)
	for i, vu := range v.Vulnerabilities {
		at := "vulnerabilities[" + strconv.Itoa(i) + "]"
		a := vu.Analysis
		if a.State == "" { // a vulnerability without an analysis says nothing about its packages
			continue
		}
		status, ok := cdxStates[a.State]
		if !ok {
			return invalidVEX("%s.analysis.state must be one of not_affected, false_positive, resolved, resolved_with_pedigree, exploitable, in_triage", at)
		}
		var aliases []string
		for _, r := range vu.References {
			aliases = append(aliases, r.ID)
		}
		vulns, err := vexVulns(at+".id", vu.ID, aliases)
		if err != nil {
			return err
		}
		if len(a.Response) > maxVEXAliases {
			return invalidVEX("%s.analysis.response has more than %d entries", at, maxVEXAliases)
		}
		ts, err := vexTime(at+".analysis.lastUpdated", a.LastUpdated)
		if err != nil {
			return err
		}
		first, err := vexTime(at+".analysis.firstIssued", a.FirstIssued)
		if err != nil {
			return err
		}
		just := a.Justification
		if a.State == "false_positive" { // the state is the reason
			just = cmp.Or(just, a.State)
		}
		st := vexStatement{Vulns: vulns, Status: status, Justification: clean(just, maxVEXNote), Note: clean(a.Detail, maxVEXNote),
			Action: clean(strings.Join(a.Response, ", "), maxVEXNote), TS: cmp.Or(ts, first, issued)}
		ignores := status == "not_affected" || status == "fixed"
		if len(vu.Affects) == 0 {
			d.Unmatched++
		}
		for _, af := range vu.Affects {
			ref := af.Ref
			if _, frag, ok := strings.Cut(ref, "#"); ok && strings.HasPrefix(ref, "urn:cdx:") { // a BOM-Link
				if ref, err = url.PathUnescape(frag); err != nil {
					ref = ""
				}
			}
			purl := ref
			if !strings.HasPrefix(ref, "pkg:") {
				purl = refs[ref]
			}
			if len(af.Versions) == 0 {
				if err := d.add(st, purl, "", ""); err != nil {
					return err
				}
				continue
			}
			for _, ver := range af.Versions {
				// a version's own status must agree with the state: an affected one can't take an ignoring state, an
				// unaffected one can't take exploitable or in_triage; no status takes the state's
				if ver.Status != "" && (ver.Status == "unaffected") != ignores || ver.Version == "" && ver.Range == "" {
					d.Unmatched++
					continue
				}
				rng := ver.Range
				if ver.Version != "" { // one or the other, says the spec
					rng = ""
				}
				if err := d.add(st, purl, ver.Version, rng); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// add appends st for the package purl at version, in the vers range rng, or as purl says when both are "". A
// package it can't name (not a valid purl, version or range) is counted unmatched.
func (d *vexDoc) add(st vexStatement, purl, version, rng string) error {
	ok := len(rng) <= maxVEXRange // parsed only under the cap: one 1 MB range allocates ~60 MB
	if ok {
		_, ok = parseVers(rng)
	}
	if !validPURL(purl) || version != "" && !plainRef(version, maxSBOMText) || rng != "" && !ok {
		d.Unmatched++
		return nil
	}
	if len(d.Statements) == maxVEXStatements {
		return invalidVEX("more than %d statements (one per package)", maxVEXStatements)
	}
	for _, v := range st.Vulns {
		d.stored += len(v)
	}
	if d.stored += len(st.Justification) + len(st.Note) + len(st.Action) + len(rng); d.stored > maxVEXStored {
		return invalidVEX("the statements are over %d MiB once split per package", maxVEXStored>>20)
	}
	st.PURL, st.Range = vexPURL(purl), rng
	if version != "" || rng != "" {
		st.PURL, _ = cutVersion(st.PURL)
		if version != "" {
			st.PURL += "@" + vexVersion.Replace(version)
		}
	}
	d.Statements = append(d.Statements, st)
	return nil
}

// vexVulns is a vulnerability's name and aliases, made inert, empty aliases dropped; at names the name in errors.
func vexVulns(at, name string, aliases []string) ([]string, error) {
	if len(aliases) > maxVEXAliases {
		return nil, invalidVEX("%s: more than %d aliases", at, maxVEXAliases)
	}
	ids := []string{clean(name, maxVEXID)}
	if ids[0] == "" {
		return nil, invalidVEX("%s is required", at)
	}
	for _, a := range aliases {
		if a = clean(a, maxVEXID); a != "" {
			ids = append(ids, a)
		}
	}
	return ids, nil
}

// vexTime parses an RFC 3339 timestamp; "" is the zero time.
func vexTime(at, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, invalidVEX("%s is not an RFC 3339 timestamp", at)
	}
	return t, nil
}

// vexPURL normalises a package URL like versionless and keeps its version, percent-decoded then re-encoded by vexVersion.
func vexPURL(purl string) string {
	p, _, _ := strings.Cut(purl, "#")
	p, _, _ = strings.Cut(p, "?")
	_, v := cutVersion(p)
	if u, err := url.PathUnescape(v); err == nil {
		v = vexVersion.Replace(u)
	}
	if v == "" {
		return versionless(purl)
	}
	return versionless(purl) + "@" + v
}

// vexVersion encodes what cutVersion would split a version at, and % so that decoding stays exact.
var vexVersion = strings.NewReplacer("%", "%25", "@", "%40", "/", "%2F")

// cutVersion splits a purl without qualifiers or subpath into the part before its version and the version.
func cutVersion(p string) (base, version string) {
	if i := strings.LastIndexByte(p, '@'); i > strings.LastIndexByte(p, '/') {
		return p[:i], p[i+1:]
	}
	return p, ""
}

// matches: s is about the package base (a normalised purl without its version) at version, and one of ids.
func (s *vexStatement) matches(base, version string, ids []string) bool {
	sb, sv := cutVersion(s.PURL)
	if sb != base || !slices.ContainsFunc(s.Vulns, func(v string) bool {
		return slices.ContainsFunc(ids, func(id string) bool { return strings.EqualFold(id, v) })
	}) {
		return false
	}
	if s.Range != "" {
		rt, _, _ := strings.Cut(strings.TrimPrefix(s.Range, "vers:"), "/")
		pt, _, _ := strings.Cut(strings.TrimPrefix(base, "pkg:"), "/")
		if u, err := url.PathUnescape(version); err == nil { // vers ranges hold decoded versions
			version = u
		}
		return version != "" && strings.EqualFold(rt, pt) && inVers(s.Range, version)
	}
	return sv == "" || sv == version
}

// versionless: s is about every version of its package, or every one from a lower bound up (vers:npm/* or >=0).
func (s *vexStatement) versionless() bool {
	if s.Range == "" {
		_, v := cutVersion(s.PURL)
		return v == ""
	}
	cs, _ := parseVers(s.Range)
	return !slices.ContainsFunc(cs, func(c versConstraint) bool { return c.op[0] == '<' || c.op == "=" })
}

// beats: s wins over best (nil = none yet) by a later timestamp, or the same one and a safer status.
func (s *vexStatement) beats(best *vexStatement) bool {
	return best == nil || s.TS.After(best.TS) || s.TS.Equal(best.TS) && safer(s.Status) < safer(best.Status)
}

func safer(status string) int { return slices.Index(vexSafety, status) }

var vexSafety = []string{"affected", "under_investigation", "fixed", "not_affected"}

// vexIgnore says whether s ignores a finding with ids, and the ignored note: not_affected and fixed ignore, never a
// finding that is malware (a MAL- id), as a vendor can't vouch for a malicious package.
func vexIgnore(s *vexStatement, ids []string) (note string, ignore bool) {
	if s.Status != "not_affected" && s.Status != "fixed" ||
		slices.ContainsFunc(ids, func(id string) bool { return len(id) >= 4 && strings.EqualFold(id[:4], "MAL-") }) {
		return "", false
	}
	if s.Status == "fixed" {
		return clean(strings.Join(slices.DeleteFunc([]string{"fixed", s.Note}, func(x string) bool { return x == "" }), ": "), maxVEXNote), true
	}
	return clean(strings.Join(slices.DeleteFunc([]string{s.Justification, s.Note}, func(x string) bool { return x == "" }), ": "), maxVEXNote), true
}

type versConstraint struct{ op, version string }

// parseVers reads a vers range ("vers:npm/>=1.0.0|<2.0.0", or "vers:npm/*"); ok is false for anything else.
func parseVers(r string) (cs []versConstraint, ok bool) {
	rest, found := strings.CutPrefix(r, "vers:")
	_, list, slash := strings.Cut(rest, "/")
	if !found || !slash || list == "" {
		return nil, false
	}
	if list == "*" {
		return nil, true
	}
	for _, c := range strings.Split(list, "|") {
		c = strings.TrimSpace(c)
		op := ""
		for _, o := range []string{">=", "<=", "!=", "<", ">", "="} {
			if strings.HasPrefix(c, o) {
				op = o
				break
			}
		}
		v, err := url.PathUnescape(strings.TrimSpace(c[len(op):]))
		if err != nil || v == "" || v == "*" {
			return nil, false
		}
		cs = append(cs, versConstraint{cmp.Or(op, "="), v})
	}
	return cs, true
}

// inVers reports whether version is in the vers range r, by the vers spec's algorithm with cmpVersion ordering;
// an invalid range contains nothing.
func inVers(r, version string) bool {
	cs, ok := parseVers(r)
	if !ok {
		return false
	}
	if cs == nil { // *
		return true
	}
	var bounds []versConstraint
	for _, c := range cs {
		switch {
		case c.op == "=" && cmpVersion(version, c.version) == 0:
			return true
		case c.op == "!=" && cmpVersion(version, c.version) == 0:
			return false
		case c.op != "=" && c.op != "!=":
			bounds = append(bounds, c)
		}
	}
	slices.SortFunc(bounds, func(a, b versConstraint) int { return cmpVersion(a.version, b.version) })
	sat := func(c versConstraint) bool {
		d := cmpVersion(version, c.version)
		return c.op == "<" && d < 0 || c.op == "<=" && d <= 0 || c.op == ">" && d > 0 || c.op == ">=" && d >= 0
	}
	lower := func(c versConstraint) bool { return c.op[0] == '>' }
	if len(bounds) == 1 {
		return sat(bounds[0])
	}
	for i := 0; i+1 < len(bounds); i++ {
		c, n := bounds[i], bounds[i+1]
		switch {
		case i == 0 && !lower(c) && sat(c), i+2 == len(bounds) && lower(n) && sat(n), lower(c) && !lower(n) && sat(c) && sat(n):
			return true
		}
	}
	return false
}
