package scan

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// SBOM import: POST /v1/imports with a CycloneDX JSON, SPDX JSON or CSV body someone else made (untrusted). The api keeps only
// each component's type, group, name, version, purl, CPE and licences (import_component) and queues a scan of type sbom on
// the asset sbom://<product>; the worker hands the matchers Berite's re-encoded copy, never the upload.
const (
	maxSBOMBody       = 50 << 20
	maxSBOMComponents = 100_000 // after flattening nested components; Syft's SPDX export dies at 200,000 in its 1 GiB
	maxSBOMText       = 512     // characters of a group, name, version or licence id
	maxSBOMRef        = 2 << 10 // bytes of a purl, CPE or SPDXID
	maxSBOMLicenses   = 32      // per component
	// The worker holds Grant's report whole (one entry per component and licence), so these bound its memory.
	maxSBOMNameText  = 8 << 20 // bytes of all groups, names and versions
	maxSBOMLicText   = 4 << 20 // bytes of all licences
	maxSBOMLicTotal  = 100_000 // licence ids in all components (Grant splits an expression into its ids)
	maxSBOMDescribed = 100     // packages an SPDX document describes
	maxSBOMProduct   = 200     // characters of the product in the asset name
)

// sbomDoc is what an import learnt about the SBOM, stored as scan.sbom. describes (SPDX) are the SPDXIDs of the
// packages the document is about: the first one names the product, and none of them is a component.
type sbomDoc struct {
	Format      string `json:"format"`       // CycloneDX | SPDX | CSV
	SpecVersion string `json:"spec_version"` // 1.4-1.7 | 2.2, 2.3 | none
	Product     string `json:"product"`
	Version     string `json:"version"` // of the product, as the SBOM gives it; not in the asset
	Components  int    `json:"components"`
	WithoutPURL int    `json:"without_purl"` // the operating system aside: Grype reads the distro from it, no package
	describes   []string
	vex         *vexJSON // CycloneDX: its vulnerabilities with an analysis (embedded VEX); nil = none
	ignored     []string // CSV: the columns Berite doesn't know, for the answer
}

// sbomComponent is one normalised component; ref is its SPDXID (SPDX only), group its CycloneDX group (an npm scope,
// a Maven groupId).
type sbomComponent struct {
	typ, group, name, version, purl, cpe, ref string
	licenses                                  []string
}

// sbomError means the upload is not a usable SBOM; Error() is the message for the client (a 400) and never quotes
// the input.
type sbomError struct{ msg string }

func (e *sbomError) Error() string { return "invalid SBOM: " + e.msg }

func invalidSBOM(format string, a ...any) error { return &sbomError{fmt.Sprintf(format, a...)} }

var errSPDX3 = invalidSBOM("SPDX 3 is not supported yet; export SPDX 2.3 JSON")

// cdxTypes are CycloneDX 1.6's component types; anything else (and an SPDX purpose without one) becomes library.
var cdxTypes = []string{"application", "framework", "library", "container", "platform", "operating-system", "device", "device-driver",
	"firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}

// addErr carries the caller's own error (a DB write) through the walk, so it is not reported as an invalid SBOM.
type addErr struct{ err error }

func (e addErr) Error() string { return e.err.Error() }

// normaliseSBOM reads a CycloneDX (format "CycloneDX", JSON 1.4-1.7) or SPDX ("SPDX", JSON 2.2/2.3) SBOM from r one
// component at a time and calls add for each, nested CycloneDX components included. Only strings are decoded and
// only the fields above are read: URLs, hashes, properties (Trivy's source package aside) and the dependency graph are
// skipped unread. Parse and
// validation errors are *sbomError; a failed body read is returned as it is (413/408 by the caller).
func normaliseSBOM(r io.Reader, format string, add func(*sbomComponent) error) (*sbomDoc, error) {
	if format == "CSV" {
		return csvSBOM(r, add)
	}
	g := &jsonstream.Guard{R: r}
	p := &sbomReader{dec: json.NewDecoder(g), g: g, add: add}
	doc := &sbomDoc{Format: format}
	var err error
	if format == "SPDX" {
		err = p.spdx(doc)
	} else {
		err = p.cyclonedx(doc)
	}
	if err == nil {
		if _, err = p.dec.Token(); err == io.EOF {
			if len(p.vex.Vulnerabilities) > 0 {
				p.vex.BOMFormat, doc.vex = "CycloneDX", &p.vex
			}
			return doc, nil
		} else if err == nil {
			err = invalidSBOM("trailing data after the JSON value")
		}
	}
	var se *sbomError
	var ae addErr
	var syn *json.SyntaxError
	switch {
	case errors.As(err, &ae):
		return nil, ae.err
	case g.ReadErr != nil:
		return nil, g.ReadErr
	case g.First == 0:
		return nil, invalidSBOM("the body is empty")
	case g.First != '{' && g.First != '[':
		return nil, invalidSBOM("not JSON: XML and SPDX tag-value are not supported; export CycloneDX or SPDX JSON")
	case g.Limit != nil:
		return nil, invalidSBOM("%s", g.Limit)
	case errors.As(err, &se):
		return nil, err
	case errors.As(err, &syn):
		return nil, invalidSBOM("malformed JSON near byte %d", g.Near(p.dec))
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return nil, invalidSBOM("the JSON ends early, near byte %d", g.Near(p.dec))
	}
	return nil, invalidSBOM("%v, near byte %d", err, g.Near(p.dec)) // jsonstream's shape errors never quote a string
}

type sbomReader struct {
	dec *json.Decoder
	g   *jsonstream.Guard
	n   int // components emitted
	// totals against maxSBOMNameText, maxSBOMLicText and maxSBOMLicTotal
	nameText, licText, lics int
	// SPDX packages whose purl failed validPURL, as {SPDXID, path}: only a described one may (spdxPackage)
	badPURL [][2]string
	add     func(*sbomComponent) error
	vex     vexJSON // CycloneDX: the embedded VEX, and the bom-refs it may name
	refText int     // bytes of vex.refs, against maxSBOMNameText
}

func (p *sbomReader) cyclonedx(doc *sbomDoc) error {
	var format string
	err := p.object("the SBOM", []string{"bomFormat", "specVersion", "metadata", "components", "serialNumber", "version", "vulnerabilities"}, func(k string) (err error) {
		switch k {
		case "bomFormat":
			format, err = p.str(k)
		case "specVersion":
			doc.SpecVersion, err = p.str(k)
		case "serialNumber":
			p.vex.SerialNumber, err = p.str(k)
		case "version":
			if p.g.Decode(p.dec, &p.vex.Version) != nil {
				return invalidSBOM("version must be an integer")
			}
		case "vulnerabilities": // embedded VEX: only those with an analysis are kept, at most a VEX document's size
			i, held, items := -1, int64(0), 0
			return jsonstream.Array(p.dec, func() error {
				i++
				var v cdxVuln
				from := p.dec.InputOffset()
				switch {
				case p.g.Decode(p.dec, &v) != nil:
					return invalidSBOM("vulnerabilities[%d] is not a CycloneDX vulnerability", i)
				case v.Analysis.State == "":
					return nil
				case len(p.vex.Vulnerabilities) == maxVEXStatements:
					return invalidSBOM("more than %d vulnerabilities with an analysis (VEX)", maxVEXStatements)
				}
				if held += p.dec.InputOffset() - from; held > maxVEXBody {
					return invalidSBOM("vulnerabilities with an analysis (VEX) over %d MiB", maxVEXBody>>20)
				}
				// a VEX document's array items: a 3-byte {} version is a 48-byte struct
				items += len(v.References) + len(v.Analysis.Response) + len(v.Affects)
				for _, a := range v.Affects {
					items += len(a.Versions)
				}
				if items > maxVEXItems {
					return invalidSBOM("vulnerabilities with an analysis (VEX) over %d items", maxVEXItems)
				}
				p.vex.Vulnerabilities = append(p.vex.Vulnerabilities, v)
				return nil
			})
		case "metadata":
			return p.object("metadata", []string{"component", "timestamp", "authors"}, func(k string) error {
				switch k {
				case "timestamp":
					p.vex.Metadata.Timestamp, err = p.str("metadata.timestamp")
					return err
				case "authors":
					if p.g.Decode(p.dec, &p.vex.Metadata.Authors) != nil {
						return invalidSBOM("metadata.authors must be an array of objects")
					}
					return nil
				}
				c, err := p.cdxComponent("metadata.component") // the product itself, not one of its components
				if c != nil {
					doc.Product, doc.Version = imageTag(c.typ, c.name, c.version)
				}
				return err
			})
		case "components":
			return p.cdxComponents("components")
		}
		return err
	})
	switch {
	case err != nil:
		return err
	case format != "CycloneDX":
		return invalidSBOM(`bomFormat must be "CycloneDX"`)
	case !slices.Contains([]string{"1.4", "1.5", "1.6", "1.7"}, doc.SpecVersion):
		return invalidSBOM("specVersion must be 1.4, 1.5, 1.6 or 1.7")
	}
	return nil
}

// imageTag gives an SBOM subject's product and version. Trivy names an image name:tag (or name@digest) and gives no
// version: the tag is the version, so a new tag is a version of the same product.
func imageTag(typ, name, version string) (string, string) {
	if j := strings.LastIndexByte(name, '/') + 1; typ == "container" && version == "" {
		if i := j + strings.IndexAny(name[j:], ":@"); i > j {
			return name[:i], name[i+1:]
		}
	}
	return name, version
}

func (p *sbomReader) cdxComponents(at string) error {
	i := -1
	return jsonstream.Array(p.dec, func() error {
		i++
		c, err := p.cdxComponent(at + "[" + strconv.Itoa(i) + "]")
		switch {
		case err != nil:
			return err
		case c.typ == "file": // not a package, no matcher reads it (Syft lists every file it hashed)
			return nil
		case c.name == "":
			return invalidSBOM("%s[%d].name is required", at, i)
		}
		return p.emit(c)
	})
}

func (p *sbomReader) cdxComponent(at string) (*sbomComponent, error) {
	c := &sbomComponent{}
	var bomRef string
	var src [4]string // Trivy's source package, as trivySrc names it
	err := p.object(at, []string{"type", "group", "name", "version", "purl", "cpe", "licenses", "components", "bom-ref", "properties"}, func(k string) (err error) {
		switch k {
		case "properties": // only Trivy's source package is read; a value that is no string is skipped
			return jsonstream.Array(p.dec, func() error {
				var pr struct{ Name, Value string }
				var te *json.UnmarshalTypeError
				if err := p.g.Decode(p.dec, &pr); err != nil && !errors.As(err, &te) {
					return err
				}
				if i := slices.Index(trivySrc, pr.Name); i >= 0 {
					src[i] = pr.Value
				}
				return nil
			})
		case "bom-ref":
			bomRef, err = p.str(at + ".bom-ref")
		case "type":
			c.typ, err = p.str(at + ".type")
		case "group":
			c.group, err = p.str(at + ".group")
		case "name":
			c.name, err = p.str(at + ".name")
		case "version":
			c.version, err = p.str(at + ".version")
		case "purl":
			c.purl, err = p.str(at + ".purl")
		case "cpe":
			c.cpe, err = p.str(at + ".cpe")
		case "licenses":
			c.licenses, err = p.cdxLicenses(at)
		case "components":
			err = p.cdxComponents(at + ".components")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if at == "metadata.component" { // the product itself is never matched, and an image's purl encodes its / (pkg:oci/a%2Fb)
		c.purl = ""
	}
	if err := sbomCheck(at+".", c); err != nil {
		return nil, err
	}
	c.purl = trivyUpstream(c.purl, c.name, c.version, src)
	// A VEX statement may name a component by a bom-ref that is no purl. shortcut: past the names' budget or
	// maxSBOMComponents refs (file components are never counted) they are not kept, and such statements count as unmatched.
	if bomRef != "" && c.purl != "" && !strings.HasPrefix(bomRef, "pkg:") && len(p.vex.refs) < maxSBOMComponents &&
		p.refText+len(bomRef)+len(c.purl) <= maxSBOMNameText {
		if p.vex.refs == nil {
			p.vex.refs = map[string]string{}
		}
		p.vex.refs[bomRef], p.refText = c.purl, p.refText+len(bomRef)+len(c.purl)
	}
	return c, nil
}

// cdxLicenses reads licenses[]: each entry's license.id, else license.name, or its expression.
func (p *sbomReader) cdxLicenses(at string) ([]string, error) {
	var ls []string
	err := jsonstream.Array(p.dec, func() error {
		if len(ls) == maxSBOMLicenses {
			return invalidSBOM("%s has more than %d licences", at, maxSBOMLicenses)
		}
		var id, name, expr string
		err := p.object(at+".licenses[]", []string{"license", "expression"}, func(k string) (err error) {
			if k == "expression" {
				expr, err = p.str(at + ".licenses[].expression")
				return err
			}
			return p.object(at+".licenses[].license", []string{"id", "name"}, func(k string) (err error) {
				if k == "id" {
					id, err = p.str(at + ".licenses[].license.id")
				} else {
					name, err = p.str(at + ".licenses[].license.name")
				}
				return err
			})
		})
		ls = append(ls, cmp.Or(id, name, expr))
		return err
	})
	return ls, err
}

func (p *sbomReader) spdx(doc *sbomDoc) error {
	version := ""
	err := p.object("the SBOM", []string{"spdxVersion", "documentDescribes", "packages", "relationships", "@context", "@graph"}, func(k string) (err error) {
		switch k {
		case "@context", "@graph":
			return errSPDX3
		case "spdxVersion":
			if version, err = p.str(k); strings.HasPrefix(version, "SPDX-3") {
				return errSPDX3
			}
		case "documentDescribes":
			return jsonstream.Array(p.dec, func() error {
				id, err := p.str("documentDescribes[]")
				if err != nil {
					return err
				}
				return describe(doc, id)
			})
		case "packages":
			i := -1
			return jsonstream.Array(p.dec, func() error {
				i++
				return p.spdxPackage("packages[" + strconv.Itoa(i) + "]")
			})
		case "relationships":
			return jsonstream.Array(p.dec, func() error {
				var from, typ, to string
				err := p.object("relationships[]", []string{"spdxElementId", "relationshipType", "relatedSpdxElement"}, func(k string) (err error) {
					switch k {
					case "spdxElementId":
						from, err = p.str("relationships[].spdxElementId")
					case "relationshipType":
						typ, err = p.str("relationships[].relationshipType")
					default:
						to, err = p.str("relationships[].relatedSpdxElement")
					}
					return err
				})
				switch {
				case err != nil:
					return err
				case from == "SPDXRef-DOCUMENT" && typ == "DESCRIBES":
					return describe(doc, to)
				case to == "SPDXRef-DOCUMENT" && typ == "DESCRIBED_BY":
					return describe(doc, from)
				}
				return nil
			})
		}
		return err
	})
	switch {
	case err != nil:
		return err
	case version != "SPDX-2.2" && version != "SPDX-2.3":
		return invalidSBOM("spdxVersion must be SPDX-2.2 or SPDX-2.3")
	}
	for _, b := range p.badPURL {
		if !slices.Contains(doc.describes, b[0]) {
			return invalidSBOM("%s.purl is not a valid package URL", b[1])
		}
	}
	doc.SpecVersion = strings.TrimPrefix(version, "SPDX-")
	return nil
}

// describe adds a described SPDXID; one no package can have (too long, control characters) is dropped.
func describe(doc *sbomDoc, id string) error {
	switch {
	case !plainRef(id, maxSBOMRef) || slices.Contains(doc.describes, id):
		return nil
	case len(doc.describes) == maxSBOMDescribed:
		return invalidSBOM("the SBOM describes more than %d packages", maxSBOMDescribed)
	}
	doc.describes = append(doc.describes, id)
	return nil
}

func (p *sbomReader) spdxPackage(at string) error {
	c := &sbomComponent{}
	var concluded, declared string
	err := p.object(at, []string{"SPDXID", "name", "versionInfo", "externalRefs", "licenseConcluded", "licenseDeclared", "primaryPackagePurpose"}, func(k string) (err error) {
		switch k {
		case "SPDXID":
			c.ref, err = p.str(at + ".SPDXID")
		case "name":
			c.name, err = p.str(at + ".name")
		case "versionInfo":
			c.version, err = p.str(at + ".versionInfo")
		case "licenseConcluded":
			concluded, err = p.str(at + ".licenseConcluded")
		case "licenseDeclared":
			declared, err = p.str(at + ".licenseDeclared")
		case "primaryPackagePurpose":
			c.typ, err = p.str(at + ".primaryPackagePurpose")
		case "externalRefs": // the first purl and the first CPE
			return jsonstream.Array(p.dec, func() error {
				var typ, loc string
				err := p.object(at+".externalRefs[]", []string{"referenceType", "referenceLocator"}, func(k string) (err error) {
					if k == "referenceType" {
						typ, err = p.str(at + ".externalRefs[].referenceType")
					} else {
						loc, err = p.str(at + ".externalRefs[].referenceLocator")
					}
					return err
				})
				switch {
				case err != nil:
					return err
				case typ == "purl" && c.purl == "":
					c.purl = loc
				case (typ == "cpe23Type" || typ == "cpe22Type") && c.cpe == "":
					c.cpe = loc
				}
				return nil
			})
		}
		return err
	})
	if err != nil {
		return err
	}
	if len(c.ref) > maxSBOMRef {
		return invalidSBOM("%s.SPDXID is over %d bytes", at, maxSBOMRef)
	}
	if !plainRef(c.ref, maxSBOMRef) {
		return invalidSBOM("%s.SPDXID has control characters", at)
	}
	// The described package is the product, which is never matched, and an image's own purl encodes its /
	// (pkg:oci/%2Fw%2Fimg.tar). SPDX may name it after its packages, so a bad purl is dropped here and refused at the
	// end unless the document describes this package; more of them than it may describe can't all be.
	if c.purl != "" && c.ref != "" && len(c.purl) <= maxSBOMRef && !validPURL(c.purl) && len(p.badPURL) < maxSBOMDescribed {
		p.badPURL = append(p.badPURL, [2]string{c.ref, at})
		c.purl = ""
	}
	// OPERATING-SYSTEM → operating-system: SPDX purposes and CycloneDX types share their names
	c.licenses = []string{concluded, declared}
	if err := sbomCheck(at+".", c); err != nil {
		return err
	}
	if c.name == "" {
		return invalidSBOM("%s.name is required", at)
	}
	return p.emit(c)
}

func (p *sbomReader) emit(c *sbomComponent) error {
	if p.n++; p.n > maxSBOMComponents {
		return invalidSBOM("more than %d components", maxSBOMComponents)
	}
	p.nameText += len(c.group) + len(c.name) + len(c.version)
	for _, l := range c.licenses {
		p.licText += len(l)
		p.lics += len(licenceIDs(l))
	}
	switch {
	case p.nameText > maxSBOMNameText:
		return invalidSBOM("names and versions over %d MiB in total", maxSBOMNameText>>20)
	case p.licText > maxSBOMLicText:
		return invalidSBOM("licences over %d MiB in total", maxSBOMLicText>>20)
	case p.lics > maxSBOMLicTotal:
		return invalidSBOM("more than %d licences in all components", maxSBOMLicTotal)
	}
	if err := p.add(c); err != nil {
		return addErr{err}
	}
	return nil
}

// object reads one object (null = empty) and calls fn for each of keys, skipping the others. A key given twice is
// refused: tools disagree on which copy wins.
func (p *sbomReader) object(at string, keys []string, fn func(k string) error) error {
	var seen uint64
	return jsonstream.Object(p.dec, func(k string) error {
		i := slices.Index(keys, k)
		if i < 0 {
			return jsonstream.Skip(p.dec)
		}
		if seen&(1<<i) != 0 {
			return invalidSBOM("%s: duplicate key %q", at, k) // k is one of keys
		}
		seen |= 1 << i
		return fn(k)
	})
}

// str reads a string (null = ""); any other value is refused before the decoder buffers it.
func (p *sbomReader) str(at string) (string, error) {
	t, err := p.dec.Token()
	if err != nil || t == nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", invalidSBOM("%s must be a string", at)
	}
	return s, nil
}

// sbomCheck normalises a component in place: text made inert and capped, purl and CPE checked, the type one of
// cdxTypes, licences without NOASSERTION/NONE, sorted and unique. at goes before a field's name in errors.
func sbomCheck(at string, c *sbomComponent) (err error) {
	if c.group, err = sbomText(at+"group", c.group); err != nil {
		return err
	}
	if c.name, err = sbomText(at+"name", c.name); err != nil {
		return err
	}
	if c.version, err = sbomText(at+"version", c.version); err != nil {
		return err
	}
	for _, f := range []struct {
		name, v string
		ok      func(string) bool
		what    string
	}{{"purl", c.purl, validPURL, "a valid package URL"}, {"cpe", c.cpe, validCPE, "a valid CPE"}} {
		if len(f.v) > maxSBOMRef {
			return invalidSBOM("%s%s is over %d bytes", at, f.name, maxSBOMRef)
		}
		if f.v != "" && !f.ok(f.v) {
			return invalidSBOM("%s%s is not %s", at, f.name, f.what)
		}
	}
	// the purl spec makes the type case-insensitive; every lookup after this one is by the lower-case type
	if typ, rest, ok := strings.Cut(strings.TrimPrefix(c.purl, "pkg:"), "/"); ok {
		c.purl = "pkg:" + strings.ToLower(typ) + "/" + rest
	}
	if c.typ = strings.ToLower(c.typ); !slices.Contains(cdxTypes, c.typ) {
		c.typ = "library"
	}
	ls := []string{}
	for _, l := range c.licenses {
		// the cap is per id: Debian's libc6 is one expression of 33 ids, 749 characters
		l = strings.TrimSpace(inert(l))
		for _, id := range licenceIDs(l) {
			if utf8.RuneCountInString(id) > maxSBOMText {
				return invalidSBOM("%slicenses: a licence is over %d characters", at, maxSBOMText)
			}
		}
		if l != "" && !strings.EqualFold(l, "NOASSERTION") && !strings.EqualFold(l, "NONE") {
			ls = append(ls, l)
		}
	}
	slices.Sort(ls)
	c.licenses = slices.Compact(ls)
	return nil
}

// spdxExpression: a licence with an operator is an SPDX expression (else an id or a name, spaces and all).
func spdxExpression(l string) bool {
	return strings.Contains(l, " OR ") || strings.Contains(l, " AND ") || strings.Contains(l, " WITH ")
}

// licenceIDs are the ids of an SPDX expression, each of which Grant reports, or the licence itself.
func licenceIDs(l string) []string {
	if !spdxExpression(l) {
		return []string{l}
	}
	return slices.DeleteFunc(strings.FieldsFunc(l, func(r rune) bool { return unicode.IsSpace(r) || r == '(' || r == ')' }),
		func(s string) bool { return s == "AND" || s == "OR" || s == "WITH" })
}

func sbomText(at, s string) (string, error) {
	if s = strings.TrimSpace(inert(s)); utf8.RuneCountInString(s) > maxSBOMText {
		return "", invalidSBOM("%s is over %d characters", at, maxSBOMText)
	}
	return s, nil
}

// plainRef: at most n bytes of valid UTF-8 without control, format (bidi, zero-width) or other invisible characters,
// so a purl, CPE or SPDXID is stored and shown as it reads.
func plainRef(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	})
}

var purlType = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.+-]*$`)

// validPURL: pkg:<type>/<namespace and name>[@version][?qualifiers][#subpath] with no "." or ".." path segment
// (percent-decoded too) in the name or the subpath, so nothing that reads it as a path leaves its namespace, and
// no decoded segment hides a control, invisible or invalid UTF-8 character.
func validPURL(s string) bool {
	rest, ok := strings.CutPrefix(s, "pkg:")
	typ, rest, slash := strings.Cut(rest, "/")
	if !ok || !slash || !purlType.MatchString(typ) || !plainRef(s, maxSBOMRef) {
		return false
	}
	rest, sub, _ := strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	segs := strings.Split(rest, "/")
	if sub = strings.Trim(sub, "/"); sub != "" { // the spec ignores a subpath's leading and trailing /
		segs = append(segs, strings.Split(sub, "/")...)
	}
	for _, seg := range segs {
		// an encoded / or \ would make one segment several to whatever decodes it as a path
		if u, err := url.PathUnescape(seg); err != nil || u == "." || u == ".." || u == "" || strings.ContainsAny(u, `/\`) || !plainRef(u, maxSBOMRef) {
			return false
		}
	}
	return true
}

func validCPE(s string) bool {
	return (strings.HasPrefix(s, "cpe:2.3:") || strings.HasPrefix(s, "cpe:/")) && plainRef(s, maxSBOMRef)
}

// orNull is s, or SQL NULL for "".
func orNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// sbomProduct checks a product name for the asset sbom://<product>: 1-200 characters, none of them control or
// invisible (bidi, zero-width), no leading or trailing space and no leading / (it would read as a path).
func sbomProduct(s string) error {
	if s == "" || utf8.RuneCountInString(s) > maxSBOMProduct || s != strings.TrimSpace(inert(s)) || strings.ContainsAny(s, "\n\t") || strings.HasPrefix(s, "/") {
		return errors.New("name must be 1-200 characters without control characters, leading or trailing spaces or a leading /")
	}
	return nil
}

// sbomAsset is the asset of an SBOM import. The product's version is not in it, so the next version's SBOM fixes
// what the last one had; "://" never occurs in a path, image ref or repo asset.
func sbomAsset(product string) string { return "sbom://" + product }

var (
	errSBOMNoProduct  = errors.New("give ?name=: this SBOM names no product")
	errSBOMBadProduct = errors.New("give ?name=: the SBOM's product name is not usable (1-200 characters, no control characters, no leading /)")
	errSBOMTaken      = errors.New("this SBOM names an existing product, ")
	errSBOMNew        = errors.New(notYours)
	// Content-Types of SBOM formats Berite can't read yet. shortcut: JSON 2.x/1.x only; add XML/tag-value/SPDX 3 when a
	// real vendor file needs it.
	unsupportedSBOM = map[string]string{
		"application/vnd.cyclonedx+xml": "CycloneDX XML is not supported; export CycloneDX JSON",
		"text/spdx":                     "SPDX tag-value is not supported; export SPDX 2.3 JSON",
		"application/ld+json":           "SPDX 3 is not supported yet; export SPDX 2.3 JSON",
	}
)

// importSBOM handles POST /v1/imports[?name=<product>] with a CycloneDX JSON, SPDX JSON or CSV body (≤ 50 MiB): 202 {"id",
// "status", "product", "components", "without_purl"} (CSV: and "ignored_columns"); 400 an invalid SBOM, bad parameters, no
// product or, without ?name=, a product that already has an SBOM scan; 403 for a new product, except for Admins and Team
// leads; 413 over 50 MiB.
// The product is ?name=, else the SBOM's own (CycloneDX metadata.component, the package an SPDX document describes; a CSV has none).
func (s *Service) importSBOM(w http.ResponseWriter, r *http.Request, format string) {
	q := r.URL.Query()
	if q.Has("path") || q.Has("repo_id") || q.Has("ref") {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "an SBOM import takes name, not path, repo_id or ref"})
		return
	}
	name := q.Get("name")
	if q.Has("name") {
		if err := sbomProduct(name); err != nil {
			web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if s.refused(w, r, sbomAsset(name), false, auth.Lead) { // before the upload
			return
		}
	}
	body := http.MaxBytesReader(w, r.Body, maxSBOMBody)
	select {
	case importSlot <- struct{}{}:
		defer func() { <-importSlot }()
	default:
		w.Header().Set("Retry-After", "10")
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": "another import is running; retry later"})
		return
	}
	timeout := 2 * importReadTimeout // 50 MiB, not SARIF's 20
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(timeout))
	rc.SetWriteDeadline(time.Now().Add(timeout + 30*time.Second))
	ctx := r.Context()
	var id int64
	var doc *sbomDoc
	err := auth.Change(ctx, s.Pool, func(tx pgx.Tx) (l auth.Line, err error) {
		// Staged first: the scan row needs the product, and SPDX names it (DESCRIBES) after its packages.
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE sbom_upload (type text, grp text, name text, version text, purl text, cpe text, licenses text[], ref text)
			ON COMMIT DROP`); err != nil {
			return l, err
		}
		var rows [][]any
		size := 0
		flush := func() error {
			_, err := tx.CopyFrom(ctx, pgx.Identifier{"sbom_upload"}, []string{"type", "grp", "name", "version", "purl", "cpe", "licenses", "ref"}, pgx.CopyFromRows(rows))
			rows, size = rows[:0], 0
			return err
		}
		if doc, err = normaliseSBOM(body, format, func(c *sbomComponent) error {
			rows = append(rows, []any{c.typ, c.group, c.name, c.version, orNull(c.purl), orNull(c.cpe), c.licenses, c.ref})
			size += len(c.group) + len(c.name) + len(c.version) + len(c.purl) + len(c.cpe) + len(c.ref) + 100
			for _, l := range c.licenses {
				size += len(l) + 16
			}
			if len(rows) >= 1000 || size >= 1<<20 { // a batch of big components would hold most of the 50 MiB
				return flush()
			}
			return nil
		}); err != nil {
			return l, err
		}
		if err := flush(); err != nil {
			return l, err
		}
		if len(doc.describes) > 0 {
			var typ string
			if err := tx.QueryRow(ctx, `SELECT type, name, version FROM sbom_upload WHERE ref = ANY($1) ORDER BY array_position($1, ref) LIMIT 1`,
				doc.describes).Scan(&typ, &doc.Product, &doc.Version); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return l, err
			}
			doc.Product, doc.Version = imageTag(typ, doc.Product, doc.Version)
		}
		switch {
		case name != "":
			doc.Product = name
		case doc.Product == "":
			return l, errSBOMNoProduct
		case sbomProduct(doc.Product) != nil:
			return l, errSBOMBadProduct
		}
		// Only ?name= may add to a product: a vendor's SBOM naming another product would close its findings.
		if name == "" {
			if ok, err := mayUse(ctx, tx, sbomAsset(doc.Product), false, auth.Lead); err != nil {
				return l, err
			} else if !ok {
				return l, errSBOMNew
			}
			var taken bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan WHERE path = $1 AND type = 'sbom')`, sbomAsset(doc.Product)).Scan(&taken); err != nil {
				return l, err
			}
			if taken {
				return l, fmt.Errorf("%w%s; pass ?name=%[2]s to add a version of it", errSBOMTaken, doc.Product)
			}
		}
		// Duplicates staged once; the described packages are the product, and SPDX FILE packages no matcher reads.
		if err := tx.QueryRow(ctx, `WITH c AS (SELECT DISTINCT type, grp, name, version, purl, cpe, licenses FROM sbom_upload WHERE ref <> ALL($3) AND type <> 'file'),
			s AS (INSERT INTO scan (path, scanner, type, sbom) SELECT $1, $2, 'sbom', jsonb_strip_nulls(jsonb_build_object('format', $4::text, 'spec_version', nullif($5::text, ''),
				'product', $6::text, 'version', $7::text, 'components', count(*), 'without_purl', count(*) FILTER (WHERE purl IS NULL AND type <> 'operating-system'))) FROM c RETURNING id, sbom),
			i AS (INSERT INTO import_component (scan_id, type, grp, name, version, purl, cpe, licenses) SELECT s.id, c.* FROM s, c)
			SELECT id, (sbom->>'components')::int, (sbom->>'without_purl')::int FROM s`,
			sbomAsset(doc.Product), strings.Join([]string{grype.name, osv.name, grant.name}, ","), append([]string{}, doc.describes...),
			doc.Format, doc.SpecVersion, doc.Product, doc.Version).Scan(&id, &doc.Components, &doc.WithoutPURL); err != nil {
			return l, err
		}
		// The product's VEX is its latest SBOM's: an earlier one's goes, also when this one has none.
		if _, err := tx.Exec(ctx, `DELETE FROM vex_document WHERE asset = $1 AND source = 'sbom'`, sbomAsset(doc.Product)); err != nil {
			return l, err
		}
		if doc.vex != nil {
			d, err := doc.vex.doc(time.Now())
			if err != nil {
				return l, err
			}
			d.DocID = cmp.Or(d.DocID, "sbom scan "+strconv.FormatInt(id, 10))
			if err := vexRoom(ctx, tx, sbomAsset(doc.Product), d); err != nil { // as an upload: the product's uploads are counted
				return l, fmt.Errorf("the SBOM's VEX: %w", err)
			}
			// an upload that already holds the id stays; this document is then not stored
			if _, err := storeVEX(ctx, tx, sbomAsset(doc.Product), "sbom", &id, d); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return l, err
			}
		}
		return auth.Line{Action: "import.add", Thing: s.thing(sbomAsset(doc.Product)), Detail: map[string]any{"scan": id, "format": format, "components": doc.Components}},
			queue.Enqueue(ctx, tx, JobKind, map[string]int64{"scan_id": id})
	})
	var se *sbomError
	var ve *vexError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		web.JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "SBOM body over 50 MiB"})
	case errors.Is(err, os.ErrDeadlineExceeded):
		web.JSON(w, http.StatusRequestTimeout, map[string]string{"error": fmt.Sprintf("upload too slow: the body must arrive within %d s", int(timeout.Seconds()))})
	case errors.As(err, &se), errors.As(err, &ve), errors.Is(err, errSBOMNoProduct), errors.Is(err, errSBOMBadProduct), errors.Is(err, errSBOMTaken),
		errors.Is(err, errVEXFull):
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, errSBOMNew):
		web.JSON(w, http.StatusForbidden, map[string]string{"error": notYours})
	case err != nil:
		slog.Error("sbom import", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	default:
		w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
		out := map[string]any{"id": id, "status": "queued", "product": doc.Product, "components": doc.Components, "without_purl": doc.WithoutPURL}
		if format == "CSV" {
			out["ignored_columns"] = append([]string{}, doc.ignored...)
		}
		web.JSON(w, http.StatusAccepted, out)
	}
}

// grypeOnly are the purl types Grype matches by package that OSV-Scanner doesn't read (OS packages); with osvTypes,
// every other purl type is matched by no database here (by its CPE at most), so it is a coverage gap.
var grypeOnly = map[string]bool{"apk": true, "deb": true, "rpm": true}

const (
	noPURLReason        = "has no package URL, so it was not matched by package name and version (by its CPE at most, if it has one)"
	purlTypeReason      = "no vulnerability database here matches this package URL type, so these were not matched by package name and version (by their CPE at most)"
	sbomNoLicenseReason = "this SBOM has no license data, so the licenses of its components were not checked and their earlier license findings stay open"
	sbomDropWarning     = "This SBOM lists %d components%s, the last one listed %d. Findings missing from it were marked fixed."
)

// runSBOM matches an SBOM import of the product asset (sbom://<product>), offline: Berite's normalised CycloneDX
// (stored from the staged components, or for a rescan copied from scan from) goes to Grype + OSV-Scanner and Grant,
// and is exported as CycloneDX, SPDX and SARIF. The SBOM is the whole product, so finish fixes what it no longer lists;
// a big drop in components, or in those that can be checked, against the product's last SBOM gets a visible warning.
func (s *Service) runSBOM(ctx context.Context, scanID int64, asset string, from int64) error {
	var doc sbomDoc
	if err := s.Pool.QueryRow(ctx, "SELECT sbom FROM scan WHERE id = $1", scanID).Scan(&doc); err != nil {
		return err
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	sbom := filepath.Join(blob, "sbom.cdx.json")
	if err := s.storeSBOM(ctx, scanID, from, &doc, sbom); err != nil { // first: a scan that fails later keeps it for its rescan
		return err
	}
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil {
		return err
	}
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	steps(ctx).start(syft.title)
	if err := s.spdx(ctx, blob, doc.Version); err != nil {
		return err
	}
	steps(ctx).end(syft.title)
	f, err := os.Open(sbom)
	if err != nil {
		return err
	}
	inv, err := sbomInventory(f, nil)
	f.Close()
	if err != nil {
		return err
	}
	queueUpsert, flush := s.upserter(ctx, scanID, "", asset)
	// The SBOM has no files: a finding's file is the whole of it.
	q := func(u up) error {
		u.file = cmp.Or(u.file, ".")
		return queueUpsert(u)
	}
	var m merger
	osvGaps, eolGaps, err := s.match(ctx, sbom, dbUser, m.add)
	if err != nil {
		return err
	}
	raw, deps := m.raw, m.findings()
	gr := grant
	spec := docker.Spec{User: "65534:65534", Mounts: []docker.Mount{{Type: "bind", Source: sbom, Target: "/in/sbom.cdx.json", ReadOnly: true}, docker.Tmp}}
	var reps []licReport
	steps(ctx).start(gr.title)
	if err := s.sandboxed(ctx, &gr, spec, func(r io.Reader) error {
		return parseGrant(r, func(l licReport) { reps = append(reps, l) })
	}); err != nil {
		return err
	}
	steps(ctx).end(gr.title)
	// A copy stored before the product was written as a file has Grant list the product: it is no package of itself
	hasData := map[string]bool{"": inv.licensed}
	hits, licGaps := licenseFindings(reps, hasData, s.LicenseDeny, map[string]bool{"\x00" + doc.Product: true})
	for i := range licGaps {
		licGaps[i].File, licGaps[i].Ecosystem, licGaps[i].Reason = ".", "", sbomNoLicenseReason // the whole SBOM, not Grant's file and package type
	}
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := s.queueDeps(asset, deps, q, nil); err != nil {
		return err
	}
	// Licence hits are queued with their purls from a second read of the stored SBOM: holding every hit's upsert and
	// purl at once costs a big SBOM's worker its memory. Grant names a scoped npm package @scope/name and gives a
	// Maven groupId apart, so both are keyed group/name@version, as sbomInventory reads them.
	nameKey := func(l licReport) string {
		k := l.name + "@" + l.version
		if l.group != "" {
			k = l.group + "/" + k
		}
		return k
	}
	byKey := map[string][]licHit{}
	for _, l := range hits {
		k := nameKey(l.licReport)
		byKey[k] = append(byKey[k], l)
	}
	var unsure []int64 // license findings of components this SBOM lists without one
	if len(licGaps) > 0 {
		names, listed := newListedLicenses(), newListedLicenses()
		for _, l := range reps {
			names.add("", nameKey(l), l, hasData)
			listed.add(".", "pkg:generic/"+nameKey(l), l, hasData) // as put below for one without a purl
		}
		if f, err = os.Open(sbom); err != nil {
			return err
		}
		_, err = sbomInventory(f, func(key, purl string) error {
			if names.lost("", key) {
				listed.add(".", purl, licReport{}, nil)
			}
			return nil
		})
		f.Close()
		if err != nil {
			return err
		}
		if unsure, err = s.unsureFindings(ctx, asset, []string{"license"}, listed.lost); err != nil {
			return err
		}
	}
	put := func(purl string, ls []licHit) error {
		for _, l := range ls {
			raw++
			if err := q(s.licenseUp(asset, purl, l)); err != nil {
				return err
			}
		}
		return nil
	}
	if len(byKey) > 0 {
		if f, err = os.Open(sbom); err != nil {
			return err
		}
		_, err = sbomInventory(f, func(key, purl string) error {
			ls, ok := byKey[key]
			delete(byKey, key)
			if !ok {
				return nil
			}
			return put(purl, ls)
		})
		f.Close()
		if err != nil {
			return err
		}
	}
	for key, ls := range byKey { // a component without a purl gets the purl spec's type for "no package ecosystem"
		if err := put("pkg:generic/"+key, ls); err != nil {
			return err
		}
	}
	if err := flush(); err != nil {
		return err
	}
	vexGaps, err := s.scanVEX(ctx, scanID, asset, asset, nil) // uploads and the VEX embedded in the product's last SBOM
	if err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, asset, osvGaps); err != nil {
		return err
	}
	if err := s.keepUnsure(ctx, scanID, unsure); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	// Before finish: if it fails, the warning stays on a failed scan rather than missing from a done one.
	var prev, prevChecked *int
	err = s.Pool.QueryRow(ctx, `SELECT (sbom->>'components')::int, (sbom->>'components')::int - (sbom->>'without_purl')::int FROM scan
		WHERE path = $1 AND type = 'sbom' AND status = 'done' AND id < $2 ORDER BY id DESC LIMIT 1`, asset, scanID).Scan(&prev, &prevChecked)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	extra := map[string]any{"previous_components": prev} // null: the product's first SBOM
	// Either number counts: a component that lost its package URL closes findings as a missing one does, and a missing one
	// without a package URL may have been matched by its CPE.
	if checked := doc.Components - doc.WithoutPURL; prev != nil && (doc.Components*2 < *prev || prevChecked != nil && checked*2 < *prevChecked) {
		n, last, which := doc.Components, *prev, ""
		if n*2 >= last { // they are there, without their package URLs
			n, last, which = checked, *prevChecked, " that can be checked"
		}
		extra["warning"] = strings.Replace(fmt.Sprintf(sbomDropWarning, n, which, last), " 1 components", " 1 component", 1)
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE scan SET sbom = sbom || $2 WHERE id = $1", scanID, extra); err != nil {
		return err
	}
	return s.finish(ctx, scanID, asset, raw, nil, slices.Concat(inv.gaps, osvGaps, eolGaps, licGaps, vexGaps))
}

// storeSBOM writes the scan's sbom.cdx.json: from the staged components of an upload, which are deleted then, or for a
// rescan (from > 0) as a copy of scan from's.
func (s *Service) storeSBOM(ctx context.Context, scanID, from int64, doc *sbomDoc, dst string) error {
	// An upload with no staged components left is a retry after its copy was written. Any other file there is a past
	// scan's with the same id: a recreated or restored DB restarts ids, the blob dir keeps them. A rescan always re-copies.
	keep := false
	if from == 0 && doc.Components > 0 {
		if err := s.Pool.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM import_component WHERE scan_id = $1)", scanID).Scan(&keep); err != nil {
			return err
		}
	}
	if _, err := os.Stat(dst); !keep || errors.Is(err, fs.ErrNotExist) {
		err = writeFile(dst, func(w io.Writer) error {
			if from > 0 {
				f, err := os.Open(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(from, 10), "sbom.cdx.json"))
				if errors.Is(err, fs.ErrNotExist) {
					return &classErr{"sbom_missing", fmt.Errorf("%w: scan %d has no stored SBOM to re-match", queue.ErrNoRetry, from)}
				} else if err != nil {
					return err
				}
				defer f.Close()
				_, err = io.Copy(w, f)
				return err
			}
			rows, err := s.Pool.Query(ctx, `SELECT type, grp, name, version, coalesce(purl, ''), coalesce(cpe, ''), licenses FROM import_component
				WHERE scan_id = $1 ORDER BY name, version, purl`, scanID)
			if err != nil {
				return err
			}
			defer rows.Close()
			return writeCDX(w, doc, func() (*sbomComponent, error) {
				if !rows.Next() {
					return nil, rows.Err()
				}
				c := &sbomComponent{}
				return c, rows.Scan(&c.typ, &c.group, &c.name, &c.version, &c.purl, &c.cpe, &c.licenses)
			})
		})
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := os.Chmod(dst, 0o644); err != nil { // the matchers run as the vuln DB's owner
		return err
	}
	_, err := s.Pool.Exec(ctx, "DELETE FROM import_component WHERE scan_id = $1", scanID)
	return err
}

// cdxLicense is one CycloneDX licence choice: a name or an expression.
type cdxLicense struct {
	License    *cdxLicenseName `json:"license,omitempty"`
	Expression string          `json:"expression,omitempty"`
}

type cdxLicenseName struct {
	Name string `json:"name"`
}

var spdxID = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

// notRefChars are what SPDX's LicenseRef-<idstring> may not hold.
var notRefChars = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// bareDistro finds an OS purl whose distro qualifier is only a version (Trivy writes apk purls so): Grype reads
// <id>-<version> and otherwise matches none of the SBOM's OS packages, so writeCDX puts the namespace (the id) in front.
// The namespace must look like a distro id, so it can't carry & or = into the qualifiers.
var bareDistro = regexp.MustCompile(`^(pkg:(?:apk|deb|rpm)/([a-z0-9][a-z0-9._-]*)/[^?#]*\?(?:[^#]*&)?distro=)([0-9])`)

// trivySrc are the CycloneDX properties Trivy writes an OS package's source package in: name, version, release, epoch.
var trivySrc = []string{"aquasecurity:trivy:SrcName", "aquasecurity:trivy:SrcVersion", "aquasecurity:trivy:SrcRelease", "aquasecurity:trivy:SrcEpoch"}

// trivyUpstream adds Trivy's source package src to an apk/deb/rpm purl as Syft writes it (upstream=glibc, or
// upstream=util-linux%402.41.5-0 when the versions differ too): Grype matches distro advisories by the source
// package and reads it only there. A purl with an upstream, or that would turn invalid or too long, is kept as it is.
func trivyUpstream(purl, name, version string, src [4]string) string {
	typ, _, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "/")
	if src[0] == "" || src[0] == name || (typ != "apk" && typ != "deb" && typ != "rpm") || strings.Contains(purl, "upstream=") {
		return purl
	}
	up, srcVersion := src[0], src[1]
	if src[2] != "" {
		srcVersion += "-" + src[2]
	}
	if src[3] != "" && src[3] != "0" {
		srcVersion = src[3] + ":" + srcVersion
	}
	if src[1] != "" && srcVersion != version {
		up += "@" + srcVersion
	}
	base, sub, hasSub := strings.Cut(purl, "#")
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	out := base + sep + "upstream=" + url.QueryEscape(up)
	if hasSub {
		out += "#" + sub
	}
	if len(out) > maxSBOMRef || !validPURL(out) {
		return purl
	}
	return out
}

// writeCDX writes the minimal CycloneDX 1.6 the matchers read: the product as metadata.component, then each component
// next returns (nil at the end) with only type, group, name, version, purl, CPE and licences. Nothing else of the
// upload. Without its group a scoped npm package is matched as its unscoped namesake (@types/ws as ws).
func writeCDX(w io.Writer, doc *sbomDoc, next func() (*sbomComponent, error)) error {
	bw := bufio.NewWriter(w)
	// type file, as Syft writes a folder: Syft's SPDX export names only a file or container product, else "unknown"
	product, _ := json.Marshal(map[string]string{"type": "file", "name": doc.Product, "version": doc.Version})
	fmt.Fprintf(bw, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":%s},"components":[`, product)
	enc := json.NewEncoder(bw)
	for n := 0; ; n++ {
		c, err := next()
		if err != nil {
			return err
		}
		if c == nil {
			break
		}
		out := struct {
			Type     string       `json:"type"`
			Group    string       `json:"group,omitempty"`
			Name     string       `json:"name"`
			Version  string       `json:"version,omitempty"`
			PURL     string       `json:"purl,omitempty"`
			CPE      string       `json:"cpe,omitempty"`
			Licenses []cdxLicense `json:"licenses,omitempty"`
		}{Type: c.typ, Group: c.group, Name: c.name, Version: c.version, PURL: bareDistro.ReplaceAllString(c.purl, "${1}${2}-${3}"), CPE: c.cpe}
		// CycloneDX 1.6 takes a list of licences or exactly one expression, so any expression takes in all the licences
		if slices.ContainsFunc(c.licenses, spdxExpression) {
			parts := make([]string, len(c.licenses))
			for i, l := range c.licenses {
				switch {
				case spdxExpression(l) && len(c.licenses) > 1:
					parts[i] = "(" + l + ")"
				case spdxExpression(l) || spdxID.MatchString(l):
					parts[i] = l
				default: // a name is no SPDX term; a LicenseRef is
					parts[i] = "LicenseRef-" + notRefChars.ReplaceAllString(l, "-")
				}
			}
			out.Licenses = []cdxLicense{{Expression: strings.Join(parts, " AND ")}}
		} else {
			for _, l := range c.licenses { // a name: the schema's id takes only SPDX list ids, and the reader keeps no list
				out.Licenses = append(out.Licenses, cdxLicense{License: &cdxLicenseName{Name: l}})
			}
		}
		if n > 0 {
			bw.WriteByte(',')
		}
		if err := enc.Encode(out); err != nil {
			return err
		}
	}
	bw.WriteString("]}\n")
	return bw.Flush()
}

// sbomInv is what runSBOM needs from its stored SBOM besides the matchers: the coverage gaps (components no
// database here matches by package) and whether any component has a licence (else Grant's whole list is one
// licences gap).
type sbomInv struct {
	gaps     []coverageGap
	licensed bool
}

// sbomInventory stream-reads a CycloneDX SBOM's components: one vulnerabilities gap for those without a purl (the
// operating system aside: Grype reads it as the distro) and one for the purl types neither matcher reads. purl (nil:
// none) gets each component's [group/]name@version and purl, if it has one, as it is read.
func sbomInventory(r io.Reader, purl func(key, purl string) error) (inv sbomInv, err error) {
	at := map[string]int{} // reason → its gap in inv.gaps
	err = jsonstream.Each(r, func(dec *json.Decoder) error {
		var c struct {
			Type, Group, Name, Version, PURL string
			Licenses                         []json.RawMessage
		}
		if err := dec.Decode(&c); err != nil {
			return err
		}
		if g := grantGroup(c.Group, c.Name, c.PURL); g != "" { // the key runSBOM matches Grant's group/name to
			c.Name = g + "/" + c.Name
		}
		inv.licensed = inv.licensed || len(c.Licenses) > 0
		typ, _, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "/")
		if purl != nil && c.PURL != "" {
			if err := purl(c.Name+"@"+c.Version, c.PURL); err != nil {
				return err
			}
		}
		if c.PURL == "" && c.Type == "operating-system" || c.PURL != "" && (osvTypes[typ] != "" || grypeOnly[typ]) {
			return nil
		}
		// One gap for all unread purl types, not one each: the uploader picks the types, so their number is unbounded.
		eco, reason := typ[:min(len(typ), 64)], purlTypeReason
		name := eco + "/" + c.Name
		if c.PURL == "" {
			eco, reason, name = "", noPURLReason, c.Name
		}
		i, ok := at[reason]
		if !ok {
			i, at[reason] = len(inv.gaps), len(inv.gaps)
			inv.gaps = append(inv.gaps, coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: eco, Examples: []string{}, Reason: reason})
		}
		if g := &inv.gaps[i]; g.Ecosystem != eco {
			g.Ecosystem = "mixed"
		}
		if inv.gaps[i].Count++; len(inv.gaps[i].Examples) < 5 {
			inv.gaps[i].Examples = addName(inv.gaps[i].Examples, nil, name)
		}
		return nil
	}, "components")
	return inv, err
}
