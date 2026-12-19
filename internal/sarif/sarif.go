// Package sarif stream-parses SARIF 2.1.0 results one at a time, so report size does not drive memory use,
// and writes Berite's SARIF export the same way: one result at a time.
package sarif

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"maps"
	"net/url"
	"strings"

	"github.com/berite-dev/berite/internal/jsonstream"
)

// Result holds the SARIF result fields Berite reads; everything else is skipped without being buffered.
type Result struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type Location struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region Region `json:"region"`
	} `json:"physicalLocation"`
}

type Region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

// URI and Region of the first location ("" / zero if the result has none).
func (r *Result) Location() (string, Region) {
	if len(r.Locations) == 0 {
		return "", Region{}
	}
	l := r.Locations[0].PhysicalLocation
	return l.ArtifactLocation.URI, l.Region
}

// Each calls fn for every result in every run of the SARIF log read from r.
func Each(r io.Reader, fn func(*Result) error) error {
	return jsonstream.Each(r, func(dec *json.Decoder) error {
		var res Result // fresh value: Decode would otherwise merge maps/slices from the previous result
		if err := dec.Decode(&res); err != nil {
			return err
		}
		return fn(&res)
	}, "runs", "results")
}

// Tool is the tool.driver of the export's single run: Berite.
type Tool struct {
	Name, Version, InformationURI string
}

// Source is one scanner that reported a finding, with its own id for it (result.properties.sources).
type Source struct {
	Scanner string `json:"scanner"`
	Version string `json:"version"`
	RuleID  string `json:"ruleId"` // the scanner's native rule / vuln id
}

// Out is one result of Berite's export: one deduped finding.
type Out struct {
	RuleID      string // canonical vuln id, or the secret rule id
	Level       string // error | warning | note
	Message     string
	URI         string   // file relative to the scanned dir (written percent-encoded), or the URL of a dast finding; "" = none
	URL         bool     // URI is a dast URL, written as it is
	Line        int      // 0 = none
	Package     string   // purl of a dependency finding; "" = none
	Fingerprint string   // Berite's finding fingerprint; "" = none
	FixedIn     []string // versions that fix a dependency finding (properties.fixed_in); empty = none known
	Suppressed  string   // the finding is ignored: suppressions[0].justification "<reason>: <note>"; "" = not
	InSource    bool     // the ignore comes from a file in the scanned source (a repo VEX file): suppression kind inSource
	Sources     []Source
	Resource    string         // a cloud finding's resource ARN/id: logicalLocations kind "resource"; "" = none
	Props       map[string]any // more result properties (kev, epss, risk, …); nil = none
}

// FingerprintKey names Berite's value in partialFingerprints (SARIF 3.27.17 recommends "name/vN").
const FingerprintKey = "beriteFingerprint/v1"

const schemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

// Write writes a SARIF 2.1.0 log with one run for tool, encoding each result as it arrives. One run, not one per
// scanner: importers such as DefectDojo take each run's results separately, so a shared finding would double.
// props (nil = none) become the run's properties (coverage_gaps).
func Write(w io.Writer, tool Tool, props map[string]any, results iter.Seq[Out]) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	driver, _ := json.Marshal(map[string]string{"name": tool.Name, "version": tool.Version, "informationUri": tool.InformationURI})
	fmt.Fprintf(bw, `{"version":"2.1.0","$schema":%q,"runs":[{"tool":{"driver":%s},"results":[`, schemaURI, driver)
	first := true
	for o := range results {
		if !first {
			bw.WriteByte(',')
		}
		first = false
		if err := enc.Encode(result(o)); err != nil {
			return err
		}
	}
	bw.WriteString("]")
	if props != nil {
		bw.WriteString(`,"properties":`)
		if err := enc.Encode(props); err != nil {
			return err
		}
	}
	bw.WriteString("}]}\n")
	return bw.Flush()
}

type location struct {
	PhysicalLocation *physical `json:"physicalLocation,omitempty"`
	LogicalLocations []logical `json:"logicalLocations,omitempty"`
}

type physical struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region *region `json:"region,omitempty"`
}

type region struct {
	StartLine int `json:"startLine"`
}

type logical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

func result(o Out) any {
	var loc location
	if o.URI != "" {
		loc.PhysicalLocation = &physical{}
		loc.PhysicalLocation.ArtifactLocation.URI = o.URI
		if !o.URL { // uri is a URI reference: a raw "C#/a.cs" reads back as the file "C"
			loc.PhysicalLocation.ArtifactLocation.URI = (&url.URL{Path: o.URI}).String()
		}
		if o.Line > 0 {
			loc.PhysicalLocation.Region = &region{o.Line}
		}
	}
	if o.Package != "" {
		loc.LogicalLocations = []logical{{FullyQualifiedName: o.Package, Kind: "package"}}
	}
	if o.Resource != "" {
		loc.LogicalLocations = append(loc.LogicalLocations, logical{FullyQualifiedName: o.Resource, Kind: "resource"})
	}
	r := struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             map[string]string `json:"message"`
		Locations           []location        `json:"locations,omitempty"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
		Suppressions        []suppression     `json:"suppressions,omitempty"`
		Properties          map[string]any    `json:"properties,omitempty"`
	}{RuleID: o.RuleID, Level: o.Level, Message: map[string]string{"text": o.Message}}
	if loc.PhysicalLocation != nil || loc.LogicalLocations != nil {
		r.Locations = []location{loc}
	}
	if o.Fingerprint != "" {
		r.PartialFingerprints = map[string]string{FingerprintKey: o.Fingerprint}
	}
	if o.Suppressed != "" { // external: decided in Berite, not in the source; accepted: importers dismiss it
		kind := "external"
		if o.InSource || strings.HasPrefix(o.Suppressed, "ignore_file") { // the repo's .beriteignore, which is in the source
			kind = "inSource"
		}
		r.Suppressions = []suppression{{kind, "accepted", o.Suppressed}}
	}
	r.Properties = map[string]any{} // omitted while empty
	if len(o.Sources) > 0 {
		r.Properties["sources"] = o.Sources
	}
	if len(o.FixedIn) > 0 {
		r.Properties["fixed_in"] = o.FixedIn
	}
	maps.Copy(r.Properties, o.Props)
	return r
}
