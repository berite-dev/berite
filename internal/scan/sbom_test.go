package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readSBOMString runs the normaliser on body and returns what it emitted.
func readSBOMString(t *testing.T, format, body string) (*sbomDoc, []sbomComponent, error) {
	t.Helper()
	var got []sbomComponent
	doc, err := normaliseSBOM(strings.NewReader(body), format, func(c *sbomComponent) error {
		got = append(got, *c)
		return nil
	})
	return doc, got, err
}

func cdx(components string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"acme-gateway","version":"2.4.1"}},"components":[` + components + `]}`
}

func spdx(packages, rest string) string {
	return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"doc","packages":[` + packages + `]` + rest + `}`
}

// libc6Licence is libc6's licenseDeclared in Syft's SPDX of a Debian 13 image.
const libc6Licence = "BSD-2-Clause AND LicenseRef-BSD-3-clause-Berkeley AND LicenseRef-BSD-3-clause-Carnegie AND LicenseRef-BSD-3-clause-Oracle AND " +
	"LicenseRef-BSD-3-clause-WIDE AND LicenseRef-BSD-like-Spencer AND BSL-1.0 AND LicenseRef-CORE-MATH AND LicenseRef-Carnegie AND LicenseRef-DEC AND " +
	"FSFAP AND GPL-2.0-only AND GPL-2.0-or-later AND LicenseRef-GPL-2--with-link-exception AND GPL-3.0-only AND GPL-3.0-or-later AND LicenseRef-IBM AND " +
	"ISC AND LicenseRef-Inner-Net AND LGPL-2.0-only AND LGPL-2.0-or-later AND LGPL-2.1-only AND LGPL-2.1-or-later AND " +
	"LicenseRef-LGPL-2.1--with-link-exception AND LGPL-3.0-only AND LGPL-3.0-or-later AND LicenseRef-MIT-like-Lord AND LicenseRef-PCRE AND SunPro AND " +
	"Unicode-DFS-2016 AND LicenseRef-Univ-Coimbra AND LicenseRef-public-domain"

// TestReadSBOMValid: the shapes the pinned Syft and Trivy write, and the normalisation rules (file components
// dropped, nested ones flattened, licence ids/expressions kept without NOASSERTION, the first purl and CPE).
func TestReadSBOMValid(t *testing.T) {
	file := func(name string) string {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	lodash := sbomComponent{typ: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20",
		cpe: "cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:node.js:*:*", licenses: []string{"MIT"}}
	app := sbomComponent{typ: "library", name: "app", version: "1.0.0", purl: "pkg:npm/app@1.0.0", cpe: "cpe:2.3:a:app:app:1.0.0:*:*:*:*:*:*:*", licenses: []string{}}
	for _, c := range []struct {
		name, format, body string
		doc                sbomDoc
		want               []sbomComponent
	}{
		{"syft cyclonedx 1.7 (file component dropped)", "CycloneDX", file("sbom-syft.cdx.json"),
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.7", Product: "/src"}, []sbomComponent{app, lodash}},
		{"syft spdx 2.3 (described root last, DESCRIBES at the end)", "SPDX", file("sbom-syft.spdx.json"),
			sbomDoc{Format: "SPDX", SpecVersion: "2.3", describes: []string{"SPDXRef-DocumentRoot-Directory--src"}},
			[]sbomComponent{{ref: "SPDXRef-Package-npm-app-4f54e7cdb4c74c2b", typ: "library", name: "app", version: "1.0.0", purl: "pkg:npm/app@1.0.0", cpe: app.cpe, licenses: []string{}},
				{ref: "SPDXRef-Package-npm-lodash-8c42a92a78250355", typ: "library", name: "lodash", version: "4.17.20", purl: lodash.purl, cpe: lodash.cpe, licenses: []string{"MIT"}},
				{ref: "SPDXRef-DocumentRoot-Directory--src", typ: "file", name: "/src", licenses: []string{}}}},
		{"nested, licences, types, cleaning", "CycloneDX", cdx(`{"type":"framework","name":" a\u202e ","version":"1","purl":"pkg:pypi/a@1","licenses":[{"license":{"id":"MIT"}},{"license":{"name":"Custom"}},
			{"expression":"Apache-2.0 OR MIT"},{"license":{"id":"NOASSERTION"}},{"license":{"id":"MIT"}}],"externalReferences":[{"url":"http://127.0.0.1:9/x"}],
			"components":[{"type":"bogus","name":"b","bom-ref":"x","components":[{"type":"operating-system","name":"alpine","version":"3.12.0"}]}]},
			{"type":"file","name":"/etc/passwd","components":[{"name":"c","version":"2"}]}`),
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "acme-gateway", Version: "2.4.1"},
			[]sbomComponent{{typ: "operating-system", name: "alpine", version: "3.12.0", licenses: []string{}}, {typ: "library", name: "b", licenses: []string{}},
				{typ: "framework", name: "a", version: "1", purl: "pkg:pypi/a@1", licenses: []string{"Apache-2.0 OR MIT", "Custom", "MIT"}},
				{typ: "library", name: "c", version: "2", licenses: []string{}}}},
		{"duplicate components are all emitted (the api dedupes them in SQL)", "CycloneDX", cdx(`{"name":"a","version":"1"},{"name":"a","version":"1"}`),
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "acme-gateway", Version: "2.4.1"},
			[]sbomComponent{{typ: "library", name: "a", version: "1", licenses: []string{}}, {typ: "library", name: "a", version: "1", licenses: []string{}}}},
		{"spdx: documentDescribes, DESCRIBED_BY, purpose, refs, licences", "SPDX",
			`{"documentDescribes":["SPDXRef-root"],` + spdx(`{"SPDXID":"SPDXRef-root","name":"acme","versionInfo":"3.0","primaryPackagePurpose":"APPLICATION"},
			{"SPDXID":"SPDXRef-os","name":"debian","versionInfo":"12","primaryPackagePurpose":"OPERATING-SYSTEM"},
			{"SPDXID":"SPDXRef-x","name":"x","versionInfo":"1","primaryPackagePurpose":"SOURCE","licenseConcluded":"NOASSERTION","licenseDeclared":"MIT AND BSD-3-Clause",
			 "downloadLocation":"http://127.0.0.1:9/x","externalRefs":[{"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:x:x:1:*:*:*:*:*:*:*"},
			 {"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:y:x:1:*:*:*:*:*:*:*"},
			 {"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:deb/debian/x@1?distro=debian-12"}]}`,
				`,"relationships":[{"spdxElementId":"SPDXRef-other","relatedSpdxElement":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBED_BY"},
			{"spdxElementId":"SPDXRef-root","relatedSpdxElement":"SPDXRef-x","relationshipType":"CONTAINS"}]`)[1:],
			sbomDoc{Format: "SPDX", SpecVersion: "2.3", describes: []string{"SPDXRef-root", "SPDXRef-other"}},
			[]sbomComponent{{ref: "SPDXRef-root", typ: "application", name: "acme", version: "3.0", licenses: []string{}},
				{ref: "SPDXRef-os", typ: "operating-system", name: "debian", version: "12", licenses: []string{}},
				{ref: "SPDXRef-x", typ: "library", name: "x", version: "1", purl: "pkg:deb/debian/x@1?distro=debian-12", cpe: "cpe:2.3:a:x:x:1:*:*:*:*:*:*:*", licenses: []string{"MIT AND BSD-3-Clause"}}}},
		{"whitespace flood between tokens", "CycloneDX", strings.Replace(cdx(`{"name":"a"}`), `"components":`, `"components":`+strings.Repeat(" \n", 8<<20), 1),
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "acme-gateway", Version: "2.4.1"}, []sbomComponent{{typ: "library", name: "a", licenses: []string{}}}},
		// Syft's SPDX of a Debian image: libc6's licence is one 749-character expression of 33 ids
		{"syft spdx: a licence expression over 512 characters", "SPDX", spdx(`{"SPDXID":"SPDXRef-libc6","name":"libc6","versionInfo":"2.41-12+deb13u4","licenseDeclared":"`+libc6Licence+`"}`, ""),
			sbomDoc{Format: "SPDX", SpecVersion: "2.3"}, []sbomComponent{{ref: "SPDXRef-libc6", typ: "library", name: "libc6", version: "2.41-12+deb13u4", licenses: []string{libc6Licence}}}},
		// Syft's SPDX of an image: the image's own package has an oci purl with %2F; it is the product, so its purl is dropped
		{"syft spdx: the described image's oci purl", "SPDX", spdx(`{"SPDXID":"SPDXRef-x","name":"x","versionInfo":"1","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/x@1"}]},
			{"SPDXID":"SPDXRef-DocumentRoot-Image-w-node14.tar","name":"/w/node14.tar","versionInfo":"sha256:7e434eee","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER",
			 "referenceType":"purl","referenceLocator":"pkg:oci/%2Fw%2Fnode14.tar@sha256%3A7e434eee6bb74d5cbf006ada499e8f25850e840cda461e03af75019acb4ca2e1?arch=amd64"}]}`,
			`,"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-DocumentRoot-Image-w-node14.tar","relationshipType":"DESCRIBES"}]`),
			sbomDoc{Format: "SPDX", SpecVersion: "2.3", describes: []string{"SPDXRef-DocumentRoot-Image-w-node14.tar"}},
			[]sbomComponent{{ref: "SPDXRef-x", typ: "library", name: "x", version: "1", purl: "pkg:npm/x@1", licenses: []string{}},
				{ref: "SPDXRef-DocumentRoot-Image-w-node14.tar", typ: "library", name: "/w/node14.tar", version: "sha256:7e434eee", licenses: []string{}}}},
		{"cyclonedx: metadata.component's oci purl", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container",
			"name":"bkimminich/juice-shop","version":"v20.3.0","purl":"pkg:oci/bkimminich%2Fjuice-shop@sha256%3A7e43?tag=v20.3.0"}},"components":[{"name":"a"}]}`,
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "bkimminich/juice-shop", Version: "v20.3.0"}, []sbomComponent{{typ: "library", name: "a", licenses: []string{}}}},
		// Trivy names an image name:tag with no version: the tag is the version, so the next tag is the same product
		{"trivy cyclonedx: the image's tag in its name", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container",
			"name":"127.0.0.1:5000/bkimminich/juice-shop:v20.3.0"}},"components":[{"name":"a"}]}`,
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "127.0.0.1:5000/bkimminich/juice-shop", Version: "v20.3.0"}, []sbomComponent{{typ: "library", name: "a", licenses: []string{}}}},
		{"trivy cyclonedx: an image by digest", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container",
			"name":"alpine@sha256:7e43"}},"components":[{"name":"a"}]}`,
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "alpine", Version: "sha256:7e43"}, []sbomComponent{{typ: "library", name: "a", licenses: []string{}}}},
		{"an application's name keeps its colon", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application",
			"name":"shop:api"}},"components":[{"name":"a"}]}`,
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "shop:api"}, []sbomComponent{{typ: "library", name: "a", licenses: []string{}}}},
		// a purl type is case-insensitive: stored lower case, as the matchers and gap checks look it up
		{"purl type in capitals", "CycloneDX", cdx(`{"name":"django","version":"1.0","purl":"pkg:PyPI/Django@1.0"}`),
			sbomDoc{Format: "CycloneDX", SpecVersion: "1.6", Product: "acme-gateway", Version: "2.4.1"},
			[]sbomComponent{{typ: "library", name: "django", version: "1.0", purl: "pkg:pypi/Django@1.0", licenses: []string{}}}},
	} {
		doc, got, err := readSBOMString(t, c.format, c.body)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !reflect.DeepEqual(*doc, c.doc) || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n doc %+v\nwant %+v\n got %+v\nwant %+v", c.name, *doc, c.doc, got, c.want)
		}
	}

	// The real Trivy SPDX of alpine 3.12: 16 packages (the described image, the OS and 14 apk packages).
	doc, got, err := readSBOMString(t, "SPDX", file("sbom-trivy.spdx.json"))
	if err != nil || len(got) != 16 || len(doc.describes) != 1 || got[0].ref != doc.describes[0] || got[0].typ != "container" ||
		got[15].typ != "operating-system" || got[15].name != "alpine" || got[1].purl != "pkg:apk/alpine/alpine-baselayout@3.2.0-r6?arch=x86_64&distro=3.12.0" {
		t.Errorf("trivy spdx: %v %+v %+v", err, doc, got)
	}
	// a subpath is a path inside the package: kept, with its leading and trailing / ignored as the purl spec says
	for _, p := range []string{"pkg:golang/google.golang.org/genproto#googleapis/api/annotations", "pkg:npm/a@1#/dist/x/"} {
		if !validPURL(p) {
			t.Errorf("%s refused", p)
		}
	}
}

// TestReadSBOMRefused: oversized, malformed and hostile uploads fail with a message for the client that names the
// cap or the field, and never quotes the input.
func TestReadSBOMRefused(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	many := func(n int, item string) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	ids := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(`,"SPDXRef-` + strconv.Itoa(i) + `"`)
		}
		return b.String()[1:]
	}
	for _, c := range []struct{ name, format, body, err string }{
		// caps
		{"name over 512 characters", "CycloneDX", cdx(`{"name":"` + long(513) + `"}`), "components[0].name is over 512 characters"},
		{"version over 512 characters", "CycloneDX", cdx(`{"name":"a","version":"` + long(513) + `"}`), "components[0].version is over 512 characters"},
		{"purl over 2 KiB", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/` + long(2048) + `"}`), "components[0].purl is over 2048 bytes"},
		{"cpe over 2 KiB", "CycloneDX", cdx(`{"name":"a","cpe":"cpe:2.3:` + long(2048) + `"}`), "components[0].cpe is over 2048 bytes"},
		{"33 licences", "CycloneDX", cdx(`{"name":"a","licenses":[` + many(33, `{"expression":"MIT"}`) + `]}`), "components[0] has more than 32 licences"},
		{"licence over 512 characters", "CycloneDX", cdx(`{"name":"a","licenses":[{"license":{"id":"` + long(513) + `"}}]}`), "components[0].licenses: a licence is over 512 characters"},
		{"licence id over 512 characters in an expression", "SPDX", spdx(`{"name":"a","licenseDeclared":"MIT AND (ISC OR LicenseRef-`+long(513)+`)"}`, ""), "packages[0].licenses: a licence is over 512 characters"},
		{"group over 512 characters", "CycloneDX", cdx(`{"name":"a","group":"` + long(513) + `"}`), "components[0].group is over 512 characters"},
		{"100,001 components", "CycloneDX", cdx(many(100_001, `{"name":"a"}`)), "more than 100000 components"},
		// totals: the worker holds every name, version and licence in Grant's report
		{"names over 8 MiB", "CycloneDX", cdx(many(16_400, `{"name":"`+long(512)+`"}`)), "names and versions over 8 MiB in total"},
		{"licences over 4 MiB", "CycloneDX", cdx(many(8_200, `{"name":"a","licenses":[{"license":{"name":"`+long(512)+`"}}]}`)), "licences over 4 MiB in total"},
		{"100,001 licences", "CycloneDX", cdx(many(50_001, `{"name":"a","licenses":[{"expression":"MIT"},{"expression":"ISC"}]}`)), "more than 100000 licences in all components"},
		{"100,001 licences in expressions", "CycloneDX", cdx(many(50_001, `{"name":"a","licenses":[{"expression":"MIT AND ISC"}]}`)), "more than 100000 licences in all components"},
		{"100,001 packages", "SPDX", spdx(many(100_001, `{"name":"a"}`), ""), "more than 100000 components"},
		{"101 described packages", "SPDX", spdx(`{"name":"a"}`, `,"documentDescribes":[`+ids(101)+`]`), "describes more than 100 packages"},
		{"100 described packages, one of them twice", "SPDX", spdx(`{"name":"a"}`, `,"documentDescribes":[`+ids(100)+`,"SPDXRef-0"]`) + "{}", "trailing data"},
		{"SPDXID over 2 KiB", "SPDX", spdx(`{"SPDXID":"`+long(2049)+`","name":"a"}`, ""), "packages[0].SPDXID is over 2048 bytes"},
		// hostile
		{"depth 10,000", "CycloneDX", cdx(`{"name":"a","x":` + strings.Repeat("[", 10_000) + strings.Repeat("]", 10_000) + `}`), "JSON nested deeper than 64 levels"},
		{"nested components deeper than 64", "CycloneDX", cdx(strings.Repeat(`{"name":"a","components":[`, 40) + strings.Repeat(`]}`, 40)), "JSON nested deeper than 64 levels"},
		{"5 MiB string in a skipped field", "CycloneDX", cdx(`{"name":"a","description":"` + long(5<<20) + `"}`), "a JSON string over 1 MiB"},
		{"number over 64 bytes", "CycloneDX", cdx(`{"name":"a","x":` + strings.Repeat("1", 100) + `}`), "a JSON number or literal over 64 bytes"},
		{"duplicate name key", "CycloneDX", cdx(`{"name":"a","name":"b"}`), `components[0]: duplicate key "name"`},
		{"duplicate components key", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[],"components":[]}`, `the SBOM: duplicate key "components"`},
		{"duplicate SPDXID key", "SPDX", spdx(`{"SPDXID":"SPDXRef-a","SPDXID":"SPDXRef-b","name":"a"}`, ""), `packages[0]: duplicate key "SPDXID"`},
		{"purl leaving its namespace", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/../../etc"}`), "components[0].purl is not a valid package URL"},
		{"purl with an encoded ..", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/%2e%2e/x@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with ..%2F inside a segment", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/..%2F..%2Fetc%2Fpasswd@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with backslashes", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/..\\..\\etc@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with a control character", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/a\u0000b@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with a bidi override", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/a\u202eb@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with an encoded NUL", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/a%00b@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with an encoded bidi override", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/a%E2%80%AEb@1"}`), "components[0].purl is not a valid package URL"},
		{"purl with an overlong encoded ..", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/%c0%ae%c0%ae/etc@1"}`), "components[0].purl is not a valid package URL"},
		{"purl subpath leaving its package", "CycloneDX", cdx(`{"name":"a","purl":"pkg:npm/a@1#../../etc/passwd"}`), "components[0].purl is not a valid package URL"},
		{"purl without a type", "CycloneDX", cdx(`{"name":"a","purl":"pkg:/a@1"}`), "components[0].purl is not a valid package URL"},
		{"not a cpe", "CycloneDX", cdx(`{"name":"a","cpe":"file:///etc/passwd"}`), "components[0].cpe is not a valid CPE"},
		{"nested error names its path", "CycloneDX", cdx(`{"name":"a"},{"name":"b","components":[{"name":"c","purl":"x"}]}`), "components[1].components[0].purl is not a valid package URL"},
		// only the product's own package may carry an encoded /, as an image's oci purl does
		{"oci purl with %2F on a component", "CycloneDX", cdx(`{"name":"a","purl":"pkg:oci/a%2Fb@sha256%3A1"}`), "components[0].purl is not a valid package URL"},
		{"oci purl with %2F on a package the SPDX doesn't describe", "SPDX", spdx(`{"SPDXID":"SPDXRef-root","name":"r"},
			{"SPDXID":"SPDXRef-x","name":"x","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:oci/a%2Fb@1"}]}`,
			`,"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relatedSpdxElement":"SPDXRef-root","relationshipType":"DESCRIBES"}]`), "packages[1].purl is not a valid package URL"},
		{"bad purl on an SPDX package without an SPDXID", "SPDX", spdx(`{"name":"x","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/%2e%2e/x@1"}]}`,
			`,"documentDescribes":["SPDXRef-root"]`), "packages[0].purl is not a valid package URL"},
		// malformed
		{"name is an object", "CycloneDX", cdx(`{"name":{"x":"` + long(100) + `"}}`), "components[0].name must be a string"},
		{"no name", "CycloneDX", cdx(`{"version":"1"}`), "components[0].name is required"},
		{"name only invisible characters", "CycloneDX", cdx(`{"name":" \u200b "}`), "components[0].name is required"},
		{"spdx package without name", "SPDX", spdx(`{"SPDXID":"SPDXRef-a"}`, ""), "packages[0].name is required"},
		{"components not an array", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":{}}`, "expected an array"},
		{"truncated", "CycloneDX", cdx(`{"name":"a"`), "near byte"},
		{"trailing data", "CycloneDX", cdx(`{"name":"a"}`) + `{}`, "trailing data after the JSON value"},
		{"empty body", "CycloneDX", ``, "the body is empty"},
		{"XML", "CycloneDX", ` <?xml version="1.0"?><bom/>`, "not JSON: XML and SPDX tag-value are not supported; export CycloneDX or SPDX JSON"},
		{"tag-value", "SPDX", "SPDXVersion: SPDX-2.3\n", "not JSON: XML and SPDX tag-value are not supported"},
		{"no bomFormat", "CycloneDX", `{"specVersion":"1.6","components":[]}`, `bomFormat must be "CycloneDX"`},
		{"SPDX sent as CycloneDX", "CycloneDX", spdx(`{"name":"a"}`, ""), `bomFormat must be "CycloneDX"`},
		{"CycloneDX 1.3", "CycloneDX", `{"bomFormat":"CycloneDX","specVersion":"1.3","components":[]}`, "specVersion must be 1.4, 1.5, 1.6 or 1.7"},
		{"SPDX 2.1", "SPDX", `{"spdxVersion":"SPDX-2.1","packages":[]}`, "spdxVersion must be SPDX-2.2 or SPDX-2.3"},
		{"no spdxVersion", "SPDX", `{"packages":[]}`, "spdxVersion must be SPDX-2.2 or SPDX-2.3"},
		{"SPDX 3 JSON-LD", "SPDX", `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`, "SPDX 3 is not supported yet; export SPDX 2.3 JSON"},
		{"SPDX 3 version", "SPDX", `{"spdxVersion":"SPDX-3.0","packages":[]}`, "SPDX 3 is not supported yet; export SPDX 2.3 JSON"},
		{"top level not an object", "SPDX", `[]`, "expected an object"},
	} {
		_, _, err := readSBOMString(t, c.format, c.body)
		if err == nil || !strings.Contains(err.Error(), c.err) || !strings.HasPrefix(err.Error(), "invalid SBOM: ") {
			t.Errorf("%s: %v, want %q", c.name, err, c.err)
		}
		if err != nil && len(err.Error()) > 200 {
			t.Errorf("%s: message quotes the input: %d bytes", c.name, len(err.Error()))
		}
	}
}

// TestSBOMProduct: the product name for the asset sbom://<product>.
func TestSBOMProduct(t *testing.T) {
	for in, ok := range map[string]bool{"acme-gateway": true, "Acme Gateway 2": true, strings.Repeat("é", 200): true, "a/b": true,
		"": false, " acme": false, "acme ": false, "/etc": false, "a\x00b": false, "a\u202eb": false, "a\nb": false, strings.Repeat("a", 201): false} {
		if err := sbomProduct(in); (err == nil) != ok {
			t.Errorf("sbomProduct(%q): %v, want ok %v", in, err, ok)
		}
	}
	if got := strconv.Quote(sbomAsset("acme")); got != `"sbom://acme"` {
		t.Errorf("asset %s", got)
	}
}

// TestWriteCDX: the worker's copy of an upload holds only type, name, version, purl, CPE and licences (a name or an
// expression), reads back to the same components, and its inventory has one gap for the components without a
// purl (the OS aside) and one per purl type no matcher reads; no licence anywhere is reported as such.
func TestWriteCDX(t *testing.T) {
	doc, comps, err := readSBOMString(t, "CycloneDX", cdx(`{"type":"operating-system","name":"alpine","version":"3.12.0"},
		{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20","licenses":[{"license":{"id":"MIT"}}],
			"externalReferences":[{"type":"website","url":"http://127.0.0.1:1/x"}],"properties":[{"name":"p","value":"v"}]},
		{"type":"library","name":"left-pad","version":"1.3.0","licenses":[{"license":{"id":"MIT"}},{"expression":"MIT OR Apache-2.0"}]},
		{"type":"library","name":"ref","version":"1","purl":"pkg:npm/ref@1","licenses":[{"license":{"id":"LicenseRef-Foo"}}]},
		{"type":"library","name":"both","version":"1","purl":"pkg:npm/both@1","licenses":[{"license":{"name":"Acme Licence"}},{"expression":"BSD-2-Clause OR MIT"}]},
		{"type":"library","name":"app","version":"1","purl":"pkg:npm/app@1","licenses":[{"license":{"name":"UNLICENSED"}}]},
		{"type":"library","name":"old","version":"1","purl":"pkg:npm/old@1","licenses":[{"license":{"name":"BSD"}}]},
		{"type":"library","name":"blob","version":"1","cpe":"cpe:2.3:a:acme:blob:1:*:*:*:*:*:*:*","licenses":[{"license":{"name":"Acme Licence"}}]},
		{"type":"library","name":"tool","version":"2","purl":"pkg:generic/tool@2"},
		{"type":"library","group":"@types","name":"ws","version":"8.18.2","purl":"pkg:npm/%40types/ws@8.18.2"},
		{"type":"library","group":"org.example","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.example/log4j-core@2.14.1"},
		{"type":"library","name":"musl","version":"1.1.24-r9","purl":"pkg:apk/alpine/musl@1.1.24-r9?distro=alpine-3.12.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	i := 0
	if err := writeCDX(&b, doc, func() (*sbomComponent, error) {
		if i == len(comps) {
			return nil, nil
		}
		i++
		return &comps[i-1], nil
	}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, bad := range []string{"externalReferences", "127.0.0.1", "properties"} {
		if strings.Contains(out, bad) {
			t.Errorf("copy has %q: %s", bad, out)
		}
	}
	for _, want := range []string{`"specVersion":"1.6"`, `"metadata":{"component":{"name":"acme-gateway","type":"file","version":"2.4.1"}}`,
		`{"license":{"name":"MIT"}}`, `{"license":{"name":"Acme Licence"}}`,
		// CycloneDX 1.6: a list of licences or one expression, and an id only from the SPDX list, which these are not
		`{"license":{"name":"UNLICENSED"}}`, `{"license":{"name":"BSD"}}`,
		`"licenses":[{"expression":"MIT AND (MIT OR Apache-2.0)"}]`, `"licenses":[{"license":{"name":"LicenseRef-Foo"}}]`,
		`"licenses":[{"expression":"LicenseRef-Acme-Licence AND (BSD-2-Clause OR MIT)"}]`,
		// the matchers read a scoped npm package's name, and a Maven groupId, from group
		`"group":"@types","name":"ws"`, `"group":"org.example","name":"log4j-core"`} {
		if !strings.Contains(out, want) {
			t.Errorf("copy lacks %s: %s", want, out)
		}
	}
	var bom struct {
		Components []struct {
			Name     string
			Licenses []struct {
				License    *struct{ ID string }
				Expression string
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &bom); err != nil {
		t.Fatal(err)
	}
	for _, c := range bom.Components {
		for _, l := range c.Licenses {
			if (l.Expression != "") == (l.License != nil) || l.Expression != "" && len(c.Licenses) != 1 {
				t.Errorf("%s: licences %+v, want a list of licences or exactly one expression", c.Name, c.Licenses)
			}
			if l.License != nil && l.License.ID != "" {
				t.Errorf("%s: %s as an SPDX id", c.Name, l.License.ID)
			}
		}
	}
	// the expressions read back as one licence each
	back := slices.Clone(comps)
	for i := range back {
		switch back[i].name {
		case "left-pad":
			back[i].licenses = []string{"MIT AND (MIT OR Apache-2.0)"}
		case "both":
			back[i].licenses = []string{"LicenseRef-Acme-Licence AND (BSD-2-Clause OR MIT)"}
		}
	}
	doc2, comps2, err := readSBOMString(t, "CycloneDX", out)
	if err != nil || doc2.Product != "acme-gateway" || !reflect.DeepEqual(comps2, back) {
		t.Errorf("read back: %v %+v\n%+v\nwant %+v", err, doc2, comps2, back)
	}
	inv, err := sbomInventory(strings.NewReader(out), nil)
	want := []coverageGap{
		{File: ".", Check: "vulnerabilities", Ecosystem: "", Count: 2, Examples: []string{"left-pad", "blob"}, Reason: noPURLReason},
		{File: ".", Check: "vulnerabilities", Ecosystem: "generic", Count: 1, Examples: []string{"generic/tool"}, Reason: purlTypeReason}}
	if err != nil || !reflect.DeepEqual(inv.gaps, want) || !inv.licensed {
		t.Errorf("inventory: %v %+v", err, inv)
	}
	// purls stream past, so the worker never holds them all; keyed group/name@version, as runSBOM keys Grant's reports
	purls := map[string]string{}
	if _, err := sbomInventory(strings.NewReader(out), func(k, p string) error { purls[k] = p; return nil }); err != nil || purls["lodash@4.17.20"] != "pkg:npm/lodash@4.17.20" ||
		purls["@types/ws@8.18.2"] != "pkg:npm/%40types/ws@8.18.2" || purls["org.example/log4j-core@2.14.1"] != "pkg:maven/org.example/log4j-core@2.14.1" {
		t.Errorf("purls: %v %v", err, purls)
	}
	if inv, err := sbomInventory(strings.NewReader(cdx(`{"type":"library","name":"x","version":"1","purl":"pkg:npm/x@1"}`)), nil); err != nil ||
		inv.licensed || len(inv.gaps) != 0 {
		t.Errorf("no licences: %v %+v", err, inv)
	}
}

// TestSBOMPurlTypeGaps: 50,000 purl types no matcher reads are one gap that counts them all, so the scan's coverage
// gaps stay under their 64 KiB budget; whole-scan gaps past the budget fold too.
func TestSBOMPurlTypeGaps(t *testing.T) {
	var b strings.Builder
	for i := range 50_000 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"library","name":"c","version":"1","purl":"pkg:t%s%07d/c@1"}`, strings.Repeat("x", 50), i)
	}
	inv, err := sbomInventory(strings.NewReader(cdx(b.String())), nil)
	if err != nil || len(inv.gaps) != 1 {
		t.Fatalf("%v: %d gaps, want 1", err, len(inv.gaps))
	}
	if g := inv.gaps[0]; g.Count != 50_000 || len(g.Examples) != 5 || g.Ecosystem != "mixed" || g.Reason != purlTypeReason {
		t.Errorf("gap: %d, %d examples, ecosystem %q, %q", g.Count, len(g.Examples), g.Ecosystem, g.Reason)
	}
	if b, _ := json.Marshal(capGaps(inv.gaps)); len(b) >= maxGapsJSON {
		t.Errorf("coverage_gaps %d bytes, over %d", len(b), maxGapsJSON)
	}
	one, _ := sbomInventory(strings.NewReader(cdx(`{"name":"c","purl":"pkg:`+strings.Repeat("t", 100)+`/c@1"}`)), nil)
	if len(one.gaps) != 1 || one.gaps[0].Ecosystem != strings.Repeat("t", 64) {
		t.Errorf("one long type: %+v, want the type cut to 64 characters", one.gaps)
	}
	whole := make([]coverageGap, 50_000)
	for i := range whole {
		whole[i] = coverageGap{File: ".", Check: "vulnerabilities", Ecosystem: "t" + strconv.Itoa(i), Count: 1, Examples: []string{"c"}, Reason: purlTypeReason}
	}
	got := capGaps(whole)
	n := 0
	for _, g := range got {
		n += g.Count
	}
	if b, _ := json.Marshal(got); len(b) >= maxGapsJSON || n != 50_000 {
		t.Errorf("50,000 whole-scan gaps: %d bytes (budget %d), count %d", len(b), maxGapsJSON, n)
	}
}

// TestWriteCDXDistro: an OS package's distro qualifier that is only a version (Trivy's apk purls) gets the purl's
// namespace in front, the <id>-<version> form Grype reads; Syft's and Trivy's deb/rpm forms and other types are kept.
func TestWriteCDXDistro(t *testing.T) {
	for in, want := range map[string]string{
		"pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=3.12.0":        "pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=alpine-3.12.0",
		"pkg:apk/wolfi/glibc@2.39-r1?distro=20230201&arch=x86_64":        "pkg:apk/wolfi/glibc@2.39-r1?distro=wolfi-20230201&arch=x86_64",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=12.5":            "pkg:deb/debian/openssl@3.0.11-1~deb12u1?distro=debian-12.5",
		"pkg:deb/debian/bash@5.2.15-2?arch=amd64&distro=debian-12":       "pkg:deb/debian/bash@5.2.15-2?arch=amd64&distro=debian-12",
		"pkg:deb/ubuntu/bash@5.1-6ubuntu1?distro=ubuntu-22.04":           "pkg:deb/ubuntu/bash@5.1-6ubuntu1?distro=ubuntu-22.04",
		"pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=alpine-3.12.0": "pkg:apk/alpine/musl@1.1.24-r8?arch=x86_64&distro=alpine-3.12.0",
		"pkg:rpm/redhat/bash@5.1.8-6.el9?arch=x86_64&distro=rhel-9.1":    "pkg:rpm/redhat/bash@5.1.8-6.el9?arch=x86_64&distro=rhel-9.1",
		"pkg:rpm/amazon/bash@4.2.46-34.amzn2?distro=amazon-2":            "pkg:rpm/amazon/bash@4.2.46-34.amzn2?distro=amazon-2",
		"pkg:apk/musl@1.1.24-r8?distro=3.12.0":                           "pkg:apk/musl@1.1.24-r8?distro=3.12.0",
		"pkg:npm/x@1?distro=3":                                           "pkg:npm/x@1?distro=3",
		// a namespace that isn't a distro id is copied as it is, so it can't add a qualifier
		"pkg:apk/alpine&distro=debian-12/musl@1.1.24-r8?distro=3.12.0": "pkg:apk/alpine&distro=debian-12/musl@1.1.24-r8?distro=3.12.0",
	} {
		var b strings.Builder
		done := false
		if err := writeCDX(&b, &sbomDoc{Product: "p"}, func() (*sbomComponent, error) {
			if done {
				return nil, nil
			}
			done = true
			return &sbomComponent{typ: "library", name: "x", version: "1", purl: in}, nil
		}); err != nil {
			t.Fatal(err)
		}
		_, comps, err := readSBOMString(t, "CycloneDX", b.String())
		if err != nil || len(comps) != 1 || comps[0].purl != want {
			t.Errorf("%s: %v %+v, want %s", in, err, comps, want)
		}
	}
}

// TestSBOMTrivyUpstream: Trivy keeps an OS package's source package in its properties, Syft in the purl's upstream
// qualifier, which is the one Grype matches distro advisories by (libc6 by glibc). Fixture: real Trivy 0.76.2 CycloneDX
// of python:3.14-slim, trimmed to 7 components. Only the source properties are read, and only a differing source
// name is added, with its version when that differs too, as Syft writes it.
func TestSBOMTrivyUpstream(t *testing.T) {
	b, err := os.ReadFile("testdata/trivy-debian.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	_, comps, err := readSBOMString(t, "CycloneDX", string(b))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range comps {
		got[c.name] = c.purl
	}
	for name, want := range map[string]string{
		"libc6":        "pkg:deb/debian/libc6@2.41-12%2Bdeb13u4?arch=amd64&distro=debian-13.7&upstream=glibc",
		"libsqlite3-0": "pkg:deb/debian/libsqlite3-0@3.46.1-7%2Bdeb13u2?arch=amd64&distro=debian-13.7&upstream=sqlite3",
		"bsdutils":     "pkg:deb/debian/bsdutils@2.41.5-0%2Bdeb13u1?arch=amd64&distro=debian-13.7&epoch=1&upstream=util-linux%402.41.5-0%2Bdeb13u1",
		"libcap2":      "pkg:deb/debian/libcap2@2.75-10%2Bdeb13u1%2Bb3?arch=amd64&distro=debian-13.7&epoch=1", // same name
		"adduser":      "pkg:deb/debian/adduser@3.152?arch=all&distro=debian-13.7",
		"certifi":      "pkg:pypi/certifi@2026.10.19",
	} {
		if got[name] != want {
			t.Errorf("%s: %s, want %s", name, got[name], want)
		}
	}
	// a purl with its own upstream, a source name no purl can carry, and an apk purl without qualifiers
	prop := func(n, v string) string { return `{"name":"aquasecurity:trivy:` + n + `","value":"` + v + `"}` }
	_, comps, err = readSBOMString(t, "CycloneDX", cdx(`{"type":"library","name":"libssl3","version":"3.5.9-r0","purl":"pkg:apk/alpine/libssl3@3.5.9-r0?upstream=openssl",
			"properties":[`+prop("SrcName", "other")+`]},
		{"type":"library","name":"a","version":"1","purl":"pkg:deb/debian/a@1","properties":[`+prop("SrcName", strings.Repeat("x", maxSBOMRef))+`]},
		{"type":"library","name":"libcrypto3","version":"3.5.9-r0","purl":"pkg:apk/alpine/libcrypto3@3.5.9-r0","properties":[`+prop("SrcName", "openssl")+`,`+
		prop("SrcVersion", "3.5.9-r0")+`,{"name":"n","value":{"not":"a string"}}]},
		{"type":"library","name":"x","version":"1","purl":"pkg:npm/x@1","properties":[`+prop("SrcName", "y")+`]}`))
	if want := []string{"pkg:apk/alpine/libssl3@3.5.9-r0?upstream=openssl", "pkg:deb/debian/a@1", "pkg:apk/alpine/libcrypto3@3.5.9-r0?upstream=openssl",
		"pkg:npm/x@1"}; err != nil || len(comps) != 4 || comps[0].purl != want[0] || comps[1].purl != want[1] || comps[2].purl != want[2] || comps[3].purl != want[3] {
		t.Errorf("edge cases: %v %+v, want %v", err, comps, want)
	}
}

// TestReadSBOMHeap: a 45 MiB upload whose version, authors or one vulnerability is one huge value is refused
// before the decoder buffers that value whole, and one of many vulnerabilities once they pass a VEX document.s 5 MiB
// (the api.s limit is 64 MB).
func TestReadSBOMHeap(t *testing.T) {
	const size = 45 << 20
	head := `{"bomFormat":"CycloneDX","specVersion":"1.6",`
	flood := func(prefix, item, suffix string) string {
		return prefix + strings.Repeat(item, (size-len(prefix)-len(suffix))/len(item))[1:] + suffix
	}
	for _, c := range []struct{ name, body, err string }{
		{"version", flood(head+`"version":[`, `,[]`, `]}`), "a JSON value with over 50000 items"},
		{"authors", flood(head+`"metadata":{"authors":[`, `,{}`, `]}}`), "a JSON value with over 50000 items"},
		{"affects", flood(head+`"vulnerabilities":[{"id":"CVE-1","analysis":{"state":"not_affected"},"affects":[`, `,{}`, `]}]}`), "a JSON value with over 50000 items"},
		{"detail", flood(head+`"vulnerabilities":[{"id":"CVE-1","analysis":{"state":"not_affected"},"x":[`, `,"`+strings.Repeat("d", 1000)+`"`, `]}]}`), "a JSON value over 2 MiB"},
		// 10,000 small ones with an analysis: each fits, all together would stay on the heap
		{"many", flood(head+`"vulnerabilities":[`, `,{"id":"CVE-1","analysis":{"state":"not_affected","detail":"`+strings.Repeat("d", 4400)+`"}}`, `]}`), "(VEX) over 5 MiB"},
	} {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, _, err := readSBOMString(t, "CycloneDX", c.body)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc
		t.Logf("%s: %.1f MiB allocated, %.200v", c.name, float64(alloc)/(1<<20), err)
		if err == nil || !strings.Contains(err.Error(), c.err) || alloc > 16<<20 {
			t.Errorf("%s: %.200v, want %q, with %d MiB allocated", c.name, err, c.err, alloc>>20)
		}
	}

	// 4.4 MiB, every value under the caps, but a 3-byte {} version is a 48-byte struct: 34 vulnerabilities of 45,000
	// held ~80 MiB. Each one's decode is garbage once refused, so this bounds the heap in use (a GC at every 1%
	// growth), not the total allocated.
	body := head + `"vulnerabilities":[` + strings.TrimSuffix(strings.Repeat(`{"id":"CVE-1","analysis":{"state":"not_affected"},"affects":[{"ref":"pkg:npm/a@1","versions":[`+
		strings.TrimSuffix(strings.Repeat(`{},`, 45000), ",")+`]}]},`, 34), ",") + `]}`
	defer debug.SetGCPercent(debug.SetGCPercent(1))
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base, peak := m.HeapAlloc, m.HeapAlloc
	done := make(chan error)
	go func() { _, _, err := readSBOMString(t, "CycloneDX", body); done <- err }()
	for {
		select {
		case err := <-done:
			t.Logf("versions x34: %.1f MiB body, peak heap +%.1f MiB, %.200v", float64(len(body))/(1<<20), float64(peak-base)/(1<<20), err)
			if err == nil || !strings.Contains(err.Error(), "(VEX) over 100000 items") || peak-base > 16<<20 {
				t.Errorf("versions x34: %.200v, peak heap +%d MiB; want (VEX) over 100000 items under 16 MiB", err, (peak-base)>>20)
			}
			return
		case <-time.After(time.Millisecond):
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
		}
	}
}

// TestSBOMRefsCap: file components are never counted against maxSBOMComponents, so the bom-ref map kept for an
// embedded VEX holds at most that many refs whatever the components' types.
func TestSBOMRefsCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
	for i := range maxSBOMComponents + 1 {
		fmt.Fprintf(&b, `{"type":"file","bom-ref":"r%d","purl":"pkg:a/b"},`, i)
	}
	b.WriteString(`{"type":"library","name":"probe","version":"1"}],"vulnerabilities":[{"id":"CVE-2000-0001","analysis":{"state":"not_affected"},"affects":[{"ref":"r1"}]}]}`)
	n := 0
	doc, err := normaliseSBOM(strings.NewReader(b.String()), "CycloneDX", func(*sbomComponent) error { n++; return nil })
	if err != nil || n != 1 || doc.vex == nil {
		t.Fatalf("err %v, %d components", err, n)
	}
	if len(doc.vex.refs) != maxSBOMComponents {
		t.Errorf("%d refs kept, want %d", len(doc.vex.refs), maxSBOMComponents)
	}
}
