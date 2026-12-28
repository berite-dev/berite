package scan

import (
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestReadCSVSBOM: a table of components, as people and spreadsheets write one.
func TestReadCSVSBOM(t *testing.T) {
	lib := func(name, version, purl string, licenses ...string) sbomComponent {
		return sbomComponent{typ: "library", name: name, version: version, purl: purl, licenses: append([]string{}, licenses...)}
	}
	lodash := lib("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "MIT")
	for _, c := range []struct {
		name, body string
		want       []sbomComponent
		ignored    []string
	}{
		{"every column", "name,version,purl,type,group,cpe,licenses\r\n" +
			"core,7.0.0,pkg:npm/%40babel/core@7.0.0,framework,'@babel,cpe:2.3:a:babel:core:7.0.0:*:*:*:*:*:*:*,MIT OR ISC | Apache-2.0\r\n",
			[]sbomComponent{{typ: "framework", group: "@babel", name: "core", version: "7.0.0", purl: "pkg:npm/%40babel/core@7.0.0",
				cpe: "cpe:2.3:a:babel:core:7.0.0:*:*:*:*:*:*:*", licenses: []string{"Apache-2.0", "MIT OR ISC"}}}, nil},
		{"any order, upper case, spaces", "PURL, Licenses ,Version,NAME\npkg:npm/lodash@4.17.20,MIT,4.17.20,lodash\n", []sbomComponent{lodash}, nil},
		{"only name", "name\nvendor-sdk\n", []sbomComponent{lib("vendor-sdk", "", "")}, nil},
		{"no line end at the end", "name\nvendor-sdk", []sbomComponent{lib("vendor-sdk", "", "")}, nil},
		{"spaces around a cell", "name,purl\n lodash , pkg:npm/lodash@4.17.20 \n", []sbomComponent{lib("lodash", "", "pkg:npm/lodash@4.17.20")}, nil},
		{"semicolons", "name;version;purl;licenses\nlodash;4.17.20;pkg:npm/lodash@4.17.20;MIT\na,b;1;;\n",
			[]sbomComponent{lodash, lib("a,b", "1", "")}, nil},
		{"commas, with a semicolon in the header row", "\"note; internal\",name,version\nx,vendor-sdk,1\n", []sbomComponent{lib("vendor-sdk", "1", "")}, []string{"note; internal"}},
		{"byte order mark", "\uFEFFname,version\nvendor-sdk,1\n", []sbomComponent{lib("vendor-sdk", "1", "")}, nil},
		{"byte order mark, quotes and semicolons", "\uFEFF\"name\";\"version\"\n\"şirket-sdk\";\"1\"\n", []sbomComponent{lib("şirket-sdk", "1", "")}, nil},
		{"line break in a cell and in the header row", "\"Good\nto know\",name\n\"a\r\nb\",x\n,\"y\nz\"\n", []sbomComponent{lib("x", "", ""), lib("y\nz", "", "")}, []string{"Good to know"}},
		// some Windows programs end each line so
		{"CR CR LF line ends", "name,version\r\r\nvendor-sdk,1\r\r\n", []sbomComponent{lib("vendor-sdk", "1", "")}, nil},
		{"unknown columns", "Supplier,name,,vuln\u202Eerable\nACME,x,,\n", []sbomComponent{lib("x", "", "")}, []string{"Supplier", "vulnerable"}},
		// Excel leaves out the last separators of a row, and writes separators only for rows below the table
		{"short and empty rows", "name,version,purl,licenses\nlodash,4.17.20,pkg:npm/lodash@4.17.20,MIT\nx\n,,,\n\ny,2,,,,\n", []sbomComponent{lodash, lib("x", "", ""), lib("y", "2", "")}, nil},
		{"licenses without spaces, one named with a |", "name,licenses\nx,MIT|A || B | |NOASSERTION\n", []sbomComponent{lib("x", "", "", "A | B", "MIT")}, nil},
		{"files are no components", "name,type\n/etc/passwd,file\nx,Library\n", []sbomComponent{lib("x", "", "")}, nil},
		{"a purl wins over the ecosystem", "name,purl,ecosystem\nlibssl3,pkg:apk/alpine/libssl3@3.1,apk\n", []sbomComponent{lib("libssl3", "", "pkg:apk/alpine/libssl3@3.1")}, nil},
	} {
		doc, got, err := readSBOMString(t, "CSV", c.body)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) || !slices.Equal(doc.ignored, c.ignored) || doc.Format != "CSV" || doc.SpecVersion != "" || doc.Product != "" {
			t.Errorf("%s: %+v\n got %+v\nwant %+v", c.name, doc, got, c.want)
		}
	}
}

// TestReadCSVSBOMRefused: every message names the row as a spreadsheet counts it and never quotes the file. The limits
// are the other formats'.
func TestReadCSVSBOMRefused(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	const notUTF8 = `is not UTF-8 text: save the file as UTF-8 (in Excel: "CSV UTF-8 (Comma delimited)")`
	const oldMac = `row 1 has line ends of old Macs: save the file as "CSV UTF-8 (Comma delimited)"`
	for _, c := range []struct{ name, body, err string }{
		{"empty", "", "the body is empty"},
		{"only a byte order mark", "\uFEFF", "the body is empty"},
		{"no name column", "version,purl\n1,\n", `the header row has no "name" column`},
		{"no name column, semicolons", "version;purl\n1;\n", `the header row has no "name" column`},
		{"two name columns", "name,version,Name\na,1,b\n", `the header row has two "name" columns`},
		{"two purl columns", "purl,name,PURL\n,a,\n", `the header row has two "purl" columns`},
		{"old Mac line ends", "name,version,ecosystem\rlodash,4.17.20,npm\r", oldMac},
		{"old Mac line ends, semicolons", "name;version\rlodash;4.17.20\r", oldMac},
		// none of these may count as an SBOM that lists nothing any more
		{"only a header row", "name,version\n", "the table has no components"},
		{"only a header row, old Mac line end", "name,version\r", "the table has no components"},
		{"only empty rows", "name,version\n,\n\n , \n,,,\n", "the table has no components"},
		{"only files", "name,type\n/etc/passwd,file\n/bin/sh,File\n", "the table has no components"},
		{"no name in a row", "name,version\na,1\n,2\n", "row 3: name is required"},
		{"a name of invisible characters", "name\n\u200b\n", "row 2: name is required"},
		// rows are counted as a spreadsheet does: a line break in a cell starts none, an empty line is one
		{"row after a line break in a cell", "name,x\na,\"1\n2\n3\"\n,4\n", "row 3: name is required"},
		{"row after a line break in the header row", "name,\"x\r\ny\"\r\na,1\r\n,4\r\n", "row 3: name is required"},
		{"row after an empty line", "name,x\na,1\n\n\n,4\n", "row 5: name is required"},
		{"more cells than columns", "name,version\na,1\nb,2,3\n", "row 3 has more cells than the header row has columns"},
		{"more cells than the only column", "name\na,1\n", "row 2 has more cells than the header row has columns"},
		{"bad purl", "name,purl\na,\nb,lodash\n", "row 3: purl is not a valid package URL"},
		{"purl leaving its namespace", "name,purl\nb,pkg:npm/../../etc\n", "row 2: purl is not a valid package URL"},
		{"bad cpe", "name,cpe\nb,file:///etc/passwd\n", "row 2: cpe is not a valid CPE"},
		{"quote never closed", "name\na\n\"b\nc\nd\n", "row 3: a double quote is in the wrong place or never closed"},
		{"quote inside a cell", "name\na\nb \"c\" d\n", "row 3: a double quote is in the wrong place or never closed"},
		{"quote never closed in a big file", "name\na\n\"" + strings.Repeat("b\n", 1<<20), "row 3 is over 128 KiB: is a double quote never closed?"},
		{"long row", "name,x\na,1\nb," + long(200<<10) + "\nc,1\n", "row 3 is over 128 KiB: is a double quote never closed?"},
		{"a flood of empty lines", "name\na\n" + strings.Repeat("\n", 1<<20) + "b\n", "row 3 is over 128 KiB"},
		{"Turkish Windows encoding", "name,version\na,1\n\xfeirket-sdk,1\n", "row 3 " + notUTF8},
		{"wrong encoding in an ignored column", "name,x\na,\xfe\n", "row 2 " + notUTF8},
		{"UTF-16", "\xff\xfen\x00a\x00m\x00e\x00\n\x00a\x00\n\x00", "the file " + notUTF8},
		{"UTF-16 without a mark, with quotes", "\"\x00n\x00a\x00m\x00e\x00\"\x00\n\x00", "the file " + notUTF8},
		{"NUL in a cell", "name\n" + strings.Repeat("a\n", 20<<10) + "b\x00c\n", "row 20482 " + notUTF8},
		// the limits
		{"name over 512 characters", "name\n" + long(513) + "\n", "row 2: name is over 512 characters"},
		{"version over 512 characters", "name,version\na," + long(513) + "\n", "row 2: version is over 512 characters"},
		{"group over 512 characters", "name,group\na," + long(513) + "\n", "row 2: group is over 512 characters"},
		{"purl over 2 KiB", "name,purl\na,pkg:npm/" + long(2048) + "\n", "row 2: purl is over 2048 bytes"},
		{"cpe over 2 KiB", "name,cpe\na,cpe:2.3:" + long(2048) + "\n", "row 2: cpe is over 2048 bytes"},
		{"33 licences", "name,licenses\na," + strings.Repeat("MIT | ", 32) + "ISC\n", "row 2 has more than 32 licences"},
		{"licence over 512 characters", "name,licenses\na," + long(513) + "\n", "row 2: licenses: a licence is over 512 characters"},
		{"100,001 components", "name\n" + strings.Repeat("a\n", 100_001), "more than 100000 components"},
		{"names over 8 MiB", "name\n" + strings.Repeat(long(512)+"\n", 16_400), "names and versions over 8 MiB in total"},
		{"licences over 4 MiB", "name,licenses\n" + strings.Repeat("a,"+long(512)+"\n", 8_200), "licences over 4 MiB in total"},
		{"100,001 licences", "name,licenses\n" + strings.Repeat("a,MIT | ISC\n", 50_001), "more than 100000 licences in all components"},
	} {
		_, _, err := readSBOMString(t, "CSV", c.body)
		if err == nil || !strings.HasPrefix(err.Error(), "invalid SBOM: "+c.err) {
			t.Errorf("%s: %.200v, want %q", c.name, err, c.err)
		}
	}
}

// TestCSVEcosystem: a row without a package URL gets one by the purl spec's rules for its ecosystem.
func TestCSVEcosystem(t *testing.T) {
	for _, c := range []struct{ eco, group, name, version, want string }{
		{"npm", "", "lodash", "4.17.20", "pkg:npm/lodash@4.17.20"},
		// not lower case as the spec asks: some old packages have capitals, and OSV-Scanner finds them by that name only
		{"NPM", "@Babel", "Core", "7.0.0", "pkg:npm/%40Babel/Core@7.0.0"},
		{"npm", "", "Haraka", "2.8.8", "pkg:npm/Haraka@2.8.8"},
		{"npm", "babel", "core", "7.0.0", "pkg:npm/%40babel/core@7.0.0"},
		{"npm", "", "'@babel/core", "7.0.0", "pkg:npm/%40babel/core@7.0.0"},
		{"npm", "'@babel", "'@babel/core", "7.0.0", "pkg:npm/%40babel/core@7.0.0"},
		{"npm", "", "babel/core", "7.0.0", "pkg:npm/%40babel/core@7.0.0"},
		{"PyPI", "", "Typing_Extensions", "4.1", "pkg:pypi/typing-extensions@4.1"},
		{"pypi", "backend", "Django", "4.2", "pkg:pypi/django@4.2"},
		{"maven", "org.apache.logging.log4j", "log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{"golang", "", "github.com/gorilla/mux", "v1.8.0", "pkg:golang/github.com/gorilla/mux@v1.8.0"},
		{"golang", "github.com/gorilla", "mux", "v1.8.0", "pkg:golang/github.com/gorilla/mux@v1.8.0"},
		// not lower case as the spec asks: OSV-Scanner then finds nothing for it
		{"golang", "", "github.com/Masterminds/goutils", "v1.1.0", "pkg:golang/github.com/Masterminds/goutils@v1.1.0"},
		{"nuget", "", "Newtonsoft.Json", "12.0.1", "pkg:nuget/Newtonsoft.Json@12.0.1"},
		{"gem", "", "rack", "2.2.2", "pkg:gem/rack@2.2.2"},
		{"cargo", "", "time", "0.1.43+x", "pkg:cargo/time@0.1.43%2Bx"},
		{"composer", "Laravel", "Framework", "8.0.0", "pkg:composer/laravel/framework@8.0.0"},
		{"composer", "", "laravel/framework", "", "pkg:composer/laravel/framework"},
		{"", "", "vendor-sdk", "1", ""},
		// a cell stays in its place of the URL
		{"npm", "", "a@9?x=1#y", "1 2", "pkg:npm/a%409%3Fx%3D1%23y@1%202"},
	} {
		body := "name,version,group,ecosystem\n" + c.name + "," + c.version + "," + c.group + "," + c.eco + "\n"
		_, got, err := readSBOMString(t, "CSV", body)
		if err != nil || len(got) != 1 || got[0].purl != c.want {
			t.Errorf("%+v: %+v, %v", c, got, err)
		}
	}
	for _, c := range []struct{ eco, group, name, err string }{
		{"Go", "", "x", "row 3: ecosystem must be cargo, composer, gem, golang, maven, npm, nuget or pypi"},
		{"deb", "", "x", "row 3: ecosystem must be cargo, composer, gem, golang, maven, npm, nuget or pypi"},
		{"maven", "", "log4j-core", "row 3: a maven package needs its group"},
		{"composer", "", "framework", "row 3: a composer package needs its group"},
		{"npm", "", "../../etc", "row 3: name, group and version make no valid npm package URL"},
		{"npm", "", "/lodash", "row 3: name, group and version make no valid npm package URL"},
		{"npm", "@babel", "/core", "row 3: name, group and version make no valid npm package URL"},
		{"golang", "", "/github.com/x/y", "row 3: name, group and version make no valid golang package URL"},
		{"npm", "", "@a/b/c", "row 3: name, group and version make no valid npm package URL"},
		{"pypi", "", "a/b", "row 3: name, group and version make no valid pypi package URL"},
		{"maven", "a/b", "c", "row 3: name, group and version make no valid maven package URL"},
		{"golang", "", "github.com/../x", "row 3: name, group and version make no valid golang package URL"},
		{"cargo", "", "\"a\nb\"", "row 3: name, group and version make no valid cargo package URL"},
	} {
		_, _, err := readSBOMString(t, "CSV", "name,group,ecosystem\nok,,npm\n"+c.name+","+c.group+","+c.eco+"\n")
		if err == nil || err.Error() != "invalid SBOM: "+c.err {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// TestReadCSVSBOMHeap: hostile tables of 45 MiB are refused, or read, without holding much of them (the api's limit is
// 64 MB): a cell that never ends, a row of nothing but separators, big cells in a column that is ignored.
func TestReadCSVSBOMHeap(t *testing.T) {
	const size = 45 << 20
	wide := "name" + strings.Repeat(",", 120<<10) + "\n"
	for _, c := range []struct {
		name, body, err string
	}{
		{"cell", "name\n\"" + strings.Repeat("a", size), "row 2 is over 128 KiB"},
		{"columns", "name" + strings.Repeat(",", size), "row 1 is over 128 KiB"},
		{"wide rows", wide + strings.Repeat("a"+wide[4:], size/len(wide)), ""},
		{"ignored cells", "name,x\n" + strings.Repeat("a,"+strings.Repeat("b", 100<<10)+"\n", size/(100<<10)), ""},
	} {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		base, peak, n := m.HeapAlloc, uint64(0), 0
		var held []sbomComponent // as importSBOM holds a batch
		_, err := normaliseSBOM(strings.NewReader(c.body), "CSV", func(p *sbomComponent) error {
			held = append(held, *p)
			if n++; n%100 == 0 {
				runtime.GC()
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapAlloc-min(base, m.HeapAlloc))
			}
			return nil
		})
		t.Logf("%s: %d rows, peak heap +%.1f MiB, %v", c.name, n, float64(peak)/(1<<20), err)
		if c.err == "" && (err != nil || n < 300) || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) || peak > 16<<20 {
			t.Errorf("%s: %d rows, peak heap +%d MiB, %v", c.name, n, peak>>20, err)
		}
		runtime.KeepAlive(held)
	}
}

// TestCSVCell: no cell starts a formula, in a spreadsheet that splits at a comma, a semicolon or a tab, and csvValue gives back
// exactly what csvCell got.
func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "lodash": "lodash", "a=b": "a=b", "a;b": "a;b", "'": "'", "'a": "'a", "1-2": "1-2", "a\nb": "a\nb",
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@babel": "'@babel", "\tx": "'\tx", "\rx": "'\rx", "\nx": "'\nx",
		"＝1": "'＝1", "＋1": "'＋1", "－1": "'－1", "＠x": "'＠x",
		" =1": "' =1", "\"=1": "'\"=1", "'=1": "''=1", "''=1": "'''=1",
		// where Excel splits at ;, both a ; and a line break start a new cell
		"a;=1": "a;'=1", "a; =1": "a;' =1", "a;\"=1": "a;'\"=1", "a;'=1": "a;''=1", "a;;=1;+2": "a;;'=1;'+2", "a\n=1": "a\n'=1",
		"\n=1": "'\n'=1", "=1;=2": "'=1;'=2", ";=1": ";'=1",
		// a tab too: LibreOffice splits at it unless told otherwise
		"1.0.0\t=2+2": "1.0.0\t'=2+2", "a\t\t=1": "a\t\t'=1", "a\t'=1": "a\t''=1", "a\r\n\t=1": "a\r\n\t'=1", "\t=1": "'\t'=1", "a\tb": "a\tb",
	} {
		if got := csvCell(in); got != want {
			t.Errorf("csvCell(%q) = %q, want %q", in, got, want)
		}
		if got := csvValue(csvCell(in)); got != in {
			t.Errorf("csvValue(csvCell(%q)) = %q", in, got)
		}
	}
}

// FuzzCSVCell: csvValue undoes csvCell, and no part a spreadsheet may take for a cell starts a formula.
func FuzzCSVCell(f *testing.F) {
	for _, s := range []string{"=1", "a;=1", "'\n;'=", "\t'\t=", "\";\"@", "\n\n=", ";;'' \"-"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := csvCell(s)
		if got := csvValue(c); got != s {
			t.Errorf("%q → %q → %q", s, c, got)
		}
		for i, part := range strings.FieldsFunc(c, func(r rune) bool { return r == ';' || r == '\t' || r == '\r' || r == '\n' }) {
			if p := strings.TrimLeft(part, ` "`); p != "" && strings.ContainsAny(p[:1], "=+-@") {
				t.Errorf("%q → %q: part %d starts a formula", s, c, i)
			}
		}
	})
}

// a table's rows are what a spreadsheet shows: this many quoted line breaks don't slow the count or shift it
func TestCSVRowNumbers(t *testing.T) {
	var b strings.Builder
	b.WriteString("name,note\n")
	for i := range 5000 {
		b.WriteString("p" + strconv.Itoa(i) + ",\"a\nb\n\nc\"\n")
	}
	_, _, err := readSBOMString(t, "CSV", b.String()+",x\n")
	if err == nil || err.Error() != "invalid SBOM: row 5002: name is required" {
		t.Error(err)
	}
}
