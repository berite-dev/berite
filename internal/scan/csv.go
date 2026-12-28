package scan

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/berite-dev/berite/internal/jsonstream"
	"github.com/berite-dev/berite/internal/web"
)

// sbomColumns are the columns of an SBOM as a CSV table. An import may also have one named ecosystem.
var sbomColumns = []string{"name", "version", "purl", "type", "group", "cpe", "licenses"}

// ecosystems are the package URL types an import builds from a row's group, name and version.
var ecosystems = []string{"cargo", "composer", "gem", "golang", "maven", "npm", "nuget", "pypi"}

// listSep separates the values of one cell. No SPDX expression has a | in it; one in a license's name is doubled.
const listSep = " | "

// maxCSVRow bounds a row's bytes, which encoding/csv holds whole: a quote that is never closed makes the rest of the
// file one cell. A component at every limit takes about 80 KiB.
const maxCSVRow = 128 << 10

// maxCSVExportRow bounds what the SBOM table holds of one package. A hostile image can give one megabytes of licenses,
// and 16 downloads at once must fit into the api's 64 MB.
const maxCSVExportRow = 512 << 10

// A cell that starts with one of these is a formula to a spreadsheet. Where Excel separates cells by ; (Turkey, most of
// Europe) it splits ours at each ; and line break inside them too, and LibreOffice at each tab, so what follows one may
// be a cell of its own.
const formula = `[ "']*[=+\-@＝＋－＠]`

var (
	formulaStart = regexp.MustCompile(`^(?:[ "']*[\t\r\n]|` + formula + `)`)
	formulaIn    = regexp.MustCompile(`([;\t\r\n])(` + formula + `)`)
	quotedIn     = regexp.MustCompile(`([;\t\r\n])'(` + formula + `)`)
)

// csvCell puts a ' in front of whatever a spreadsheet would run as a formula: names come from the scanned software.
func csvCell(s string) string {
	s = formulaIn.ReplaceAllString(s, "$1'$2")
	if formulaStart.MatchString(s) {
		return "'" + s
	}
	return s
}

// csvValue takes exactly csvCell's ' away again.
func csvValue(s string) string {
	if v, ok := strings.CutPrefix(s, "'"); ok && formulaStart.MatchString(v) {
		s = v
	}
	return quotedIn.ReplaceAllString(s, "$1$2")
}

// csvSBOM is normaliseSBOM for a table with one component per row, its columns found by the names in the first row.
func csvSBOM(body io.Reader, add func(*sbomComponent) error) (*sbomDoc, error) {
	limit := &io.LimitedReader{R: body, N: maxCSVRow}
	in := bufio.NewReaderSize(limit, 16<<10)
	if mark, _ := in.Peek(3); string(mark) == "\uFEFF" {
		in.Discard(3)
	}
	notText := func(at string) error {
		return invalidSBOM(`%s is not UTF-8 text: save the file as UTF-8 (in Excel: "CSV UTF-8 (Comma delimited)")`, at)
	}
	head, err := in.Peek(in.Size())
	if err != nil && err != io.EOF { // an upload that stalled: its request is over, so the rows read so far can't be stored
		return nil, err
	}
	if bytes.IndexByte(head, 0) >= 0 { // UTF-16
		return nil, notText("the file")
	}
	r := csv.NewReader(in)
	r.ReuseRecord, r.FieldsPerRecord = true, -1
	// the separator is the one that gives a name column
	try := csv.NewReader(bytes.NewReader(head))
	try.Comma = ';'
	if cells, _ := try.Read(); len(cells) > 1 && slices.ContainsFunc(cells, func(c string) bool { return strings.EqualFold(strings.TrimSpace(c), "name") }) {
		r.Comma = ';'
	}
	doc, p := &sbomDoc{Format: "CSV"}, &sbomReader{add: add}
	var columns []string // by position; "" = ignored
	row, breaks := 0, 0  // breaks: line breaks inside the cells so far, which are lines of the file but no rows
	for {
		limit.N = int64(maxCSVRow + in.Size())
		cells, err := r.Read()
		row++
		var bad *csv.ParseError
		if errors.As(err, &bad) {
			row = bad.StartLine - breaks
		} else if len(cells) > 0 {
			line, _ := r.FieldPos(0)
			row = line - breaks
		}
		at := "row " + strconv.Itoa(row)
		switch {
		case limit.N <= 0:
			return nil, invalidSBOM("%s is over %d KiB: is a double quote never closed?", at, maxCSVRow>>10)
		case bad != nil:
			return nil, invalidSBOM("%s: a double quote is in the wrong place or never closed", at)
		case err == io.EOF && columns == nil:
			return nil, invalidSBOM("the body is empty")
		case err == io.EOF && p.n == 0: // as the product's next SBOM it would mark all its findings fixed
			return nil, invalidSBOM("the table has no components")
		case err == io.EOF:
			return doc, nil
		case err != nil:
			return nil, err
		}
		for _, c := range cells {
			if !utf8.ValidString(c) || strings.IndexByte(c, 0) >= 0 {
				return nil, notText(at)
			}
			// encoding/csv takes the CR of a CR LF away. Without any LF the whole file is the header row.
			if strings.Contains(strings.TrimRight(c, "\r"), "\r") {
				return nil, invalidSBOM(`%s has line ends of old Macs: save the file as "CSV UTF-8 (Comma delimited)"`, at)
			}
			breaks += strings.Count(c, "\n")
		}
		if columns == nil {
			columns = make([]string, len(cells))
			for i, c := range cells {
				switch k := strings.ToLower(strings.TrimSpace(c)); {
				case k != "ecosystem" && !slices.Contains(sbomColumns, k):
					if c = clean(oneLine(c), 60); c != "" {
						doc.ignored = append(doc.ignored, c)
					}
				case slices.Contains(columns, k):
					return nil, invalidSBOM("the header row has two %q columns", k) // k is one of ours
				default:
					columns[i] = k
				}
			}
			if !slices.Contains(columns, "name") {
				return nil, invalidSBOM(`the header row has no "name" column`)
			}
			continue
		}
		filled := func(c string) bool { return strings.TrimSpace(c) != "" }
		if slices.ContainsFunc(cells[min(len(cells), len(columns)):], filled) {
			return nil, invalidSBOM("%s has more cells than the header row has columns", at)
		}
		if !slices.ContainsFunc(cells, filled) { // Excel writes the separators of empty rows below the table too
			continue
		}
		c, ecosystem := &sbomComponent{}, ""
		for i, cell := range cells[:min(len(cells), len(columns))] { // Excel leaves out a row's last separators
			if columns[i] == "" {
				continue
			}
			v := strings.TrimSpace(csvValue(cell)) // a copy: cell is part of the whole row's memory
			switch columns[i] {
			case "name":
				c.name = v
			case "version":
				c.version = v
			case "purl":
				c.purl = v
			case "type":
				c.typ = v
			case "group":
				c.group = v
			case "cpe":
				c.cpe = v
			case "ecosystem":
				ecosystem = strings.ToLower(v)
			case "licenses":
				for l := range strings.SplitSeq(strings.ReplaceAll(v, "||", "\x00"), "|") { // no cell has a NUL
					if l = strings.TrimSpace(strings.ReplaceAll(l, "\x00", "|")); l != "" {
						c.licenses = append(c.licenses, l)
					}
				}
			}
		}
		if len(c.licenses) > maxSBOMLicenses {
			return nil, invalidSBOM("%s has more than %d licences", at, maxSBOMLicenses)
		}
		if err := sbomCheck(at+": ", c); err != nil {
			return nil, err
		}
		if c.typ == "file" { // as in the other formats
			continue
		}
		if c.name == "" {
			return nil, invalidSBOM("%s: name is required", at)
		}
		if c.purl == "" && ecosystem != "" {
			if c.purl, err = ecosystemPURL(at, ecosystem, c.group, c.name, c.version); err != nil {
				return nil, err
			}
		}
		if err := p.emit(c); err != nil {
			if ae := (addErr{}); errors.As(err, &ae) {
				err = ae.err
			}
			return nil, err
		}
	}
}

// ecosystemPURL builds a package URL by the purl spec's rules for its type, with one exception: npm names and Go module
// paths keep their upper case letters, as Syft writes them, because OSV-Scanner finds nothing for the lower-case ones.
func ecosystemPURL(at, typ, group, name, version string) (string, error) {
	switch typ {
	case "composer":
		group, name = strings.ToLower(group), strings.ToLower(name)
	case "pypi":
		group, name = "", pep503(name)
	case "cargo", "gem", "nuget": // no namespace
		group = ""
	case "npm", "golang", "maven":
	default:
		last := len(ecosystems) - 1
		return "", invalidSBOM("%s: ecosystem must be %s or %s", at, strings.Join(ecosystems[:last], ", "), ecosystems[last])
	}
	if group != "" { // some lists give it in the name too
		name = strings.TrimPrefix(name, group+"/")
	} else if i := strings.IndexByte(name, '/'); i > 0 && (typ == "npm" || typ == "composer") { // others only there
		group, name = name[:i], name[i+1:]
	}
	if typ == "npm" && group != "" && group[0] != '@' { // the group is the scope
		group = "@" + group
	}
	if group == "" && (typ == "maven" || typ == "composer") {
		return "", invalidSBOM("%s: a %s package needs its group", at, typ)
	}
	segs := []string{group, name}
	if typ == "golang" { // a path of any length
		segs = strings.Split(group+"/"+name, "/")
	}
	if group == "" {
		segs = segs[1:]
	}
	escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	for i, s := range segs {
		segs[i] = escape(s)
	}
	purl := "pkg:" + typ + "/" + strings.Join(segs, "/")
	if version != "" {
		purl += "@" + escape(version)
	}
	if !validPURL(purl) {
		return "", invalidSBOM("%s: name, group and version make no valid %s package URL", at, typ)
	}
	return purl, nil
}

// csvDownload starts a table's download. The byte order mark is for Excel, which reads other letters than English ones
// wrong without it; the line ends are RFC 4180's.
func csvDownload(w http.ResponseWriter, columns []string) *csv.Writer {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment")
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(blobWriteTimeout)) // as serveBlob
	io.WriteString(w, "\uFEFF")
	out := csv.NewWriter(w)
	out.UseCRLF = true
	out.Write(columns)
	return out
}

// endDownload ends it. After an error the connection is cut: half a table must not look like a whole one.
func endDownload(out *csv.Writer, what string, err error) {
	out.Flush()
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("download cut off", "file", what, "err", err)
	} else if err = cmp.Or(err, out.Error()); err != nil {
		slog.Warn("download cut off: the client was too slow or left", "file", what, "limit", blobWriteTimeout)
	}
	if err != nil {
		panic(http.ErrAbortHandler)
	}
}

// SBOMCSV handles GET /v1/scans/{id}/sbom.csv: the packages of the scan's CycloneDX file as a table csvSBOM reads back.
func (s *Service) SBOMCSV(w http.ResponseWriter, r *http.Request) {
	f := s.openBlob(w, r, "sbom.cdx.json")
	if f == nil {
		return
	}
	defer f.Close()
	out := csvDownload(w, sbomColumns)
	g := &jsonstream.Guard{R: f}
	endDownload(out, f.Name(), jsonstream.Each(g, func(dec *json.Decoder) error {
		row, size := make([]string, len(sbomColumns)), 0
		add := func(s string) error {
			if size += len(s) + 16; size > maxCSVExportRow { // 16: a string's header
				return fmt.Errorf("a package with over %d KiB for its row", maxCSVExportRow>>10)
			}
			return nil
		}
		// read field by field: what the table leaves out, such as the places of a certificate, is never held
		if err := jsonstream.Object(dec, func(k string) error {
			i := slices.Index(sbomColumns, k)
			if i < 0 {
				return jsonstream.Skip(dec)
			}
			if k == "licenses" {
				var licenses []string
				err := jsonstream.Array(dec, func() error {
					var l struct {
						License    struct{ ID, Name string }
						Expression string
					}
					if err := g.Decode(dec, &l); err != nil {
						return err
					}
					licenses = append(licenses, strings.ReplaceAll(inert(cmp.Or(l.License.ID, l.License.Name, l.Expression)), "|", "||"))
					return add(licenses[len(licenses)-1])
				})
				row[i] = strings.Join(licenses, listSep)
				return err
			}
			if err := g.Decode(dec, &row[i]); err != nil {
				return err
			}
			if k != "purl" && k != "cpe" { // left as they are, for the import to refuse
				row[i] = inert(row[i]) // as the import makes them: a table can't hold a lone CR
			}
			return add(row[i])
		}); err != nil {
			return err
		}
		if typ := row[slices.Index(sbomColumns, "type")]; typ == "file" || typ == "cryptographic-asset" { // no packages
			return nil
		}
		for i, v := range row {
			row[i] = csvCell(v)
		}
		return out.Write(row)
	}, "components"))
}

// findingsCSVCols are the columns of the findings table, named and worded as GET /v1/findings does; url is filled in per
// row. No description, code, evidence or AI answer: they can hold the scanned code, and nobody could read the table.
const findingsCSVCols = `f.id, f.severity, f.status, f.kind, left(f.title, 32768) AS title, f.rule_id, array_to_string(f.aliases, '` + listSep + `') AS aliases,
	f.asset, left(f.file, 8192) AS file, f.line, left(f.purl, 8192) AS purl, array_to_string(f.fixed_in, '` + listSep + `') AS fixed_in,
	f.confidence, f.reachable, f.risk, f.kev, f.epss, array_to_string(f.cwe, '` + listSep + `') AS cwe, f.first_seen, f.last_seen, f.fixed_at,
	f.ignored_reason, f.ignored_note,
	(SELECT string_agg(s.scanner, '` + listSep + `' ORDER BY s.scanner) FROM finding_source s WHERE s.finding_id = f.id) AS scanners, '' AS url`

// csvPage is the most rows of a page of the findings table; one of long rows ends at about 1 MiB.
var csvPage = 1000

// FindingsCSV handles GET /v1/findings.csv: every finding GET /v1/findings lists for the same filters, in its order, and
// severity=critical|high|medium|low|info for those of one severity.
// It is read a page at a time, each its own query and written after it, so neither the api nor the database holds more
// than a page and a slow reader keeps no connection. A finding is as it was when its page was read, and one that is new
// since the start is left out. shortcut: with sort=risk, one whose risk changes meanwhile can be missing or there twice;
// read the ids first if that bothers anyone.
func (s *Service) FindingsCSV(w http.ResponseWriter, r *http.Request) {
	if !onlyParams(w, r, append(slices.Clip(filterParams), "severity")...) {
		return
	}
	severity, ok := readSeverity(w, r)
	if !ok {
		return
	}
	f, ok := readFilter(w, r, int64(math.MaxInt64), min(csvPage, 50))
	if !ok {
		return
	}
	if severity != "" {
		f.args = append(f.args, severity)
		f.where += " AND f.severity = $" + strconv.Itoa(len(f.args))
	}
	after := len(f.args) // sort=risk: the last row's risk as it was read, not as it is by now
	if f.sort == "risk" {
		f.args = append(f.args, math.Inf(1))
	}
	query := f.list(findingsCSVCols, "$"+strconv.Itoa(after+1)+"::float8")
	var out *csv.Writer
	for {
		var page [][]string
		rows, err := s.Pool.Query(r.Context(), query, uncached(f.args)...)
		if err == nil {
			risk := slices.IndexFunc(rows.FieldDescriptions(), func(c pgconn.FieldDescription) bool { return c.Name == "risk" })
			for size := 0; size < 1<<20 && rows.Next(); {
				var values []any
				if values, err = rows.Values(); err != nil {
					break
				}
				if f.args[0] = values[0]; f.sort == "risk" {
					f.args[after] = cmp.Or(values[risk], any(-1.0))
				}
				row := make([]string, len(values))
				for i, v := range values {
					switch v := v.(type) {
					case nil:
					case time.Time:
						row[i] = v.Format(time.RFC3339Nano) // as in JSON
					case float64:
						row[i] = strconv.FormatFloat(v, 'f', -1, 64) // not 5e-05
					default:
						row[i] = csvCell(fmt.Sprint(v))
					}
					size += len(row[i])
				}
				row[len(row)-1] = s.findingPage(values[0].(int64))
				page = append(page, row)
			}
			rows.Close()
			err = cmp.Or(err, rows.Err())
			f.args[1] = min(csvPage, 2*len(page)) // the rest of a page that ended early was read for nothing
		}
		if err != nil && out == nil {
			slog.Error("findings table", "err", err)
			web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		if out == nil {
			var columns []string
			for _, c := range rows.FieldDescriptions() {
				columns = append(columns, c.Name)
			}
			out = csvDownload(w, columns)
		}
		for _, row := range page {
			out.Write(row)
		}
		if err != nil || out.Error() != nil || len(page) == 0 {
			endDownload(out, "findings.csv", err)
			return
		}
		out.Flush()
	}
}
