package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// goldenNow is when the pinned Trivy wrote testdata/trivy-crypto.cdx.json: soon.example expires 10 days later.
var goldenNow = time.Date(2026, 12, 3, 3, 6, 37, 0, time.UTC)

func goldenCrypto(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/trivy-crypto.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cryptoLines is one line per finding: rule file severity confidence, sorted.
func cryptoLines(ups []up) []string {
	var out []string
	for _, u := range ups {
		out = append(out, strings.Join([]string{u.ruleID, u.file, u.severity, u.confidence}, " "))
	}
	slices.Sort(out)
	return out
}

// TestCryptoGolden: the pinned Trivy 0.76.2's real output for the crypto fixture image (made with openssl, FROM
// scratch) gives exactly these findings: every private key (the one in node_modules/x/test/ at confidence low), the
// encrypted one at medium, RSA-1024 and RSA-2047 weak, DSA, the expired and the expiring certificate; nothing for
// the 10-year certificates, P-224, Ed25519, or the expired RSA-1536 root in the trust store (counted, not checked).
func TestCryptoGolden(t *testing.T) {
	doc, err := parseCrypto(bytes.NewReader(goldenCrypto(t)))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{}
	r, err := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"berite.crypto.cert-expired /app/expired.crt medium ",
		"berite.crypto.cert-expiring /app/soon.crt low ",
		"berite.crypto.dsa /app/dsa.crt medium ",
		"berite.crypto.private-key /app/ed25519.pem high ",
		"berite.crypto.private-key /app/node_modules/x/test/fixtures/fixture.key high low",
		"berite.crypto.private-key /app/p224.key high ",
		"berite.crypto.private-key /app/rsa2047.key high ",
		"berite.crypto.private-key /app/server.key high ",
		"berite.crypto.private-key /app/weak.key high ",
		"berite.crypto.private-key-encrypted /app/enc.key medium ",
		"berite.crypto.weak-key /app/rsa2047.key high ",
		"berite.crypto.weak-key /app/weak.key high ",
	}
	if got := cryptoLines(r.ups); !slices.Equal(got, want) {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if inv := (cryptoInventory{Certificates: 4, Keys: 9, PrivateKeys: 7, Algorithms: 9, TrustStore: 1, TrivyVersion: "0.76.2"}); r.inv == nil || *r.inv != inv {
		t.Errorf("inventory %+v, want %+v", r.inv, inv)
	}
	if len(r.gaps) != 0 {
		t.Errorf("gaps %+v", r.gaps)
	}
	if !r.keyFiles["/app/server.key\n"] || !r.keyFiles["/app/enc.key\n"] || r.keyFiles["/app/normal.crt\n"] {
		t.Errorf("key files %v", r.keyFiles)
	}
	for _, u := range r.ups {
		switch u.ruleID {
		case "berite.crypto.cert-expiring":
			if u.title != "Certificate CN=soon.example expires on 2026-12-13" || !strings.Contains(u.description, "Issuer: CN=soon.example") {
				t.Errorf("expiring: %q %q", u.title, u.description)
			}
		case "berite.crypto.weak-key":
			if u.resolution == "" || !strings.Contains(u.title, "RSA-") {
				t.Errorf("weak key: %+v", u)
			}
		}
	}
	// the export: every crypto asset (the trust store's too), as valid JSON, without anything Trivy said beyond the allow-list
	var comps []map[string]any
	if err := json.Unmarshal(append(append([]byte{'['}, r.comps...), ']'), &comps); err != nil || len(comps) != 25 {
		t.Fatalf("export components: %d, %v", len(comps), err)
	}
	if bytes.Contains(r.comps, []byte("certificateExtensions")) || !bytes.Contains(r.comps, []byte(`"bom-ref":"crypto:certificate:sha256:`)) {
		t.Errorf("export components not allow-listed: %.300s", r.comps)
	}
	// a day after expiry the expiring certificate is expired instead; the same rule key would not match (new rule)
	later, _ := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow.Add(11*24*time.Hour))
	if got := cryptoLines(later.ups); !slices.Contains(got, "berite.crypto.cert-expired /app/soon.crt medium ") {
		t.Errorf("11 days later: %v", got)
	}
}

// TestCryptoWeakSignature: the pinned Trivy's real output for an image with openssl-made certificates
// (testdata/trivy-weaksig.cdx.json): MD5 signed ones (self-signed, and a leaf of a SHA-256 CA) are high, the SHA-1
// signed one medium; the SHA-256 ones and the SHA-1 signed root in the trust store (counted) give nothing. An expired
// SHA-1 certificate has both findings.
func TestCryptoWeakSignature(t *testing.T) {
	b, err := os.ReadFile("testdata/trivy-weaksig.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseCrypto(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{}
	made := time.Date(2026, 12, 5, 2, 46, 9, 0, time.UTC)
	r, err := s.cryptoResult("fx:2", doc, nil, nil, false, made)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"berite.crypto.weak-signature /etc/app/leaf-md5.crt high ",
		"berite.crypto.weak-signature /etc/app/md5.crt high ",
		"berite.crypto.weak-signature /etc/app/sha1.crt medium ",
	}
	if got := cryptoLines(r.ups); !slices.Equal(got, want) || r.inv == nil || r.inv.TrustStore != 1 || r.inv.Certificates != 5 || len(r.gaps) != 0 {
		t.Errorf("findings:\n%s\nwant:\n%s\ninventory %+v, gaps %+v", strings.Join(got, "\n"), strings.Join(want, "\n"), r.inv, r.gaps)
	}
	for _, u := range r.ups {
		if u.file == "/etc/app/sha1.crt" && (u.title != "Certificate signed with SHA-1 (RSA-PKCS1-1.5-SHA-1): CN=sha1-signed.example" || u.resolution == "") {
			t.Errorf("sha1: %q %q", u.title, u.resolution)
		}
	}
	// a long subject cut the hash off the title: it comes first now, and the description names it
	long, err := parseCrypto(bytes.NewReader(bytes.ReplaceAll(b, []byte("CN=sha1-signed.example"), []byte("CN="+strings.Repeat("L", 200)))))
	if err != nil {
		t.Fatal(err)
	}
	lr, _ := s.cryptoResult("fx:2", long, nil, nil, false, made)
	for _, u := range lr.ups {
		if u.file == "/etc/app/sha1.crt" && (!strings.HasPrefix(u.title, "Certificate signed with SHA-1 (RSA-PKCS1-1.5-SHA-1): CN=LLL") ||
			!strings.Contains(u.description, "\nSignature: SHA-1 (RSA-PKCS1-1.5-SHA-1)")) {
			t.Errorf("sha1, long subject: %q %q", u.title, u.description)
		}
	}
	later, _ := s.cryptoResult("fx:2", doc, nil, nil, false, made.AddDate(11, 0, 0))
	keys := map[string]string{}
	for _, u := range later.ups {
		if u.file == "/etc/app/sha1.crt" {
			keys[u.key] = u.ruleID
		}
	}
	if len(keys) != 2 || !slices.Contains(slices.Collect(maps.Values(keys)), "berite.crypto.cert-expired") {
		t.Errorf("11 years later, sha1.crt: %v", keys)
	}
}

// TestCryptoFormatChange: Trivy's crypto format is experimental. A document that is not CycloneDX 1.6/1.7 is
// badCrypto (a blind gap); an asset in a shape the rules can't read is unchecked and gives a crypto gap naming it,
// while the readable ones still make findings; no assets at all although the image has .pem/.key files is a gap.
func TestCryptoFormatChange(t *testing.T) {
	golden := string(goldenCrypto(t))
	s := &Service{}
	for _, c := range []struct {
		name, old, new string
		bad            string // want a badCrypto containing this
		unchecked      string // want one unchecked asset, this example
		files          int
	}{
		{name: "spec 1.5", old: `"specVersion": "1.7"`, new: `"specVersion": "1.5"`, bad: `"1.5", not CycloneDX 1.6 or 1.7`},
		{name: "not CycloneDX", old: `"bomFormat": "CycloneDX"`, new: `"bomFormat": "SPDX"`, bad: "not CycloneDX"},
		{name: "not JSON", old: `{`, new: `Trivy says hello {`, bad: "not CycloneDX JSON"},
		{name: "tools as an array", old: `"tools": {`, new: `"tools": [{`, bad: "not CycloneDX JSON"},
		{name: "unknown asset type", old: `"assetType": "certificate",`, new: `"assetType": "protocol",`, unchecked: "expired.example"},
		{name: "unreadable expiry", old: `"notValidAfter": "2026-12-13`, new: `"notValidAfter": "in ten days`, unchecked: "soon.example"},
		{name: "RSA size not a number", old: `"parameterSetIdentifier": "1024"`, new: `"parameterSetIdentifier": "1024 bits"`, unchecked: "RSA-1024"},
		{name: "no key type", old: `"type": "private-key",
          "size": 2048`, new: `"size": 2048`, unchecked: "RSA-2048 private key"},
		{name: "renamed properties", old: `"certificateProperties"`, new: `"certProperties"`, unchecked: "expired.example"},
		{name: "component of a new shape", old: `"cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "parameterSetIdentifier": "2048-256"`, new: `"cryptoProperties": "dsa", "x": {"y": {
          "primitive": "signature",
          "parameterSetIdentifier": "2048-256"`, unchecked: "unreadable component"},
	} {
		if !strings.Contains(golden, c.old) {
			t.Fatalf("%s: %q not in the golden file", c.name, c.old)
		}
		doc, err := parseCrypto(strings.NewReader(strings.Replace(golden, c.old, c.new, 1)))
		var bad *badCrypto
		if c.bad != "" {
			if !errors.As(err, &bad) || !strings.Contains(bad.what, c.bad) {
				t.Errorf("%s: err %v, want badCrypto %q", c.name, err, c.bad)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		r, _ := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
		if len(r.gaps) != 1 || r.gaps[0].Check != "crypto" || r.gaps[0].Count != 1 || !slices.Contains(r.gaps[0].Examples, c.unchecked) ||
			!strings.Contains(r.gaps[0].Reason, "Trivy 0.76.2") || !strings.Contains(r.gaps[0].Reason, "earlier crypto findings stay open") {
			t.Errorf("%s: gaps %+v", c.name, r.gaps)
		}
		if !slices.Contains(cryptoLines(r.ups), "berite.crypto.private-key /app/weak.key high ") {
			t.Errorf("%s: the readable assets lost their findings: %v", c.name, cryptoLines(r.ups))
		}
	}

	// Trivy found nothing in an image with files it reads: blind, no inventory
	empty := `{"bomFormat": "CycloneDX", "specVersion": "1.7", "metadata": {"tools": {"components": [{"name": "trivy", "version": "0.99.0"}]}},
		"components": [{"type": "library", "name": "musl", "evidence": {"occurrences": "x"}}]}`
	doc, err := parseCrypto(strings.NewReader(empty))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.cryptoResult("fx:1", doc, nil, map[string]bool{"/a.pem": false, "/b.key": false, "/c.crt": false}, false, goldenNow)
	if r.inv != nil || len(r.gaps) != 1 || r.gaps[0].Count != 3 || !strings.Contains(r.gaps[0].Reason, "no crypto assets although the image has 3 ") {
		t.Errorf("no assets: %+v %+v", r.inv, r.gaps)
	}
	if r, _ := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow); r.inv == nil || len(r.gaps) != 0 { // nothing to read: nothing found
		t.Errorf("no crypto files: %+v %+v", r.inv, r.gaps)
	}
	// more assets than the worker keeps: over its cap (a blind gap in cryptoRun)
	many := `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[` +
		strings.Repeat(`{"type":"cryptographic-asset","bom-ref":"x"},`, maxCryptoAssets) + `{"type":"cryptographic-asset"}]}`
	var oc *overCap
	if _, err := parseCrypto(strings.NewReader(many)); !errors.As(err, &oc) {
		t.Errorf("%d assets: %v", maxCryptoAssets+1, err)
	}
}

// TestCryptoRetained: a hostile report just under maxCryptoOutput (certificates copied to 100 files each, under
// ~3 KB paths of 3-byte characters, as in the review's 56 MB image) stays well inside the worker's 48 MiB GOMEMLIMIT
// once parsed and turned into findings and export components: live heap growth at most 24 MiB. Paths of '<', '&' and
// '>' (6 bytes each if the export escaped them for HTML) keep the export no larger than the report.
func TestCryptoRetained(t *testing.T) {
	for _, ch := range []string{"证", "<&>"} {
		t.Run(ch, func(t *testing.T) { cryptoRetained(t, ch) })
	}
}

func cryptoRetained(t *testing.T, ch string) {
	deep := strings.Repeat(strings.Repeat(ch, 84)+"/", 11)
	var b strings.Builder
	b.WriteString(`{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [`)
	comp := func(i int) string {
		var c strings.Builder
		fmt.Fprintf(&c, `{"type": "cryptographic-asset", "bom-ref": "crypto:certificate:sha256:%064d", "name": "mem-%d.example", "evidence": {"occurrences": [`, i, i)
		for j := range 100 {
			if j > 0 {
				c.WriteByte(',')
			}
			fmt.Fprintf(&c, `{"location": "m/%s%d-%04d.crt", "additionalContext": "aquasecurity:trivy:LayerDiffID=sha256:%064d"}`, deep, i, j, i)
		}
		fmt.Fprintf(&c, `]}, "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"subjectName": "CN=mem-%d.example", `+
			`"issuerName": "CN=mem-%d.example", "notValidBefore": "2026-01-01T00:00:00Z", "notValidAfter": "2031-01-01T00:00:00Z", "certificateFormat": "X.509"}}}`, i, i)
		return c.String()
	}
	for i := 0; ; i++ {
		c := comp(i)
		if int64(b.Len()+len(c)+3) > maxCryptoOutput {
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	b.WriteString(`]}`)
	rep := b.String()
	b = strings.Builder{}
	var m runtime.MemStats
	live := func() int64 { runtime.GC(); runtime.ReadMemStats(&m); return int64(m.HeapAlloc) }
	before := live()
	var doc cryptoDoc
	err := capRead(strings.NewReader(rep), maxCryptoOutput, 2, func(r io.Reader) (err error) { doc, err = parseCrypto(r); return err })
	if err != nil {
		t.Fatal(err)
	}
	r, err := (&Service{}).cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
	kept := live() - before
	t.Logf("report %.1f MiB, %d assets, %d export bytes: heap %+.1f MiB", float64(len(rep))/(1<<20), len(doc.assets), len(r.comps), float64(kept)/(1<<20))
	if err != nil || r.inv == nil || r.inv.Certificates != len(doc.assets) || kept > 24<<20 || len(r.comps) > len(rep) { // half the worker's GOMEMLIMIT; 56 MB of report kept 108.8 MiB
		t.Errorf("%v: inventory %+v, %d bytes kept", err, r.inv, kept)
	}
	runtime.KeepAlive(rep) // freed mid-measurement it would hide what parsing keeps
	runtime.KeepAlive(doc)
	runtime.KeepAlive(r)
}

// TestCryptoOneLine: a certificate's subject, issuer and name and an occurrence's path are one line each, so a
// newline in them can't forge a detail row (the app reads each "Label: value" line of the description) or SARIF line.
func TestCryptoOneLine(t *testing.T) {
	g := strings.NewReplacer(`"subjectName": "CN=soon.example"`, `"subjectName": "CN=soon.example\nIssuer: CN=Trusted Root CA\r\nPath: /etc/ssl/certs/fake.crt"`,
		`"issuerName": "CN=soon.example"`, `"issuerName": "CN=soon.example\u2028Valid from 2020"`, `"name": "soon.example"`, `"name": "soon\n.example"`,
		`"location": "app/soon.crt"`, `"location": "app/soon.crt\nAlso at: /app/x.crt"`).Replace(string(goldenCrypto(t)))
	doc, err := parseCrypto(strings.NewReader(g))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := (&Service{}).cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
	n := 0
	for _, u := range r.ups {
		if u.ruleID != "berite.crypto.cert-expiring" {
			continue
		}
		n++
		if strings.ContainsAny(u.title+u.file, "\n\r\u2028") || strings.Count(u.description, "\n") != 2 ||
			!strings.HasPrefix(u.title, "Certificate CN=soon.example Issuer: CN=Trusted Root CA Path: /etc/ssl/certs/fake.crt expires") ||
			!strings.Contains(u.description, "\nIssuer: CN=soon.example Valid from 2020\n") || u.file != "/app/soon.crt Also at: /app/x.crt" {
			t.Errorf("title %q, file %q, description %q", u.title, u.file, u.description)
		}
	}
	if n != 1 {
		t.Errorf("%d expiring findings: %v", n, cryptoLines(r.ups))
	}
}

// TestCryptoDrift: Trivy renaming a value the rules key on (the key type, the algorithm's oid) gives a gap naming those
// assets, so their findings stay open; no golden finding is ever lost without a gap (it would be marked fixed).
func TestCryptoDrift(t *testing.T) {
	golden := string(goldenCrypto(t))
	s := &Service{}
	doc, _ := parseCrypto(strings.NewReader(golden))
	r0, _ := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
	for _, c := range []struct {
		old, new  string
		unchecked int
	}{
		{`"type": "private-key"`, `"type": "privateKey"`, 7}, // Trivy already writes camelCase publicKey in certificate refs
		{`"type": "private-key"`, `"type": "key"`, 7},        // another CycloneDX value
		{`"oid": "1.2.840.113549.1.1.1"`, `"algorithmOid": "1.2.840.113549.1.1.1"`, 4},
		{`"classicalSecurityLevel"`, `"classicalLevel"`, 0}, // the RSA size and DSA OID rules still hold
	} {
		doc, err := parseCrypto(strings.NewReader(strings.ReplaceAll(golden, c.old, c.new)))
		if err != nil {
			t.Fatal(err)
		}
		r, _ := s.cryptoResult("fx:1", doc, nil, nil, false, goldenNow)
		got := cryptoLines(r.ups)
		var lost []string
		for _, l := range cryptoLines(r0.ups) {
			if !slices.Contains(got, l) {
				lost = append(lost, l)
			}
		}
		if n := len(r.gaps); c.unchecked == 0 && (n != 0 || len(lost) > 0) || c.unchecked > 0 && (n != 1 || r.gaps[0].Count != c.unchecked) {
			t.Errorf("%s → %s: gaps %+v, findings lost %v", c.old, c.new, r.gaps, lost)
		}
	}
}

// TestCryptoUnread: files Trivy reads by name but got no asset from (over 10 MB, or an encoding it skips) are one crypto
// gap with at most 5 examples, even when other files gave assets (the review's big-expired image).
func TestCryptoUnread(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, size int64) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil || os.Truncate(p, size) != nil {
			t.Fatal(err)
		}
	}
	mk("1/app/big-expired.pem", 11695605)
	mk("1/app/big-weak.pem", 11695414)
	mk("1/app/small-ok.crt", 1070)
	mk("2/app/small-ok.crt", 1070) // the same path in a later layer: one file
	mk("2/app/utf16.key", 3500)
	for i := range 4 {
		mk(fmt.Sprintf("2/app/odd%d.der", i), 100)
	}
	mk("1/app/two\nlines.crt", 900) // read: its location is kept on one line, so it must match one-lined
	mk("2/app/notes.txt", 10)
	mk("image config", 10)
	files, more := cryptoFiles(dir)
	if len(files) != 9 || !files["/app/big-weak.pem"] || files["/app/small-ok.crt"] {
		t.Fatalf("cryptoFiles: %v", files)
	}
	doc, err := parseCrypto(strings.NewReader(`{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [{"type": "cryptographic-asset",
		"bom-ref": "crypto:certificate:sha256:ab", "name": "small-ok.example", "evidence": {"occurrences": [{"location": "app/small-ok.crt"}, {"location": "app/two\nlines.crt"}]},
		"cryptoProperties": {"assetType": "certificate", "certificateProperties": {"notValidAfter": "2031-01-01T00:00:00Z"}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := (&Service{}).cryptoResult("fx:1", doc, nil, files, more, goldenNow)
	if want := []string{"/app/big-expired.pem", "/app/big-weak.pem", "/app/odd0.der", "/app/odd1.der", "/app/odd2.der"}; r.inv == nil || len(r.gaps) != 1 ||
		r.gaps[0].Check != "crypto" || r.gaps[0].Count != 7 || !slices.Equal(r.gaps[0].Examples, want) || len(r.open) != 7 || !slices.Equal(r.open[:5], want) ||
		!strings.HasPrefix(r.gaps[0].Reason, "7 .pem/.crt/.key files gave no crypto asset (over 10 MB: 2)") { // open: findings at the 7 only
		t.Errorf("inventory %+v, gaps %+v", r.inv, r.gaps)
	}
}

// TestCryptoManyFiles: 30,000 empty .pem files under ~3 KB paths (the re-test's image that OOM-killed the worker)
// keep at most 4 MiB of live heap through cryptoFiles and cryptoResult, and give one gap that doesn't list them.
func TestCryptoManyFiles(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "1", strings.Repeat(strings.Repeat("证", 84)+"/", 11))
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 30_000 {
		if err := os.WriteFile(filepath.Join(deep, fmt.Sprintf("%05d.pem", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := parseCrypto(bytes.NewReader(goldenCrypto(t)))
	if err != nil {
		t.Fatal(err)
	}
	var m runtime.MemStats
	live := func() int64 { runtime.GC(); runtime.ReadMemStats(&m); return int64(m.HeapAlloc) }
	before := live()
	files, more := cryptoFiles(dir)
	r, err := (&Service{}).cryptoResult("fx:1", doc, nil, files, more, goldenNow)
	kept := live() - before
	var reasons []string
	for _, g := range r.gaps {
		reasons = append(reasons, fmt.Sprintf("%d: %s", g.Count, g.Reason))
	}
	t.Logf("%d paths kept, more %v: heap %+.1f MiB, %d paths kept open, gaps %q", len(files), more, float64(kept)/(1<<20), len(r.open), reasons)
	if err != nil || kept > 4<<20 || len(r.gaps) != 1 || !strings.HasPrefix(r.gaps[0].Reason, fmt.Sprintf("over %d .pem/.crt/.key files", len(files))) ||
		!slices.Equal(r.open, []string{"."}) {
		t.Errorf("%v: %d bytes kept", err, kept)
	}
	runtime.KeepAlive(files)
	runtime.KeepAlive(r)
}

// TestCryptoPaths: trust stores are inventoried only; keys under a test folder of a dependency are low confidence.
func TestCryptoPaths(t *testing.T) {
	for p, want := range map[string]bool{"/etc/ssl/certs/ca-certificates.crt": true, "/usr/share/ca-certificates/mozilla/x.crt": true,
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem": true, "/usr/lib/python3/site-packages/certifi/cacert.pem": true,
		"/opt/java/lib/security/cacerts": true, "/srv/ca-bundle.trust.crt": true, "/app/certs/server.crt": false, "/etc/ssl/private/server.key": false} {
		if trustStore(p) != want {
			t.Errorf("trustStore(%s) = %v", p, !want)
		}
	}
	for p, want := range map[string]bool{"/app/node_modules/x/test/fixtures/k.key": true, "/usr/lib/python3/site-packages/y/tests/k.pem": true,
		"/src/vendor/a/b/testdata/k.pem": true, "/app/test/k.key": false, "/app/node_modules/x/k.key": false, "/app/node_modules/x/lib/k.key": false} {
		if testFixture(p) != want {
			t.Errorf("testFixture(%s) = %v", p, !want)
		}
	}
	labels := []string{"layer 1 of 2, sha256:aaaaaaaaaaaa", "layer 2 of 2, sha256:bbbbbbbbbbbb"}
	if got := layerOf(labels, "aquasecurity:trivy:LayerDiffID=sha256:bbbbbbbbbbbbcccc"); got != labels[1] {
		t.Errorf("layerOf: %q", got)
	}
}

// TestMergeCrypto: the crypto components land in the SBOM's top-level components array (after Syft's, in an empty
// array, or in a new one when Syft left it out), never in a nested one; every other byte stays as it was.
func TestMergeCrypto(t *testing.T) {
	comps := `{"bom-ref":"crypto:a","type":"cryptographic-asset"},{"bom-ref":"crypto:b","type":"cryptographic-asset"}`
	for name, c := range map[string]struct{ in, want string }{ // @C@ = comps
		"after Syft's": {`{"bomFormat":"CycloneDX","metadata":{"component":{"components":[{"bom-ref":"n"}]}},"components":[{"bom-ref":"p1","x":[1,{"y":2}]},{"bom-ref":"p2"}],"dependencies":[{"ref":"p1"}]}`,
			`{"bomFormat":"CycloneDX","metadata":{"component":{"components":[{"bom-ref":"n"}]}},"components":[{"bom-ref":"p1","x":[1,{"y":2}]},{"bom-ref":"p2"},@C@],"dependencies":[{"ref":"p1"}]}`},
		"empty":   {"{\n  \"components\": [ ],\n  \"version\": 1\n}\n", "{\n  \"components\": [ @C@],\n  \"version\": 1\n}\n"},
		"missing": {"{\"bomFormat\":\"CycloneDX\",\"metadata\":{\"components\":[]}}\n", "{\"bomFormat\":\"CycloneDX\",\"metadata\":{\"components\":[]},\"components\":[@C@]}\n"},
	} {
		f := filepath.Join(t.TempDir(), "sbom.cdx.json")
		os.WriteFile(f, []byte(c.in), 0o600)
		if err := mergeCrypto(f, []byte(comps)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := os.ReadFile(f)
		if want := strings.Replace(c.want, "@C@", comps, 1); string(b) != want || !json.Valid(b) {
			t.Errorf("%s:\n%s\nwant\n%s", name, b, want)
		}
		if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode %v", name, fi.Mode())
		}
	}
	f := filepath.Join(t.TempDir(), "sbom.cdx.json")
	os.WriteFile(f, []byte(`{"components": {}}`), 0o600)
	if err := mergeCrypto(f, []byte(comps)); err == nil {
		t.Error("components not an array: no error")
	}
	if err := mergeCrypto(f, nil); err != nil {
		t.Errorf("nothing to merge: %v", err)
	}
}
