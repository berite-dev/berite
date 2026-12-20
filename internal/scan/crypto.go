package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
)

// Crypto assets of an image: Trivy's crypto inventory (CycloneDX cryptographic-asset components, experimental
// upstream, so read strictly), Berite's own rules on its standard CycloneDX fields, and the inventory appended to the
// image's CycloneDX export, so the SBOM download is also the CBOM. Offline: security levels are built into Trivy.
var trivyCrypto = scanner{
	name:  "trivy-crypto",
	title: "Crypto inventory",
	image: trivy.image,
	// --ignorefile/--config "": a .trivyignore or trivy.yaml must not steer the run. --pkg-types os: the language
	// analysers would want the Java DB for any JAR, which an offline run never has (and packages are dropped anyway).
	cmd: []string{"image", "--input", "/in/image.tar", "--scanners", "crypto", "--format", "cyclonedx", "--quiet",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check", "--disable-telemetry",
		"--cache-dir", "/tmp/trivy", "--ignorefile", "", "--config", "", "--pkg-types", "os"},
	kind:    "crypto",
	version: trivy.version,
}

var maxCryptoOutput int64 = 8 << 20 // a var for the over-cap test; kept about twice over once parsed (TestCryptoRetained), 64 MiB OOM-killed the worker

const (
	rsaOID         = "1.2.840.113549.1.1.1"
	dsaOID         = "1.2.840.10040.4.1"
	expiringWithin = 30 * 24 * time.Hour
	cryptoBlind    = "Trivy's crypto inventory did not finish (%s), so crypto checks did not run: earlier crypto findings stay open"
)

type cryptoRel struct {
	Type string `json:"type,omitempty"`
	Ref  string `json:"ref,omitempty"`
}

type cryptoHash struct {
	Alg     string `json:"alg,omitempty"`
	Content string `json:"content,omitempty"`
}

// cryptoAsset is one cryptographic-asset component: the fields Berite reads and exports. Nothing else of Trivy's
// output is kept, and Trivy never puts key values in it.
type cryptoAsset struct {
	BOMRef   string `json:"bom-ref"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	Evidence struct {
		Occurrences []struct {
			Location          string `json:"location"`
			AdditionalContext string `json:"additionalContext,omitempty"`
		} `json:"occurrences,omitempty"`
	} `json:"evidence"`
	CryptoProperties struct {
		AssetType           string `json:"assetType"`
		AlgorithmProperties *struct {
			Primitive                string `json:"primitive,omitempty"`
			ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
			AlgorithmFamily          string `json:"algorithmFamily,omitempty"`
			EllipticCurve            string `json:"ellipticCurve,omitempty"`
			ClassicalSecurityLevel   *int   `json:"classicalSecurityLevel,omitempty"`
			NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
		} `json:"algorithmProperties,omitempty"`
		CertificateProperties *struct {
			SerialNumber               string      `json:"serialNumber,omitempty"`
			SubjectName                string      `json:"subjectName,omitempty"`
			IssuerName                 string      `json:"issuerName,omitempty"`
			NotValidBefore             string      `json:"notValidBefore,omitempty"`
			NotValidAfter              string      `json:"notValidAfter,omitempty"`
			CertificateFormat          string      `json:"certificateFormat,omitempty"`
			Fingerprint                *cryptoHash `json:"fingerprint,omitempty"`
			RelatedCryptographicAssets []cryptoRel `json:"relatedCryptographicAssets,omitempty"`
		} `json:"certificateProperties,omitempty"`
		RelatedCryptoMaterialProperties *struct {
			Type                       string      `json:"type,omitempty"`
			Size                       int         `json:"size,omitempty"`
			Fingerprint                *cryptoHash `json:"fingerprint,omitempty"`
			RelatedCryptographicAssets []cryptoRel `json:"relatedCryptographicAssets,omitempty"`
		} `json:"relatedCryptoMaterialProperties,omitempty"`
		OID string `json:"oid,omitempty"`
	} `json:"cryptoProperties"`
}

// cryptoDoc is Trivy's crypto output: its cryptographic-asset components (texts cleaned) and Trivy's version.
type cryptoDoc struct {
	assets  []cryptoAsset
	version string
}

// badCrypto: Trivy's output is not the CycloneDX this Berite reads. err is the parse error, so an output that ends
// early (Trivy failed) is told apart by io.EOF.
type badCrypto struct {
	what string
	err  error
}

func (e *badCrypto) Error() string { return e.what }
func (e *badCrypto) Unwrap() error { return e.err }

// parseCrypto reads Trivy's CycloneDX crypto output strictly, one component at a time (the worker has 64 MiB):
// CycloneDX 1.6 or 1.7, else a *badCrypto. Other components (Trivy adds the image's packages) are dropped. Over
// maxCryptoAssets is an *overCap.
func parseCrypto(r io.Reader) (cryptoDoc, error) {
	var out cryptoDoc
	var format, spec string
	dec := json.NewDecoder(r)
	err := func() error {
		if t, err := dec.Token(); err != nil {
			return fmt.Errorf("not a JSON object: %w", err)
		} else if t != json.Delim('{') {
			return errors.New("not a JSON object")
		}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			switch k {
			case "bomFormat":
				err = dec.Decode(&format)
			case "specVersion":
				err = dec.Decode(&spec)
			case "metadata":
				var m struct {
					Tools struct {
						Components []struct{ Name, Version string } `json:"components"`
					} `json:"tools"`
				}
				err = dec.Decode(&m)
				for _, t := range m.Tools.Components {
					if t.Name == "trivy" {
						out.version = clean(t.Version, 50)
					}
				}
			case "components":
				err = cryptoComponents(dec, &out)
			default:
				err = jsonstream.Skip(dec)
			}
			if err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}()
	if oc := (*overCap)(nil); errors.As(err, &oc) {
		return cryptoDoc{}, err
	} else if err != nil {
		return cryptoDoc{}, &badCrypto{clean("output is not CycloneDX JSON: "+err.Error(), 200), err}
	}
	if format != "CycloneDX" || spec != "1.6" && spec != "1.7" {
		return cryptoDoc{}, &badCrypto{clean(fmt.Sprintf("output is %q %q, not CycloneDX 1.6 or 1.7", format, spec), 200), nil}
	}
	return out, nil
}

// maxCryptoAssets bounds what a crypto run keeps in memory; real images have a few hundred (mostly trust-store roots).
const maxCryptoAssets = 5000

// cryptoComponents reads the components array at dec into out: the cryptographic-asset ones, texts cleaned. One that
// doesn't decode is kept as an unreadable asset (cryptoFindings counts it unchecked).
func cryptoComponents(dec *json.Decoder, out *cryptoDoc) error {
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return fmt.Errorf("components is not an array: %v", err)
	}
	for dec.More() {
		var raw json.RawMessage // one component: jsonCaps bounds it
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		var c cryptoAsset
		if err := json.Unmarshal(raw, &c); err != nil {
			var probe struct{ Type string }
			if json.Unmarshal(raw, &probe) == nil && probe.Type != "cryptographic-asset" {
				continue // a package in a shape the crypto rules never read
			}
			c = cryptoAsset{Type: "cryptographic-asset", Name: "unreadable component"}
		}
		if c.Type != "cryptographic-asset" {
			continue
		}
		if len(out.assets) == maxCryptoAssets {
			return &overCap{fmt.Sprintf("report had over %d crypto assets", maxCryptoAssets)}
		}
		c.BOMRef, c.Name = clean(c.BOMRef, 500), clean(oneLine(c.Name), 200)
		for i := range c.Evidence.Occurrences {
			o := &c.Evidence.Occurrences[i]
			o.Location, o.AdditionalContext = clean(oneLine(o.Location), maxPath), clean(o.AdditionalContext, 200)
		}
		if p := c.CryptoProperties.CertificateProperties; p != nil {
			p.SubjectName, p.IssuerName = clean(oneLine(p.SubjectName), 500), clean(oneLine(p.IssuerName), 500)
		}
		out.assets = append(out.assets, c)
	}
	_, err := dec.Token()
	return err
}

// oneLine collapses all whitespace: a newline in a subject or path would forge a detail row in the app and SARIF.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// cryptoInventory is scan.crypto: the image's certificates, keys and algorithms outside trust stores (private keys
// anywhere), and the trust-store certificates, which are inventoried but not checked.
type cryptoInventory struct {
	Certificates int    `json:"certificates"`
	Keys         int    `json:"keys"`
	PrivateKeys  int    `json:"private_keys"`
	Algorithms   int    `json:"algorithms"`
	TrustStore   int    `json:"trust_store"`
	TrivyVersion string `json:"trivy_version"`
}

// cryptoFindings applies Berite's crypto rules at time now to doc's assets on the image asset (labels: unpackLayers'
// layer names). Fingerprint = rule + Trivy's content identity (bom-ref: certificate or key digest, algorithm OID +
// parameters), not the path, so a file moved to another layer keeps its finding. unchecked names assets a rule
// needs a field of that is missing or unreadable; keyFiles are the path ("/"+location) + "\n" + layer label of each
// private key.
func (s *Service) cryptoFindings(asset string, doc cryptoDoc, labels []string, now time.Time) (ups []up, inv cryptoInventory, unchecked []string, keyFiles map[string]bool) {
	keyFiles = map[string]bool{}
	algs := map[string]*cryptoAsset{} // a certificate names its signature algorithm by bom-ref
	for i, c := range doc.assets {
		if c.CryptoProperties.AssetType == "algorithm" {
			algs[c.BOMRef] = &doc.assets[i]
		}
	}
	for _, c := range doc.assets {
		var occ, checked []string
		layer := map[string]string{}
		for _, o := range c.Evidence.Occurrences {
			if o.Location == "" {
				continue
			}
			p := "/" + strings.TrimPrefix(o.Location, "/")
			occ = append(occ, p)
			if _, ok := layer[p]; !ok {
				layer[p] = layerOf(labels, o.AdditionalContext)
			}
			if !trustStore(p) {
				checked = append(checked, p)
			}
		}
		slices.Sort(occ)
		slices.Sort(checked)
		occ, checked = slices.Compact(occ), slices.Compact(checked)
		cp := c.CryptoProperties
		bad := func() { unchecked = append(unchecked, cmp.Or(c.Name, c.BOMRef, cp.AssetType)) }
		if c.BOMRef == "" || len(occ) == 0 {
			bad()
			continue
		}
		var rule, sev, title string
		var weak [3]string // a second rule of a certificate: rule, severity, title
		var desc []string
		at := checked // the paths a rule looks at: trust stores only inventoried
		switch cp.AssetType {
		case "certificate":
			p := cp.CertificateProperties
			if p == nil {
				bad()
				continue
			}
			until, err := time.Parse(time.RFC3339, p.NotValidAfter)
			if err != nil {
				bad()
				continue
			}
			if len(checked) == 0 {
				inv.TrustStore++
				continue
			}
			inv.Certificates++
			subj, sig := cmp.Or(p.SubjectName, c.Name), ""
			switch {
			case until.Before(now):
				rule, sev, title = "cert-expired", "medium", "Certificate "+subj+" expired on "+until.UTC().Format(time.DateOnly)
			case until.Before(now.Add(expiringWithin)):
				rule, sev, title = "cert-expiring", "low", "Certificate "+subj+" expires on "+until.UTC().Format(time.DateOnly)
			}
			for _, r := range p.RelatedCryptographicAssets {
				if a := algs[r.Ref]; r.Type == "algorithm" && a != nil {
					if w, ok := weakSignatures[a.CryptoProperties.OID]; ok { // the hash before the subject: a long one is cut at 120
						sig = w[1] + " (" + a.Name + ")"
						weak = [3]string{"weak-signature", w[0], "Certificate signed with " + sig + ": " + subj}
					}
				}
			}
			desc = []string{"Certificate: " + subj, "Issuer: " + p.IssuerName, "Valid from " + p.NotValidBefore + " until " + p.NotValidAfter}
			if sig != "" {
				desc = append(desc, "Signature: "+sig)
			}
		case "algorithm":
			p := cp.AlgorithmProperties
			bits, err := 0, error(nil)
			if p == nil {
				err = errors.New("no algorithm properties")
			} else if cp.OID == "" { // the size and DSA rules key on it
				err = errors.New("no OID")
			} else if cp.OID == rsaOID {
				bits, err = strconv.Atoi(p.ParameterSetIdentifier)
			}
			if err != nil {
				bad()
				continue
			}
			if len(checked) == 0 { // a trust-store certificate's algorithm
				continue
			}
			inv.Algorithms++
			level := p.ClassicalSecurityLevel
			switch {
			case level != nil && *level < 112:
				rule, sev, title = "weak-key", "high", fmt.Sprintf("Weak key: %s (%d-bit security, under 112)", c.Name, *level)
			case cp.OID == rsaOID && bits < 2048:
				rule, sev, title = "weak-key", "high", "Weak key: "+c.Name+" (RSA under 2048 bits)"
			case cp.OID == dsaOID:
				rule, sev, title = "dsa", "medium", "DSA key: "+c.Name+" (DSA may only verify old signatures)"
			}
			desc = []string{"Algorithm: " + c.Name + " (OID " + cp.OID + ")", "Parameters: " + cmp.Or(p.ParameterSetIdentifier, p.EllipticCurve, "none given")}
			if level != nil {
				desc = append(desc, fmt.Sprintf("Classical security level: %d bits", *level))
			}
		case "related-crypto-material":
			p := cp.RelatedCryptoMaterialProperties
			if p == nil || p.Type != "private-key" && p.Type != "public-key" { // another value: a format change, not a key to skip
				bad()
				continue
			}
			if p.Type == "public-key" {
				if len(checked) > 0 {
					inv.Keys++
				}
				continue
			}
			at = occ // a private key is a finding wherever it is
			inv.Keys++
			inv.PrivateKeys++
			for _, o := range occ {
				keyFiles[o+"\n"+layer[o]] = true // a key at the same path in another layer is another key
			}
			rule, sev, title = "private-key", "high", "Private key in the image: "+c.Name
			if p.Size == 0 && len(p.RelatedCryptographicAssets) == 0 { // Trivy gives an encrypted key only its format and digest
				rule, sev, title = "private-key-encrypted", "medium", "Encrypted private key in the image: "+c.Name
			}
			desc = []string{"Key: " + c.Name}
		default:
			bad()
			continue
		}
		if rule == "" && weak[0] == "" {
			continue
		}
		conf := ""
		if !slices.ContainsFunc(at, func(p string) bool { return !testFixture(p) }) {
			conf = "low"
		}
		if len(at) > 1 {
			also := "Also at: " + strings.Join(at[1:min(len(at), 6)], ", ")
			if len(at) > 6 {
				also += fmt.Sprintf(" and %d more", len(at)-6)
			}
			desc = append(desc, also)
		}
		for _, f := range [][3]string{{rule, sev, title}, weak} {
			if f[0] == "" {
				continue
			}
			ups = append(ups, up{key: s.fingerprint(key("crypto", asset, f[0], c.BOMRef)), kind: "crypto", scanner: trivyCrypto.name,
				ruleID: "berite.crypto." + f[0], title: clean(f[2], 120), file: at[0], severity: f[1], confidence: conf,
				resource: layer[at[0]], description: strings.Join(desc, "\n"), resolution: cryptoFix[f[0]]})
		}
	}
	return ups, inv, unchecked, keyFiles
}

// weakSignatures are the certificate signature algorithms (by OID) whose hash lets a forger make another certificate
// with the same signature: severity and hash. MD2, MD4 and MD5 collide in seconds; SHA-1 has had chosen-prefix
// collisions since 2020.
var weakSignatures = map[string][2]string{
	"1.2.840.113549.1.1.2": {"high", "MD2"},     // md2WithRSAEncryption
	"1.2.840.113549.1.1.3": {"high", "MD4"},     // md4WithRSAEncryption
	"1.2.840.113549.1.1.4": {"high", "MD5"},     // md5WithRSAEncryption
	"1.2.840.113549.1.1.5": {"medium", "SHA-1"}, // sha1WithRSAEncryption
	"1.3.14.3.2.29":        {"medium", "SHA-1"}, // sha1WithRSASignature (OIW)
	"1.2.840.10040.4.3":    {"medium", "SHA-1"}, // dsa-with-sha1
	"1.3.14.3.2.27":        {"medium", "SHA-1"}, // dsaWithSHA1 (OIW)
	"1.2.840.10045.4.1":    {"medium", "SHA-1"}, // ecdsa-with-SHA1
}

// cryptoFix is each crypto rule's fix hint (the finding's resolution).
var cryptoFix = map[string]string{
	"private-key":           "Remove the key from the image, replace it, and mount it at run time from a secret store.",
	"private-key-encrypted": "Remove the key from the image and mount it at run time from a secret store; its passphrase is its only protection.",
	"weak-key":              "Replace the key with RSA of 2048 bits or more, or an elliptic-curve key such as P-256 or Ed25519.",
	"dsa":                   "Replace the DSA key with an RSA (2048 bits or more) or elliptic-curve key.",
	"cert-expired":          "Renew the certificate, or remove it from the image if nothing uses it.",
	"cert-expiring":         "Renew the certificate before it expires, then rebuild the image.",
	"weak-signature":        "Reissue the certificate signed with SHA-256 or stronger, then rebuild the image.",
}

// layerOf names the layer of a Trivy occurrence context ("aquasecurity:trivy:LayerDiffID=sha256:…") as
// unpackLayers' labels do; "" if unknown.
func layerOf(labels []string, ctx string) string {
	_, d, ok := strings.Cut(ctx, "LayerDiffID=")
	if !ok || len(d) < len("sha256:")+12 {
		return ""
	}
	for _, l := range labels {
		if strings.HasSuffix(l, ", "+d[:len("sha256:")+12]) {
			return l
		}
	}
	return ""
}

// trustStore: a CA bundle or folder a distro or runtime ships. Its certificates are inventoried, not checked: a base
// image holds hundreds of roots.
func trustStore(p string) bool {
	for _, d := range []string{"/etc/ssl/certs/", "/usr/share/ca-certificates/", "/etc/pki/ca-trust/", "/etc/ca-certificates/"} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	b := path.Base(p)
	return b == "cacerts" || b == "cacert.pem" || b == "ca-certificates.crt" ||
		strings.HasPrefix(b, "ca-bundle") && (strings.HasSuffix(b, ".crt") || strings.HasSuffix(b, ".pem"))
}

// testFixture: a path under a test or fixture folder inside a dependency folder (node_modules, site-packages,
// vendor). Keys there are mostly test data, so their findings get confidence low; they stay open.
func testFixture(p string) bool {
	dep := false
	for _, seg := range strings.Split(path.Dir(p), "/") {
		seg = strings.ToLower(seg)
		switch {
		case seg == "node_modules" || seg == "site-packages" || seg == "dist-packages" || seg == "vendor":
			dep = true
		case dep && (strings.HasPrefix(seg, "test") || strings.HasPrefix(seg, "fixture") || seg == "__tests__"):
			return true
		}
	}
	return false
}

// maxCryptoPaths bounds the path text cryptoFiles keeps: real images have a few hundred such files under ~100 B paths,
// a hostile one 30,000 under 3 KB paths.
const maxCryptoPaths = 1 << 20

// cryptoFiles lists the files under unpackLayers' tree dir that Trivy's crypto scanner reads by extension, as image
// paths cleaned as parseCrypto keeps a location ("/app/x.pem"), each true if over 10 MB (Trivy skips those). more: it
// stopped at maxCryptoPaths bytes of paths, so files is only a part.
// shortcut: it lists files a later layer deletes too, which Trivy never sees; read whiteouts if that gives false gaps.
func cryptoFiles(dir string) (files map[string]bool, more bool) {
	files = map[string]bool{}
	size := 0
	root, err := os.OpenRoot(dir)
	if err != nil {
		return files, false
	}
	defer root.Close()
	walkRoot(root, ".", func(p string, d fs.DirEntry, err error) error { // in batches: an image's author fills folders
		if err == nil && d.Type().IsRegular() && slices.Contains([]string{".pem", ".der", ".crt", ".cer", ".key"}, strings.ToLower(path.Ext(p))) {
			if fi, err := d.Info(); err == nil {
				_, name, _ := strings.Cut(p, "/") // drop the layer folder
				f := "/" + clean(oneLine(name), maxPath)
				if _, ok := files[f]; !ok {
					if size += len(f); size > maxCryptoPaths {
						more = true
						return filepath.SkipAll
					}
				}
				files[f] = files[f] || fi.Size() > 10<<20
			}
		}
		return nil
	})
	return files, more
}

// cryptoResult is one image's crypto run.
type cryptoResult struct {
	ups      []up
	inv      *cryptoInventory // nil: the run was blind
	comps    []byte           // the cryptographic-asset components for the export, comma-separated JSON objects
	keyFiles map[string]bool  // path + "\n" + layer of each private key; empty if blind
	gaps     []coverageGap    // check "crypto": the image's earlier crypto findings stay open
	open     []string         // the paths whose earlier crypto findings stay open (keepOpen); "." all
}

// cryptoRun runs Trivy's crypto inventory on the image tarball tar as user, sandboxed with no network, and applies
// cryptoFindings. A run that fails, goes over its cap or prints a format this Berite doesn't read is a blind gap, and
// the scan goes on; so are assets the rules can't read, and no assets at all although the image has files (from
// cryptoFiles) that Trivy reads.
func (s *Service) cryptoRun(ctx context.Context, asset, tar, user string, labels []string, files map[string]bool, more bool) (cryptoResult, error) {
	tc := trivyCrypto
	tc.image = cmp.Or(s.Images[trivy.name], trivy.image) // one Trivy image setting for both Trivy runs
	var failed string
	tc.failed = func(exit int, stderr string) string {
		// the end of Trivy's last line is its innermost error, the one that says why
		e := strings.TrimSpace(inert(scrub(stderr)))
		e = e[strings.LastIndexByte(e, '\n')+1:]
		if r := []rune(e); len(r) > 200 {
			e = "…" + string(r[len(r)-199:])
		}
		failed = fmt.Sprintf("Trivy exited %d: %s", exit, e)
		return ""
	}
	spec := docker.Spec{User: user, Mounts: []docker.Mount{{Type: "bind", Source: tar, Target: "/in/image.tar", ReadOnly: true}, docker.Tmp}}
	var doc cryptoDoc
	steps(ctx).start(tc.title)
	err := s.sandboxed(ctx, &tc, spec, func(r io.Reader) error {
		return capRead(r, maxCryptoOutput, 2, func(r io.Reader) (err error) {
			doc, err = parseCrypto(r)
			return err
		})
	})
	steps(ctx).end(tc.title) // a blind run is done too
	var oc *overCap
	var bad *badCrypto
	var ce *classErr
	what := ""
	switch {
	case err != nil && ctx.Err() != nil:
		return cryptoResult{}, err
	case errors.As(err, &oc):
		what = oc.what
	case errors.As(err, &bad):
		what = bad.what
	case errors.As(err, &ce) && ce.class == "scanner_failed":
		what = cmp.Or(failed, "Trivy failed")
	case errors.As(err, &ce) && ce.class == "scanner_oom":
		what = "Trivy was killed at its memory limit"
	case err != nil:
		return cryptoResult{}, err
	}
	if what != "" {
		return cryptoResult{gaps: []coverageGap{{File: ".", Check: "crypto", Count: 1, Examples: []string{what}, Reason: fmt.Sprintf(cryptoBlind, what)}}, open: []string{"."}}, nil
	}
	return s.cryptoResult(asset, doc, labels, files, more, time.Now())
}

// cryptoResult turns a parsed crypto run into its result at time now: the findings, the inventory, the export's
// components, and its gaps. files: the image's files Trivy reads (cryptoFiles).
func (s *Service) cryptoResult(asset string, doc cryptoDoc, labels []string, files map[string]bool, more bool, now time.Time) (cryptoResult, error) {
	if len(doc.assets) == 0 && len(files) > 0 {
		what := fmt.Sprintf("%d .pem, .der, .crt, .cer or .key files", len(files))
		return cryptoResult{gaps: []coverageGap{{File: ".", Check: "crypto", Count: len(files), Examples: []string{what},
			Reason: "Trivy reported no crypto assets although the image has " + what + ", so crypto checks did not run: earlier crypto findings stay open"}},
			open: []string{"."}}, nil
	}
	var r cryptoResult
	var inv cryptoInventory
	var unchecked []string
	r.ups, inv, unchecked, r.keyFiles = s.cryptoFindings(asset, doc, labels, now)
	inv.TrivyVersion = doc.version
	r.inv = &inv
	if len(unchecked) > 0 {
		r.gaps = append(r.gaps, coverageGap{File: ".", Check: "crypto", Count: len(unchecked), Examples: unchecked[:min(len(unchecked), 5)],
			Reason: fmt.Sprintf("%d crypto assets are in a format this Berite doesn't read (Trivy %s), so they were not checked: earlier crypto findings stay open",
				len(unchecked), cmp.Or(doc.version, "of unknown version"))})
	}
	read := map[string]bool{}
	for _, a := range doc.assets {
		for _, o := range a.Evidence.Occurrences {
			read[strings.TrimPrefix(o.Location, "/")] = true
		}
	}
	var unread []string
	big := 0
	for f, over := range files {
		if !more && !read[f[1:]] {
			unread = append(unread, f)
			if over {
				big++
			}
		}
	}
	if more {
		r.gaps = append(r.gaps, coverageGap{File: ".", Check: "crypto", Count: len(files), Examples: []string{},
			Reason: fmt.Sprintf("over %d .pem/.crt/.key files, too many to compare with Trivy's report, so unread ones are not listed: earlier crypto findings stay open", len(files))})
	}
	if len(unread) > 0 {
		slices.Sort(unread)
		r.gaps = append(r.gaps, coverageGap{File: ".", Check: "crypto", Count: len(unread), Examples: unread[:min(len(unread), 5)],
			Reason: fmt.Sprintf("%d .pem/.crt/.key files gave no crypto asset (over 10 MB: %d), so they were not checked: earlier crypto findings at them stay open", len(unread), big)})
	}
	// findings at unread files stay open and the rest close when gone; any other gap keeps them all open
	if r.open = unread; more || len(unchecked) > 0 {
		r.open = []string{"."}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // a CycloneDX file, not HTML: '<' and '&' stay one byte, as in Trivy's report
	for _, a := range doc.assets {
		if a.CryptoProperties.AssetType == "" { // unreadable: an invalid component in the export
			continue
		}
		if buf.Len() > 0 {
			buf.WriteByte(',')
		}
		if err := enc.Encode(a); err != nil {
			return cryptoResult{}, err
		}
		buf.Truncate(buf.Len() - 1)             // Encode's newline
		if int64(buf.Len()) > maxCryptoOutput { // escapes can still grow it: never past the report's own cap
			r.gaps = append(r.gaps, coverageGap{File: ".", Check: "crypto", Count: len(doc.assets), Examples: []string{},
				Reason: fmt.Sprintf("the crypto inventory is over %d MB as CycloneDX, so it is not in the SBOM export", maxCryptoOutput>>20)})
			return r, nil
		}
	}
	r.comps = buf.Bytes()
	return r, nil
}

// mergeCrypto appends comps (comma-separated JSON objects) to the top-level components array of the CycloneDX file
// sbom, streaming: an SBOM can be hundreds of MB. The file is replaced whole (writeFile), never half-written.
func mergeCrypto(sbom string, comps []byte) error {
	if len(comps) == 0 {
		return nil
	}
	f, err := os.Open(sbom)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	bad := func(err error) error { return fmt.Errorf("merge crypto assets into %s: %w", filepath.Base(sbom), err) }
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return bad(fmt.Errorf("not a JSON object: %v", err))
	}
	at, pre, post := int64(-1), []byte(nil), []byte(nil) // written around comps, so comps is never copied
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		if k != "components" || at >= 0 {
			if err := jsonstream.Skip(dec); err != nil {
				return bad(err)
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return bad(fmt.Errorf("components is not an array: %v", err))
		}
		n := 0
		for ; dec.More(); n++ {
			if err := jsonstream.Skip(dec); err != nil {
				return bad(err)
			}
		}
		at = dec.InputOffset()
		if n > 0 {
			pre = []byte{','}
		}
		if _, err := dec.Token(); err != nil {
			return bad(err)
		}
	}
	if at < 0 { // Syft leaves components out when it found no package
		if _, err := dec.Token(); err != nil {
			return bad(err)
		}
		at, pre, post = dec.InputOffset()-1, []byte(`,"components":[`), []byte{']'}
	}
	if err := writeFile(sbom, func(w io.Writer) error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.CopyN(w, f, at); err != nil {
			return err
		}
		for _, b := range [][]byte{pre, comps, post} {
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
		_, err := io.Copy(w, f)
		return err
	}); err != nil {
		return err
	}
	return os.Chmod(sbom, 0o644)
}
