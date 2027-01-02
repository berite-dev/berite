// Command berite-vuls is what Berite runs of its Vuls image, both times without a network:
//
//	import  cuts the database in /in/vuls.db.zst down to what a check of Windows reads, as /db/vuls.db
//	check   starts Vuls once and prints its version
//	scan    checks the Windows that /in/report.json describes against /db/vuls.db and prints its vulnerabilities
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	bolt "go.etcd.io/bbolt"
)

func main() {
	err := errors.New("usage: berite-vuls import|scan|check")
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "import":
			err = importDB("/in/vuls.db.zst", "/db")
		case "check":
			var out []byte
			out, err = exec.Command("/vuls", "-v").CombinedOutput()
			os.Stdout.Write(out)
		case "scan":
			err = scan("/in/report.json", "/db/vuls.db", os.Stdout)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "berite-vuls:", err)
		os.Exit(1)
	}
}

// minDetections is the fewest vulnerabilities a database may have for Windows: it has over 20,000, so far fewer is damage,
// and an almost empty one would make every server look clean.
const minDetections = 10_000

// importDB unpacks the database beside its copy (bbolt needs the whole file) and removes it again.
func importDB(src, dir string) error {
	full := filepath.Join(dir, "full.db")
	defer os.Remove(full)
	if err := unpack(src, full); err != nil {
		return fmt.Errorf("unpack: %w", err)
	}
	n, err := trim(full, filepath.Join(dir, "vuls.db"))
	if err == nil && n < minDetections {
		err = fmt.Errorf("the database has only %d vulnerabilities of Windows", n)
	}
	return err
}

func unpack(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	z, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(256<<20))
	if err != nil {
		return err
	}
	defer z.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	// the sandbox's memory limit counts what isn't on the disk yet
	for err == nil {
		if _, err = io.CopyN(out, z, 64<<20); err == nil {
			err = out.Sync()
		}
	}
	if err == io.EOF {
		err = nil
	}
	return errors.Join(err, out.Close())
}

// trim copies what a check of Windows reads: Microsoft's part of the database, the tables it looks names up in, and the
// entries its vulnerabilities name. It returns how many vulnerabilities Windows has.
func trim(from, to string) (n int, err error) {
	src, err := bolt.Open(from, 0o400, &bolt.Options{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer src.Close()
	dst, err := bolt.Open(to, 0o644, &bolt.Options{NoFreelistSync: true})
	if err != nil {
		return 0, err
	}
	c := copier{dst: dst}
	err = src.View(func(tx *bolt.Tx) error {
		detections, vulns := bucket(tx, "microsoft", "detection"), tx.Bucket([]byte("vulnerability"))
		if detections == nil || vulns == nil {
			return errors.New("the database has no data for Windows, or its layout has changed")
		}
		for _, name := range []string{"metadata", "datasource", "cwe", "capec", "attack", "microsoft"} {
			b := tx.Bucket([]byte(name))
			if b == nil {
				return fmt.Errorf("the database has no %s: its layout has changed", name)
			}
			if err := c.all(b, name); err != nil {
				return err
			}
		}
		roots, vul, adv := map[string]bool{}, map[string]bool{}, map[string]bool{}
		if err := detections.ForEach(func(k, _ []byte) error { n++; roots[string(k)] = true; return nil }); err != nil {
			return err
		}
		root := func(ids map[string]bool, copy bool) error {
			return c.some(vulns, "root", ids, copy, func(v []byte) error {
				var x struct{ Advisories, Vulnerabilities []string }
				err := json.Unmarshal(v, &x)
				for _, id := range x.Advisories {
					adv[id] = true
				}
				for _, id := range x.Vulnerabilities {
					vul[id] = true
				}
				return err
			})
		}
		if err := root(roots, false); err != nil {
			return err
		}
		// a vulnerability names its roots by source, also other systems' (Debian's tracker): Vuls looks each one up
		if err := c.some(vulns, "vulnerability", vul, true, func(v []byte) error {
			var x map[string]map[string]json.RawMessage
			err := json.Unmarshal(v, &x)
			for _, m := range x {
				for id := range m {
					roots[id] = true
				}
			}
			return err
		}); err != nil {
			return err
		}
		if err := root(roots, true); err != nil {
			return err
		}
		return c.some(vulns, "advisory", adv, true, nil)
	})
	if err == nil && c.tx != nil {
		err = c.tx.Commit()
	}
	return n, errors.Join(err, dst.Close())
}

// copier writes to dst in transactions of 32 MiB, which it holds in memory.
type copier struct {
	dst  *bolt.DB
	tx   *bolt.Tx
	size int
}

func (c *copier) put(k, v []byte, path ...string) (err error) {
	if c.tx == nil {
		if c.tx, err = c.dst.Begin(true); err != nil {
			return err
		}
	}
	b, err := c.tx.CreateBucketIfNotExists([]byte(path[0]))
	for _, p := range path[1:] {
		if err == nil {
			b, err = b.CreateBucketIfNotExists([]byte(p))
		}
	}
	if err != nil {
		return err
	}
	b.FillPercent = 0.95 // the keys come in order
	if err := b.Put(k, v); err != nil {
		return err
	}
	if c.size += len(k) + len(v); c.size > 32<<20 {
		err, c.tx, c.size = c.tx.Commit(), nil, 0
	}
	return err
}

func (c *copier) all(b *bolt.Bucket, path ...string) error {
	return b.ForEach(func(k, v []byte) error {
		if v == nil {
			return c.all(b.Bucket(k), append(slices.Clip(path), string(k))...)
		}
		return c.put(k, v, path...)
	})
}

// some gives see each entry of vulnerability/<name> that ids has, and copies it if copy is set.
func (c *copier) some(vulns *bolt.Bucket, name string, ids map[string]bool, copy bool, see func([]byte) error) error {
	b := vulns.Bucket([]byte(name))
	if b == nil {
		return fmt.Errorf("the database has no vulnerability/%s: its layout has changed", name)
	}
	return b.ForEach(func(k, v []byte) error {
		if !ids[string(k)] {
			return nil
		}
		if copy {
			if err := c.put(k, v, "vulnerability", name); err != nil {
				return err
			}
		}
		if see == nil {
			return nil
		}
		return see(v)
	})
}

func bucket(tx *bolt.Tx, name, in string) *bolt.Bucket {
	if b := tx.Bucket([]byte(name)); b != nil {
		return b.Bucket([]byte(in))
	}
	return nil
}

// report is the Windows to check.
type report struct {
	Build    int      `json:"build"`
	Revision int      `json:"revision"`
	Server   bool     `json:"server"`
	Arch     string   `json:"arch"` // x64 or ARM64
	KBs      []string `json:"kbs"`  // installed updates, such as KB5133464
}

// info is the report as systeminfo prints it in English, which Vuls reads. It has only what Vuls uses.
func (r *report) info() string {
	kind := "Standalone Workstation"
	name := "Microsoft Windows"
	if r.Server {
		kind, name = "Standalone Server", "Microsoft Windows Server"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\r\nHost Name:                 VM\r\nOS Name:                   %s\r\nOS Version:                10.0.%d N/A Build %d\r\n", name, r.Build, r.Build)
	fmt.Fprintf(&b, "OS Configuration:          %s\r\nSystem Type:               %s-based PC\r\n", kind, r.Arch)
	fmt.Fprintf(&b, "Hotfix(s):                 %d Hotfix(s) Installed.\r\n", len(r.KBs))
	for i, kb := range r.KBs {
		fmt.Fprintf(&b, "                           [%02d]: %s\r\n", i+1, kb)
	}
	return b.String()
}

// vuln is one line of the answer.
type vuln struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	URL      string   `json:"url"`
	KBs      []string `json:"kbs"` // the updates that fix it; none: Microsoft fixes it with a setting, or not yet
}

type answer struct {
	Release string `json:"release"` // the Windows Vuls took it for
	Vulns   []vuln `json:"vulns"`
}

// read takes what Berite uses from Vuls' answer, a list with one result.
func read(r io.Reader) (*answer, error) {
	var results []struct {
		Release     string
		Errors      []string
		ScannedCves map[string]struct {
			WindowsKBFixedIns []string
			CveContents       struct {
				Microsoft []struct{ Title, Cvss3Severity, SourceLink string }
			}
		}
	}
	if err := json.NewDecoder(r).Decode(&results); err != nil {
		return nil, fmt.Errorf("answer: %w", err)
	}
	if len(results) != 1 || len(results[0].Errors) > 0 {
		return nil, fmt.Errorf("answer: %d results, errors %.500q", len(results), results)
	}
	a := &answer{Release: results[0].Release, Vulns: []vuln{}}
	for id, c := range results[0].ScannedCves {
		v := vuln{ID: id, KBs: slices.Sorted(slices.Values(c.WindowsKBFixedIns))}
		if len(c.CveContents.Microsoft) > 0 {
			m := c.CveContents.Microsoft[0]
			v.Title, v.Severity, v.URL = m.Title, strings.ToLower(m.Cvss3Severity), m.SourceLink
		}
		a.Vulns = append(a.Vulns, v)
	}
	slices.SortFunc(a.Vulns, func(x, y vuln) int { return strings.Compare(x.ID, y.ID) })
	return a, nil
}

// scan asks a Vuls server of its own, the only way Vuls checks a machine it can't reach.
func scan(in, db string, out io.Writer) error {
	b, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var rep report
	if err := json.Unmarshal(b, &rep); err != nil {
		return err
	}
	const config, listen = "/tmp/config.toml", "127.0.0.1:5515"
	if err := os.WriteFile(config, fmt.Appendf(nil, "version = \"v2\"\n[vuls2]\npath = %q\nskipUpdate = true\n", db), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("/vuls", "server", "-config", config, "-listen", listen, "-results-dir", "/tmp/results", "-log-dir", "/tmp")
	cmd.Dir, cmd.Env, cmd.Stderr = "/tmp", append(os.Environ(), "HOME=/tmp"), os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	defer cmd.Process.Kill()
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		if resp, err := http.Get("http://" + listen + "/health"); err == nil {
			resp.Body.Close()
			break
		}
		select {
		case err := <-ended:
			return fmt.Errorf("vuls ended: %v", err)
		default:
			if time.Since(start) > time.Minute {
				return errors.New("vuls didn't start within a minute")
			}
		}
	}
	req, _ := http.NewRequest("POST", "http://"+listen+"/vuls", strings.NewReader(rep.info()))
	req.Header = http.Header{"Content-Type": {"text/plain"}, "X-Vuls-Os-Family": {"windows"}, "X-Vuls-Server-Name": {"vm"},
		"X-Vuls-Kernel-Version": {fmt.Sprintf("10.0.%d.%d", rep.Build, rep.Revision)}}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return fmt.Errorf("vuls answered %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	a, err := read(resp.Body)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(a)
}
