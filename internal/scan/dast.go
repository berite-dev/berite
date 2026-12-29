package scan

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/jsonstream"
)

// DAST: ZAP baseline (passive) and Nuclei against a target whose origin is in BERITE_DAST_TARGETS, then the Artemis
// runs BERITE_DAST_ARTEMIS turns on and, with BERITE_DAST_NUCLEI=active, Nuclei's attack templates. All run in the
// usual sandbox, but on BERITE_DAST_NETWORK (an internal docker network, checked before every scan) instead of no
// network, with their data (Nuclei templates, ZAP add-ons) from `berite dbupdate`.

// dastScanners is stored in scan.scanner for a dast scan with every opt-in run off; dastNames adds those.
const dastScanners = "zap,nuclei"

// NucleiModes are the values of BERITE_DAST_NUCLEI; active adds the nucleiActive run.
var NucleiModes = []string{"detect", "active"}

// ArtemisModes are the values of BERITE_DAST_ARTEMIS; dastNames has the runs each one adds.
var ArtemisModes = []string{"off", "detect", "inject"}

// dastNames is what a dast scan created now runs, stored in scan.scanner; the worker runs exactly that list.
func (s *Service) dastNames() string {
	names := dastScanners
	switch s.DASTArtemis {
	case "detect":
		names += "," + artemis.name
	case "inject":
		names += "," + artemis.name + "," + artemisInject.name
	}
	if s.DASTNuclei == "active" {
		names += "," + nucleiActive.name
	}
	return names
}

// errDASTDisabled is the 400 for any target while BERITE_DAST_TARGETS is empty.
var errDASTDisabled = errors.New("DAST disabled")

// ParseTargets parses BERITE_DAST_TARGETS, a comma list of origins (scheme://host[:port]), into their canonical form.
// Anything else in an entry (a path, user info, a query) is an error, so a typo can neither widen the list nor empty
// it silently.
func ParseTargets(s string) ([]string, error) {
	var out []string
	for e := range strings.SplitSeq(s, ",") {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		u, err := normTarget(e)
		if err == nil && u.Path != "/" {
			err = errors.New("want an origin (scheme://host[:port]) without a path")
		}
		if err != nil {
			return nil, fmt.Errorf("BERITE_DAST_TARGETS entry %q: %w", e, err)
		}
		out = append(out, u.Scheme+"://"+u.Host)
	}
	return out, nil
}

// CheckTarget returns the canonical form of target if its origin is exactly one of allowed (ParseTargets values).
func CheckTarget(allowed []string, target string) (string, error) {
	if len(allowed) == 0 {
		return "", errDASTDisabled
	}
	u, err := normTarget(target)
	if err != nil {
		return "", fmt.Errorf("target: %w", err)
	}
	if !slices.Contains(allowed, u.Scheme+"://"+u.Host) {
		return "", fmt.Errorf("target origin %s is not in BERITE_DAST_TARGETS", u.Scheme+"://"+u.Host)
	}
	// Nuclei reads a comma in -u as a list of targets; checked on the canonical form, which can decode %2C
	if strings.Contains(u.String(), ",") {
		return "", errors.New("a comma is not allowed in the target (write it as %2C)")
	}
	return u.String(), nil
}

// normTarget parses an http(s) URL into scheme://host:port/path with the port always written out, the host lower
// case without a trailing dot and IPs in their canonical form. It refuses whatever could make two spellings of one
// origin differ or hide another host: user info, non-ASCII (an IDN must be written as xn--), backslashes, spaces,
// IPv4 in shorthand/decimal/hex, IPv6 zones, query and fragment.
func normTarget(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, errors.New("longer than 2048 bytes")
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '\\' }) {
		return nil, errors.New("must be printable ASCII without spaces or backslashes (write an IDN host in its xn-- form)")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, errors.New("not a URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("scheme must be http or https")
	case u.Opaque != "" || u.Host == "":
		return nil, errors.New("want scheme://host")
	case u.User != nil:
		return nil, errors.New("user info (user@ or user:password@) is not allowed")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#"):
		return nil, errors.New("query and fragment are not allowed")
	}
	host, err := normHost(u.Hostname())
	if err != nil {
		return nil, err
	}
	port := map[string]string{"http": "80", "https": "443"}[u.Scheme]
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("port must be 1-65535")
		}
		port = strconv.Itoa(n) // "08080" → "8080"
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("empty port")
	}
	return &url.URL{Scheme: u.Scheme, Host: net.JoinHostPort(host, port), Path: cmp.Or(u.Path, "/"), RawPath: u.RawPath}, nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

func normHost(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(h), ".") // "localhost." is localhost
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("IPv6 zones are not allowed")
		}
		return ip.Unmap().String(), nil
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return "", fmt.Errorf("invalid host %q", h)
		}
	}
	// No top-level domain starts with a digit, so this is an IPv4 shorthand (127.1, 2130706433, 0x7f.1) that
	// resolvers would turn into an address the allow-list never names.
	if l := labels[len(labels)-1]; l[0] >= '0' && l[0] <= '9' {
		return "", errors.New("write an IPv4 address as four decimal numbers (a.b.c.d)")
	}
	return h, nil
}

// originOf is the canonical origin of an absolute URL a scanner reported, "" if it has none.
func originOf(raw string) (origin, path string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", ""
	}
	host, err := normHost(u.Hostname())
	if err != nil {
		return "", ""
	}
	return u.Scheme + "://" + net.JoinHostPort(host, cmp.Or(u.Port(), map[string]string{"http": "80", "https": "443"}[u.Scheme])),
		cmp.Or(u.EscapedPath(), "/")
}

// ZAP 2.17.1 (Apache-2.0): zap-baseline.py = spider for -m minutes + passive rules only, no attacks. Its plan
// (--plan-only) gets processForm/postForm off on the spider job, so ZAP never submits a form (-config spider.* is
// overridden by the plan), and runs via zap.sh -autorun, whose exit 2 = plan warnings is not an error. -silent stops
// every call home and add-on update; the passive beta rules the stable image lacks come from dbupdate (/addons).
// ZAP takes its home dir from /etc/passwd, so -dir points it at the tmpfs; the report goes to stdout, the script's
// own output to stderr. "$1" = target, "$2" = spider minutes, "$3" = the target's canonical origin (never
// interpolated into the script). -host 127.0.0.1: ZAP's key-less API must not listen where the target can reach it,
// whatever image runs. Every request goes through a proxy on 127.0.0.1:9009 that forwards only to the target's
// scheme, host and port and answers 403 to anything else, so a redirect off the target (which ZAP follows), to
// another host or another port of the same host, never gets there, and a root that redirects elsewhere (SSO) still
// gets spidered. When the target refuses or resets a request, the proxy drops ZAP's connection instead of answering
// with an error page ZAP would scan; an answer of 502, 503 or 504 (the app down behind its own proxy) is passed on
// but counted with the dropped ones. A run with no request or over a tenth of them dropped exits 3
// (scanner_incomplete): a site that is down must not look clean. https goes through a CONNECT tunnel, where the proxy
// can't see the answers, so for https the same tenth rule runs on the status codes ZAP itself counts (statsd).
// A crawl stopped at its minute ends with the same report, output and exit code as a finished one; only zap.log tells
// them apart, so the wrapper prints zapCrawled for a finished one (runDAST).
// The image has no registry: compose builds it (deploy/zap), it is never pulled.
var zap = scanner{
	name:  "zap",
	title: "ZAP",
	image: "berite-zap:2.17.1-b2",
	// bash, not BusyBox ash: the API-supplied target passes through this script.
	cmd: []string{"bash", "-c", `set -e
touch /zap/wrk/requests /zap/wrk/unreached /zap/wrk/answers /zap/wrk/down
mkdir -p /home/zap/.ZAP/plugin
cp /addons/*.zap /home/zap/.ZAP/plugin/
python3 - "$3" <<'EOF' &
import http.server as s, select, socket, sys, threading, urllib.parse as up
o = up.urlsplit(sys.argv[1])
origin = (o.scheme, o.hostname, o.port)
def tally(name):
    with open('/zap/wrk/' + name, 'a') as f:
        f.write('x')
def codes(u):
    # ZAP's own counters (statsd), one line per answer: zap.<site>.stats.code.503:1|c
    while True:
        m = u.recv(65536).partition(b'.stats.')[2]
        if m.startswith(b'code.'):
            tally('answers')
            if m[5:8] in (b'502', b'503', b'504'):
                tally('down')
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(('127.0.0.1', 9010))
threading.Thread(target=codes, args=(u,), daemon=True).start()
def relay(a, b):
    with b:
        while True:
            ready = select.select([a, b], [], [], 120)[0]
            if not ready:
                return
            for x in ready:
                d = x.recv(65536)
                if not d:
                    return
                (b if x is a else a).sendall(d)
class H(s.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def drop(self):
        # no answer, not an error page of ours that ZAP would scan as the target's; counted for the check below
        self.close_connection = True
        tally('unreached')
    def do_CONNECT(self):
        h, _, p = self.path.rpartition(':')
        if not p.isdigit() or ('https', h.strip('[]').lower(), int(p)) != origin:
            return self.send_error(403, 'off-target')
        tally('requests')
        try:
            u = socket.create_connection((o.hostname, o.port), 30)
        except OSError:
            return self.drop()
        self.send_response(200, 'Connection established')
        self.end_headers()
        relay(self.connection, u)
        self.close_connection = True
    def do_GET(self):
        t = up.urlsplit(self.path)
        try:
            to = (t.scheme, (t.hostname or '').lower(), t.port or 80)
        except ValueError:
            to = None
        if t.scheme != 'http' or to != origin:
            return self.send_error(403, 'off-target')
        tally('requests')
        try:
            u = socket.create_connection((o.hostname, o.port), 30)
        except OSError:
            return self.drop()
        head = [self.command + ' ' + up.urlunsplit(('', '', t.path or '/', t.query, '')) + ' HTTP/1.1']
        head += [k + ': ' + v for k, v in self.headers.items() if k.lower() not in ('connection', 'keep-alive', 'proxy-connection', 'proxy-authorization')]
        head.append('Connection: close')
        u.sendall(('\r\n'.join(head) + '\r\n\r\n').encode('latin-1'))
        n = int(self.headers.get('Content-Length') or 0)  # shortcut: no chunked request bodies; the spider only GETs
        while n > 0:
            d = self.rfile.read(min(n, 65536))
            if not d:
                break
            u.sendall(d)
            n -= len(d)
        self.close_connection = True
        with u:
            try:
                d = u.recv(65536)
            except ConnectionResetError:
                return self.drop()
            except OSError:
                return
            if d[:5] == b'HTTP/' and d[9:12] in (b'502', b'503', b'504'):
                tally('unreached')  # the target's own proxy says it is down: passed on, and counted
            try:
                while d:
                    self.wfile.write(d)
                    d = u.recv(65536)
            except OSError:  # a slow page (30 s) or ZAP closing its side ends this request only
                pass
    do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = do_GET
s.ThreadingHTTPServer(('127.0.0.1', 9009), H).serve_forever()
EOF
zap-baseline.py --plan-only -t "$1" -m "$2" -I -J report.json >&2
python3 -c "import yaml
p = yaml.safe_load(open('/zap/wrk/zap.yaml'))
[j['parameters'].update(processForm=False, postForm=False, threadCount=2) for j in p['jobs'] if j['type'] == 'spider']
yaml.safe_dump(p, open('/zap/wrk/zap.yaml', 'w'))"
zap.sh -cmd -autorun /zap/wrk/zap.yaml -silent -host 127.0.0.1 -dir /home/zap/.ZAP -Xmx640m \
-config network.connection.httpProxy.enabled=true -config network.connection.httpProxy.host=127.0.0.1 -config network.connection.httpProxy.port=9009 \
-config stats.statsd.host=127.0.0.1 -config stats.statsd.port=9010 -config stats.statsd.prefix=zap >&2 || z=$?
r=$(wc -c </zap/wrk/requests) u=$(wc -c </zap/wrk/unreached)
# shortcut: a connect still waiting (30 s) when ZAP ends is not counted; ZAP itself exits 1 when the root never answers
if [ "$r" = 0 ] || [ $((u * 10)) -gt "$r" ]; then echo "the target did not answer $u of ZAP's $r requests" >&2; exit 3; fi
case "$3" in https:*)
	a=$(wc -c </zap/wrk/answers) d=$(wc -c </zap/wrk/down)
	if [ "$a" = 0 ] || [ $((d * 10)) -gt "$a" ]; then echo "$d of the target's $a answers to ZAP were 502, 503 or 504" >&2; exit 3; fi
esac
[ "${z:-2}" = 2 ] || exit "$z"
if grep -q 'Spider scanning complete: true' /home/zap/.ZAP/zap.log; then echo "` + zapCrawled + `" >&2; fi
cat /zap/wrk/report.json`, "sh"},
	env:     []string{"HOME=/home/zap"},
	kind:    "dast",
	version: "2.17.1",
	failed:  func(exit int, _ string) string { return map[int]string{3: "scanner_incomplete"}[exit] }, // the target did not answer
}

const (
	zapCrawled   = "crawl finished"
	zapCutReason = "ZAP did not finish its one-minute crawl, so it did not check every page and its earlier findings stay open"
)

// Detection-only Nuclei: a template runs only if one of its tags is a detection tag, none is an attack tag
// (second filter), and dbupdate kept it (pruneTemplates). The two lists are also what pruneTemplates checks.
const (
	nucleiTags  = "tech,misconfig,exposure,ssl,headers,cookie,cors,config,panel,detect,token,disclosure"
	nucleiETags = "intrusive,dos,fuzz,rce,sqli,lfi,xss,ssrf,injection,default-login,auth-bypass,oast,file-upload,traversal," +
		"xxe,ssti,crlf,cmdi,code-injection,deserialization,upload,redirect,bruteforce,brute-force"
)

// Nuclei v3.11.1 (MIT) with the pinned, pruned nuclei-templates release only: no update check, no interactsh (OAST
// calls a third-party server), no redirects, http + ssl templates against the target, detection tags only. -nmhe: a
// few failed requests must not make Nuclei drop the target and skip the rest; -stats -sj -si 3600 prints the
// final progress line to stderr, which nucleiDone checks. -or -ot -rsr: no raw request/response or template in the
// JSONL and at most 1 MiB read per response. -ud /templates: Nuclei reads helper files (wordlists) only
// from its template dir, so without it ~260 detection templates fail to load. Rate (-rl) and target (-u) are
// appended per scan.
var nuclei = scanner{
	name:  "nuclei",
	title: "Nuclei",
	image: "berite-nuclei:3.11.1-b1",
	cmd: []string{"-t", "/templates", "-ud", "/templates", "-duc", "-ni", "-dr", "-nmhe", "-pt", "http,ssl", "-tags", nucleiTags, "-etags", nucleiETags,
		"-jsonl", "-or", "-ot", "-rsr", "1048576", "-silent", "-nc", "-timeout", "10", "-retries", "0", "-stats", "-sj", "-si", "3600"},
	env:     []string{"HOME=/tmp"},
	kind:    "dast",
	version: "3.11.1",
	done:    nucleiDone,
}

// nucleiActiveETags are the attack templates even an active run never gets: they stop the target, change it for good,
// guess passwords (as Artemis' own rule), or need a callback server or -dast.
const nucleiActiveETags = "dos,intrusive,bruteforce,brute-force,fuzz,oast,default-login,creds-stuffing,file-upload"

// nucleiActive is Nuclei with the attack templates dbupdate set aside (activeTemplate), a run of its own so that only
// scans that ran it fix its findings (finish). They send exploit payloads, also with POST, PUT and DELETE, so only
// BERITE_DAST_NUCLEI=active runs them. /templates (the detection ones) is there for its helper files only.
var nucleiActive = scanner{
	name:  "nuclei-active",
	title: "Nuclei active checks",
	image: nuclei.image,
	cmd: []string{"-t", "/active", "-ud", "/templates", "-duc", "-ni", "-dr", "-nmhe", "-pt", "http", "-etags", nucleiActiveETags,
		"-jsonl", "-or", "-ot", "-rsr", "1048576", "-silent", "-nc", "-timeout", "10", "-retries", "0", "-stats", "-sj", "-si", "3600"},
	env:     nuclei.env,
	kind:    "dast",
	version: nuclei.version,
	done:    nucleiDone,
}

// nucleiDone fails a Nuclei run whose last stats line is missing, below 100 % or has errors for over a tenth of its
// requests (a healthy target gives well under 1 %; one that is down, over 100 %): findings it did not get to must not
// turn fixed. shortcut: a target that stops in the last tenth of the run passes; count errors per template to catch it.
// shortcut: Nuclei does not go through the proxy and counts no status codes (its stats and JSONL hold none), so a
// target that answers 502-504 only while Nuclei runs passes; route it through the proxy if that matters.
func nucleiDone(stderr string) error {
	lines := strings.Split(stderr, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var st struct{ Percent, Requests, Total, Templates, Errors string }
		if json.Unmarshal([]byte(lines[i]), &st) != nil || st.Percent == "" {
			continue
		}
		req, _ := strconv.Atoi(st.Requests)
		errs, _ := strconv.Atoi(st.Errors)
		if pct, err := strconv.Atoi(st.Percent); err != nil || pct < 100 || errs*10 > req { // over 100: Nuclei only estimates the total
			return &classErr{"scanner_incomplete", fmt.Errorf("nuclei finished at %s %% (%s of %s requests, %s errors, %s templates)",
				st.Percent, st.Requests, st.Total, st.Errors, st.Templates)}
		}
		slog.Info("nuclei done", "templates", st.Templates, "requests", st.Requests)
		return nil
	}
	return &classErr{"scanner_incomplete", errors.New("nuclei printed no final stats")}
}

// Artemis 4.0.0 (BSD-3-Clause, CERT Polska), our own build (deploy/artemis), driven by its run.py. Every request
// goes through run.py's proxy, which refuses any other origin. Not its other modules: they scan more than one origin
// (ports, subdomains, DNS, mail), ask third parties (Shodan, NVD, WHOIS) or guess passwords. Not robots either:
// Artemis has no reporter for it, so it never yields a finding.
var artemis = scanner{
	name:    "artemis",
	title:   "Artemis",
	image:   "berite-artemis:4.0.0-b7",
	cmd:     []string{"bruter,vcs,directory_index"},
	kind:    "dast",
	version: "4.0.0",
	memory:  4 << 30, // the guard's cap; a run peaks near 650 MiB
	done:    artemisDone,
}

// artemisInject is Artemis' injection checks, a run of its own so that only scans that ran them fix their findings
// (finish). They send SQL, path traversal and shell payloads, so only BERITE_DAST_ARTEMIS=inject runs them. Not its
// ORM check: ~11,000 requests per crawled URL is far past BERITE_DAST_MAX_REQUESTS.
var artemisInject = scanner{
	name:    "artemis-inject",
	title:   "Artemis injection checks",
	image:   "berite-artemis:4.0.0-b7",
	cmd:     []string{"sql_injection_detector,lfi_detector,command_injection_detector"},
	kind:    "dast",
	version: "4.0.0",
	memory:  4 << 30,
	done:    artemisDone,
}

// artemisUser is the uid the Artemis image is built for: PostgreSQL wants a passwd entry, which a sandbox uid lacks.
const artemisUser = "65532:65532"

// artemisCut is the error of a run that reached the target, but with some checks crashed or ended with an error. runDAST
// keeps the run's results and lists checks, the modules that ended with an error, as a coverage gap.
type artemisCut struct {
	checks []string
	msg    string
}

func (e *artemisCut) Error() string { return e.msg }

// artemisDone fails a run whose stats line (run.py's last stderr line) is missing, counted no task or no request, or
// shows no finished task or over a tenth of its requests unanswered: a site that is down must not look clean. When only
// some tasks crashed or ended with an error, the error is an artemisCut.
func artemisDone(stderr string) error {
	lines := strings.Split(stderr, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var st struct {
			Tasks                                                  *int
			Crashed, Errors, Reports, Requests, Refused, Unreached int
		}
		if json.Unmarshal([]byte(lines[i]), &st) != nil || st.Tasks == nil {
			continue
		}
		cut := max(st.Crashed, st.Errors) // a crashed task can have an error result too
		if cut > 0 || *st.Tasks == 0 || st.Requests == 0 || st.Unreached*10 > st.Requests {
			msg := fmt.Sprintf("artemis finished %d tasks, %d crashed, %d with an error, %d of %d requests unanswered: %s",
				*st.Tasks, st.Crashed, st.Errors, st.Unreached, st.Requests, scrub(stderr))
			if cut >= *st.Tasks || st.Requests == 0 || st.Unreached*10 > st.Requests {
				return &classErr{"scanner_incomplete", errors.New(msg)}
			}
			checks := []string{}
			for _, l := range lines[:i] {
				var e struct{ Error struct{ Module string } }
				if json.Unmarshal([]byte(l), &e) == nil && e.Error.Module != "" && !slices.Contains(checks, e.Error.Module) {
					checks = append(checks, e.Error.Module)
				}
			}
			return &artemisCut{checks, msg}
		}
		slog.Info("artemis done", "tasks", *st.Tasks, "reports", st.Reports, "requests", st.Requests, "refused", st.Refused)
		return nil
	}
	return &classErr{"scanner_incomplete", errors.New("artemis printed no final stats")}
}

// parseArtemis reads run.py's stdout for the scanner named name: one JSON line per Artemis report, its severity from
// Artemis' own map.
func parseArtemis(name string) func(io.Reader, func(dastReport)) error {
	return func(r io.Reader, add func(dastReport)) error {
		dec := json.NewDecoder(r)
		for {
			var rep struct{ Module, Type, Severity, URL, Reason, Param, Evidence string }
			if err := dec.Decode(&rep); err == io.EOF {
				return nil
			} else if err != nil {
				return err
			}
			sev := rep.Severity
			if !slices.Contains([]string{"high", "medium", "low"}, sev) {
				sev = "info"
			}
			add(dastReport{scanner: name, ruleID: rep.Module + ":" + rep.Type, title: artemisTitle(rep.Type), description: scrub(strings.TrimSpace(rep.Reason)), // its URLs are the target's
				severity: sev, url: rep.URL, param: rep.Param, evidence: rep.Evidence})
		}
	}
}

// artemisTitle is an Artemis report type in words, without its qualifier: exposed_sql_dump is "Exposed SQL dump",
// sql_injection:core "SQL injection".
func artemisTitle(typ string) string {
	typ, _, _ = strings.Cut(typ, ":")
	words := strings.Fields(strings.ReplaceAll(typ, "_", " "))
	for i, w := range words {
		if slices.Contains([]string{"lfi", "php", "rce", "sql"}, w) {
			words[i] = strings.ToUpper(w)
		} else if i == 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// dastReport is one tool report of one issue at one URL.
type dastReport struct {
	scanner, ruleID, title, description, solution, severity, url, method, param, evidence string
	refs                                                                                  []string
	tpl                                                                                   string // Nuclei's template-path (/templates/…)
	site                                                                                  bool   // one finding per site (mergeDAST)
}

// stopFirst marks a Nuclei template that stops at its first matching path.
var stopFirst = regexp.MustCompile(`(?m)^\s*stop-at-first-match:\s*true\b`)

var (
	htmlTag = regexp.MustCompile(`<[^>]*>`)
	urlRe   = regexp.MustCompile(`https?://[^\s<>"']+`)
)

// text turns ZAP's HTML snippets (<p>…</p>) into plain text, one paragraph per line.
func text(s string) string {
	s = strings.NewReplacer("</p>", "\n", "<br>", "\n", "<br/>", "\n").Replace(s)
	lines := strings.Split(html.UnescapeString(htmlTag.ReplaceAllString(s, "")), "\n")
	lines = slices.DeleteFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "" })
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.Join(lines, "\n")
}

// parseZAP streams ZAP's traditional JSON report: one report per alert instance (URL).
func parseZAP(r io.Reader, add func(dastReport)) error {
	return jsonstream.Each(r, func(dec *json.Decoder) error {
		var site struct {
			Alerts []struct {
				AlertRef, Alert, Riskcode, Desc, Solution, Reference string
				Instances                                            []struct{ URI, Method, Param, Evidence string }
			}
		}
		if err := dec.Decode(&site); err != nil {
			return err
		}
		for _, a := range site.Alerts {
			sev := map[string]string{"3": "high", "2": "medium", "1": "low"}[a.Riskcode]
			for _, in := range a.Instances {
				add(dastReport{scanner: "zap", ruleID: a.AlertRef, title: a.Alert, description: text(a.Desc), solution: text(a.Solution),
					severity: cmp.Or(sev, "info"), url: in.URI, method: in.Method, param: in.Param, evidence: in.Evidence,
					refs: urlRe.FindAllString(a.Reference, -1)})
			}
		}
		return nil
	}, "site")
}

// curlMethod is the method in Nuclei's curl-command (-or drops the raw request).
var curlMethod = regexp.MustCompile(`^curl -X '([A-Z]+)'`)

// urlEscape matches the escapes of a URL and what url.Parse refuses in its path or query.
var urlEscape = regexp.MustCompile(`%[0-9a-fA-F]{2}|[%\x00-\x20\x7f]`)

// validURL escapes what url.Parse refuses: an attack's path may hold it on purpose (/.%%32%65/etc/passwd), and
// mergeDAST drops a report whose URL does not parse.
func validURL(s string) string {
	return urlEscape.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) == 3 {
			return m
		}
		return fmt.Sprintf("%%%02X", m[0])
	})
}

// parseNuclei reads Nuclei's JSONL (one result per line). The raw response is never kept; the method comes from the
// curl command.
func parseNuclei(r io.Reader, add func(dastReport)) error {
	dec := json.NewDecoder(r)
	for {
		var res struct {
			TemplateID   string `json:"template-id"`
			TemplatePath string `json:"template-path"`
			Info         struct {
				Name, Description, Severity, Remediation string
				Reference                                json.RawMessage // a list, a string or null
			}
			MatcherName string   `json:"matcher-name"`
			MatchedAt   string   `json:"matched-at"`
			Extracted   []string `json:"extracted-results"`
			Curl        string   `json:"curl-command"`
		}
		if err := dec.Decode(&res); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		rule, title := res.TemplateID, res.Info.Name
		if res.MatcherName != "" {
			rule, title = rule+":"+res.MatcherName, title+" ("+res.MatcherName+")"
		}
		var method string
		if m := curlMethod.FindStringSubmatch(res.Curl); m != nil {
			method = m[1]
		}
		sev := strings.ToLower(res.Info.Severity)
		if !slices.Contains([]string{"critical", "high", "medium", "low"}, sev) {
			sev = "info" // info, unknown
		}
		// {{BaseURL}}/x on a target ending in / gives //x; ssl templates give host:port.
		if !strings.Contains(res.MatchedAt, "://") && res.MatchedAt != "" {
			res.MatchedAt = "https://" + res.MatchedAt + "/"
		} else if o, p, ok := strings.Cut(res.MatchedAt, "://"); ok {
			if host, path, ok := strings.Cut(p, "/"); ok && strings.HasPrefix(path, "/") {
				res.MatchedAt = o + "://" + host + path
			}
		}
		add(dastReport{scanner: "nuclei", ruleID: rule, title: title, description: strings.TrimSpace(res.Info.Description),
			solution: strings.TrimSpace(res.Info.Remediation), severity: sev, url: validURL(res.MatchedAt), method: method,
			evidence: strings.Join(res.Extracted, ", "), refs: urlRe.FindAllString(string(res.Info.Reference), -1), tpl: res.TemplatePath})
	}
}

// parseNucleiActive is parseNuclei for the nucleiActive run. One finding per site: an attack's path holds its payload,
// often a random value, so per path every rescan would open a new finding.
func parseNucleiActive(r io.Reader, add func(dastReport)) error {
	return parseNuclei(r, func(rep dastReport) {
		rep.scanner, rep.site = nucleiActive.name, true
		add(rep)
	})
}

// oneFileRead turns the reports of nucleiActive templates that got /etc/passwd through one query parameter on several
// paths into reports of one rule, which mergeDAST makes one finding. A product's hole works on that product's path
// only: when the path makes no difference, the app reads any file it is given, and none of the products is there.
func oneFileRead(reps []dastReport) {
	paths, ids := map[string][]string{}, map[string][]string{} // by parameter
	params := make([]string, len(reps))
	for i, r := range reps {
		u, err := url.Parse(r.url)
		if r.scanner != nucleiActive.name || err != nil {
			continue
		}
		for kv := range strings.SplitSeq(u.RawQuery, "&") {
			name, v, _ := strings.Cut(kv, "=")
			name, err := url.QueryUnescape(name)
			if v, verr := url.QueryUnescape(v); err != nil || verr != nil || !strings.HasSuffix(v, "etc/passwd") {
				continue // shortcut: plainly encoded values only; decode twice if double-encoded payloads show doubles
			}
			params[i] = name
			if !slices.Contains(paths[name], u.Path) {
				paths[name] = append(paths[name], u.Path)
			}
			if !slices.Contains(ids[name], r.ruleID) {
				ids[name] = append(ids[name], r.ruleID)
			}
			break
		}
	}
	for i, name := range params {
		if len(paths[name]) < fileReadPaths {
			continue
		}
		slices.Sort(ids[name])
		reps[i] = dastReport{scanner: reps[i].scanner, site: true, ruleID: "file-read", param: name, severity: "high", url: reps[i].url, method: reps[i].method,
			title: "Any file can be read through the parameter " + strconv.Quote(name),
			description: fmt.Sprintf("The app returned /etc/passwd through this parameter on %d different paths. The attacks that found it are written for "+
				"other products, which are most likely not installed: the path makes no difference, so the hole is in the app itself.\n\nTemplates: %s",
				len(paths[name]), strings.Join(ids[name], ", ")),
			solution: "Don't open a file by a name from the request. Look the name up in a fixed list, or check that the cleaned path stays inside the one folder it may read."}
	}
}

// fileReadPaths is on how many paths a file must be read before oneFileRead blames the app: two could be two real products.
const fileReadPaths = 3

// missingHeader maps ZAP alerts and Nuclei's http-missing-security-headers matchers that report one missing security
// header to that header: both tools' reports of it on one URL template become one finding. ZAP's 90004
// also fires on an invalid value; on one URL that is the same fix. shortcut: headers only; add cookie flags (ZAP
// 10010/10011 vs cookies-without-*) if Juice Shop runs show them doubled.
var missingHeader = map[string]string{
	"zap:10020-1": "x-frame-options", "zap:10021": "x-content-type-options", "zap:10038-1": "content-security-policy",
	"zap:10035-1": "strict-transport-security", "zap:10063-1": "permissions-policy",
	"zap:90004-1": "cross-origin-resource-policy", "zap:90004-2": "cross-origin-embedder-policy", "zap:90004-3": "cross-origin-opener-policy",
}

// sameAsNuclei gives an Artemis report the class of the Nuclei template that reports the same issue, so both on one
// URL template are one finding with two sources, and Nuclei's findings keep their keys. shortcut: only the pairs a
// fixture showed; add more when real scans show doubles.
var sameAsNuclei = map[string]string{
	"vcs:exposed_version_control_folder": "git-config",
	"bruter:exposed_password_file":       "htpasswd-detection",
	"bruter:exposed_sql_dump":            "mysql-dump",
}

// class is the vuln class of a report (fingerprint part) and the parameter of its key.
func (r *dastReport) class() (class, param string) {
	// vcs' report is also SVN's (.svn/wc.db), which git-config never reports
	if n, ok := sameAsNuclei[r.ruleID]; ok && r.scanner == artemis.name && !strings.HasSuffix(r.url, "/.svn/wc.db") {
		return "nuclei:" + n, r.param
	}
	// Sampled checks: the injection ones report a batch probe ("") or the minimised parameter, at random.
	if r.scanner == artemisInject.name || strings.HasPrefix(r.ruleID, "directory_index:") {
		return r.scanner + ":" + r.ruleID, ""
	}
	h := missingHeader[r.scanner+":"+r.ruleID]
	if m, ok := strings.CutPrefix(r.ruleID, "http-missing-security-headers:"); ok && r.scanner == "nuclei" {
		h = m
	}
	if h != "" {
		return "missing-header:" + h, h
	}
	return r.scanner + ":" + r.ruleID, r.param
}

// dastBatch upserts found, one row per source.
func (s *Service) dastBatch(scanID int64, origin string, found []dastFinding) *pgx.Batch {
	batch := &pgx.Batch{}
	for _, f := range found {
		k := s.fingerprint(key("dast", origin, f.template, f.keyParam, f.class))
		for _, src := range f.sources {
			batch.Queue(upsertFinding, upArgs(up{key: k, kind: "dast", scanner: src.scanner, ruleID: f.ruleID, title: f.title,
				severity: f.severity, sourceID: src.id, description: f.description, resolution: f.solution, refs: f.refs,
				url: f.url, method: f.method, parameter: f.param, evidence: f.evidence}, origin+"/", scanID)...)
		}
	}
	return batch
}

// idSegment matches path segments that are ids, not routes: numbers, UUIDs, long hex (hashes, object ids).
var idSegment = regexp.MustCompile(`^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,})$`)

// pathTemplate replaces id segments with {id}: /api/Users/12 and /api/Users/13 are one finding.
func pathTemplate(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if idSegment.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// dastFinding is one deduped dast finding with the scanners that reported it (first report's rule id each).
type dastFinding struct {
	dastReport
	class, template, keyParam string
	sources                   []report
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// mergeDAST folds reports into one finding per (URL template, parameter, class) of origin, a missing security header
// into one per origin (template "*"); reports on another origin are dropped (the sandbox network should make them
// impossible). The kept url is the smallest one reported, so it does not flip between rescans; severity is the
// highest; references are merged.
func mergeDAST(origin string, reps []dastReport) (out []dastFinding, raw int) {
	oneFileRead(reps)
	at := map[[3]string]int{}
	for _, r := range reps {
		o, p := originOf(r.url)
		if o != origin {
			slog.Warn("dast report outside the target origin dropped", "scanner", r.scanner, "rule", r.ruleID)
			continue
		}
		raw++
		class, param := r.class()
		k := [3]string{pathTemplate(p), param, class}
		if strings.HasPrefix(class, "missing-header:") || r.scanner == "zap" || r.site {
			// A header policy is site-wide, and which pages ZAP flags varies from run to run: per page, rescans would
			// fix and reopen findings at random. ZAP's passive alerts list at most 5 example pages, a different 5 each
			// run, so every ZAP alert is one finding per site and parameter. So is a Nuclei stop-at-first-match
			// template's.
			k[0] = "*"
		}
		i, ok := at[k]
		if !ok {
			at[k], i = len(out), len(out)
			r.param = cmp.Or(param, r.param)
			out = append(out, dastFinding{dastReport: r, class: class, template: k[0], keyParam: param})
			if strings.HasPrefix(class, "missing-header:") {
				out[i].ruleID = class
			} else if id, ok := strings.CutPrefix(class, "nuclei:"); ok { // Artemis' report of a Nuclei finding: Nuclei's id
				out[i].ruleID = id
			}
		}
		f := &out[i]
		if !slices.ContainsFunc(f.sources, func(s report) bool { return s.scanner == r.scanner }) {
			f.sources = append(f.sources, report{scanner: r.scanner, id: r.ruleID})
		}
		if r.url < f.url {
			f.url, f.method = r.url, r.method
		}
		if sevRank[r.severity] > sevRank[f.severity] {
			f.severity = r.severity
		}
		f.description, f.solution, f.evidence = cmp.Or(f.description, r.description), cmp.Or(f.solution, r.solution), cmp.Or(f.evidence, r.evidence)
		for _, ref := range r.refs {
			if !slices.Contains(f.refs, ref) {
				f.refs = append(f.refs, ref)
			}
		}
	}
	for i := range out {
		slices.Sort(out[i].refs)
		out[i].evidence = redact(capText(out[i].evidence)) // a page can make one tag megabytes long
		if len(out[i].url) > maxURL {
			out[i].url = strings.ToValidUTF8(out[i].url[:maxURL], "")
		}
		out[i].title = cut(strings.Join(strings.Fields(out[i].title), " "), maxTitle)
	}
	return out, raw
}

// Evidence is a response excerpt: it can hold session cookies, tokens or keys. Redaction replaces header values that
// carry credentials, key=value secrets, JWTs and any long opaque string, then cuts to maxEvidence characters.
var redactions = []struct {
	re   *regexp.Regexp
	with string
	fn   func(m []string) string // when set, a match is replaced by fn(its submatches), not with
}{
	// PEM private keys (header to footer, or to the end when cut), URL userinfo, Slack tokens, Bearer values
	{regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE KEY-----[\s\S]*?(?:-----END[ A-Z0-9]*PRIVATE KEY-----|\z)`), "[redacted private key]", nil},
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@"'<>]*:)[^\s/@"'<>]+@`), "${1}[redacted]@", nil},
	{regexp.MustCompile(`\bxox[a-z]-[A-Za-z0-9-]+`), "[redacted]", nil},
	// Slack and Teams webhook URLs: the path is the secret, in segments too short for the opaque rule
	{regexp.MustCompile(`(?i)\b(hooks\.slack\.com/(?:services|workflows|triggers)/|\.webhook\.office\.com/webhookb2/)[^\s"'<>]+`), "${1}[redacted]", nil},
	{regexp.MustCompile(`(?i)\b(set-cookie|cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-csrf-token)(["']?\s*:\s*)[^\r\n]*`), "$1$2[redacted]", nil},
	{regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/-]+=*`), "${1}[redacted]", nil},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`), "[redacted]", nil},
	{regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA)[A-Z0-9]{16}\b`), "[redacted]", nil}, // AWS key ids
	// HTTP Basic credentials (base64: a digit, +, /, = or a lower→upper step, so "Basic Authentication" stays)
	// and Go MySQL DSNs (user:pass@tcp(…)/, user:pass@/db), which have no scheme://
	{regexp.MustCompile(`\b(Basic\s+)[A-Za-z0-9+/._~-]*(?:[a-z][A-Z]|[0-9+/=])[A-Za-z0-9+/=._~-]*`), "${1}[redacted]", nil},
	{regexp.MustCompile(`\b([\w.-]+:)[^\s@/"'<>]+@((?:tcp|udp|unix)?[(/])`), "${1}[redacted]@${2}", nil},
	// mysql -p<password>, <password>…</password>, Setenv("PASSWORD", "…") / dict.get("token", "…")
	{regexp.MustCompile(`\b(mysql\w*\s[^\r\n]*?\s-p)\S+`), "${1}[redacted]", nil},
	// curl/wget -u user:password (also -sSu, -u :token), --user, --proxy-user: the user stays
	{regexp.MustCompile(`((?:^|[\s"'])(?:-[A-Za-z]*u[ 	]*|--(?:proxy-)?user[ 	=]+)["']?[^\s:"']*:)[^\s"']+`), "${1}[redacted]", nil},
	{regexp.MustCompile(`(?i)(<(?:` + secretKeys + `)(?:\s[^<>]*)?>)[^<]+`), "${1}[redacted]", nil},
	{regexp.MustCompile(`(?i)((?:` + secretKeys + `)["']\s*,\s*)(` + literal + `)`), "", keyValue},
	// Dockerfile ENV <KEY> <value> (the legacy space form, no =): the value runs to the end of the line, also after a
	// line continuation
	{regexp.MustCompile(`(?im)^([ \t]*ENV[ \t]+[\w.-]*(?:` + secretKeys + `)(?:[ \t]*\\\r?\n[ \t]*|[ \t]+))[^\s=][^\r\n]*`), "${1}[redacted]", nil},
	// A space-separated flag value (--password V, -token V, --http-password V), any rule
	{regexp.MustCompile(`(?i)((?:^|\s)--?(?:[a-z]+-)*(?:` + secretKeys + `)[ 	]+)(?:` + literal + `|\S+)`), "${1}[redacted]", nil},
	// key = value in Go (=, :=, var k T =), Python (=, k: T =, dict "k": v), YAML/JSON (k: v), env (K=v) and URLs: the
	// value goes, the key stays. A quoted value is redacted to its own closing quote (escapes, triple quotes); an
	// unquoted one to the next space or delimiter, so a call keeps its arguments: password := os.Getenv("PW") →
	// [redacted]("PW"). An unquoted value ending in ':' is the next key (auth: {password: V}), not the value.
	// Unquoted text runs on into a quoted part (shell DBPW=abc'V').
	{regexp.MustCompile(`(?i)((?:` + secretKeys + `)["'\]]*(?:\s*:\s*[\w.\[\]*|]+\s+|\s+[\w.\[\]*]+)?\s*(?:=>|[:=!]?=|:)\s*)` +
		`(?:(` + literal + `)|((?:[^\s"'\x60&;,<>()=][^\s"'\x60&;,<>()]*[^\s"'\x60&;,<>():]|[^\s"'\x60&;,<>()=:])` + valuePart + `*)` +
		`([\s"'\x60&;,<>()]|\z))`), "", keyValue},
	// Any long opaque string. A host + path (a Go module path, github.com/o/r/internal/x) is checked per segment, so
	// its slashes don't join short names into one; a long segment still goes.
	{regexp.MustCompile(`\b((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?:/[\w.~+-]*)+)|` + opaque), "", func(m []string) string {
		if m[1] == "" {
			return "[redacted]"
		}
		seg := strings.Split(m[1], "/")
		for i := range seg {
			seg[i] = longOpaque.ReplaceAllString(seg[i], "[redacted]")
		}
		return strings.Join(seg, "/")
	}},
}

const opaque = `[A-Za-z0-9+/_-]{32,}={0,2}`

var longOpaque = regexp.MustCompile(opaque)

// secretKeys are the key names whose value is a secret (gosec G101's own pattern included: pw, cred, bearer).
const secretKeys = `(?:pass(?:word|wd|phrase)?|pwd?|secret|private[_-]?key|cred|bearer|token|api[_-]?key|access[_-]?key)[\w-]*|` +
	`session(?:[_-]?id)?|sid|jwt|auth(?:orization)?|csrf`

// literal is one string literal: an optional r/b/u/f prefix; triple, double, single or backtick quotes;
// escapes honoured; to its own closing quote, else (cut off) the end of the line, or of the text for triple/backtick.
const literal = `(?:\b[bBrRuUfF]{1,2})?(?:"""[\s\S]*?(?:"""|\z)|'''[\s\S]*?(?:'''|\z)|"(?:\\[\s\S]|[^"\\\r\n])*"?|` +
	`(?:\b[nNeExX])?'(?:\\[\s\S]|[^'\\\r\n])*'?|` + "`[^`]*`?)" // N'…', E'…', X'…': SQL

// literals finds every string literal; a word character before ' is an apostrophe (it's, Bob's), not a literal.
var literals = regexp.MustCompile(literal + `|\w'`)

// keyValue keeps the key (m[1]) and redacts its value: a literal's content (m[2]), or an unquoted value (m[3]) with
// the delimiter after it (m[4]) kept.
func keyValue(m []string) string {
	if m[2] != "" {
		return m[1] + blank(m[2])
	}
	return m[1] + "[redacted]" + m[4]
}

// blank redacts a string literal's content and keeps its prefix and quotes; empty literals and apostrophes stay.
func blank(lit string) string {
	body := strings.TrimLeft(lit, "bBrRuUfFnNeExX")
	if body == "" || !strings.ContainsRune("\"'`", rune(body[0])) {
		return lit
	}
	q := body[:1]
	if q != "`" && strings.HasPrefix(body, q+q+q) {
		q += q + q
	}
	in, end := body[len(q):], ""
	if strings.HasSuffix(in, q) {
		in, end = in[:len(in)-len(q)], q
	}
	if in == "" {
		return lit
	}
	return lit[:len(lit)-len(body)] + q + "[redacted]" + end
}

// anyKeyValue is the key = value rule for any key name, with a shell-style value: unquoted text and literals run
// together (conn_str: V, DBPW=abc'V', T-SQL N'V'). Like the name-list rule, a value ending in ':' is the next
// key (auth: {password: V}), so the match moves on to that key.
var anyKeyValue = regexp.MustCompile(`(\w[\w-]*["'\]]*\s*(?:=>|[:=!]?=|:)\s*)(` + valuePart + `+)([\s"'\x60&;,<>()]|\z)`)

// valuePart is one piece of a shell-style value: a literal, or unquoted text not ending in ':' (abc'V' is one value).
const valuePart = `(?:` + literal + `|[^\s"'\x60&;,<>()]*[^\s"'\x60&;,<>():])`

// blankLiterals redacts every string literal in s, and every value after a key: a credential rule flags the literal
// because it is a secret, and any name can hold it. An unquoted value is redacted to the end of its line (password:
// abc,S), a YAML block scalar (secret: |) or a heredoc to the end of the text, and the word after -p; over-redaction
// is accepted.
func blankLiterals(s string) string {
	if i := block.FindStringIndex(s); i != nil {
		s = s[:i[1]] + " [redacted]"
	}
	s = literals.ReplaceAllStringFunc(s, blank)
	// a comment on the line can hold the secret too (// was <old one>); after literals, so "http://" is gone
	s = comment.ReplaceAllString(s, "${1}${2}[redacted]${3}")
	s = shortFlag.ReplaceAllString(s, "${1}[redacted]")
	var b strings.Builder
	last := 0
	for _, m := range anyKeyValue.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < last { // inside a value already redacted to the end of its line
			continue
		}
		v := s[m[4]:m[5]]
		switch {
		case literals.FindString(v) == v: // one literal: keep its quotes (x := "[redacted]")
			b.WriteString(s[last:m[4]] + blank(v) + s[m[6]:m[7]])
			last = m[1]
		case strings.Contains(s[m[2]:m[4]], "\n"): // the value starts on the next line (a YAML list): to the end
			b.WriteString(s[last:m[4]] + "[redacted]")
			last = len(s)
		default:
			eol := strings.IndexByte(s[m[4]:], '\n')
			if eol < 0 {
				eol = len(s) - m[4]
			}
			b.WriteString(s[last:m[4]] + "[redacted]")
			last = m[4] + eol
		}
	}
	return b.String() + s[last:]
}

var (
	// a heredoc start, or a YAML block scalar (key: | / key: >-): everything after it is the value
	block     = regexp.MustCompile(`<<[-~]?["']?[A-Za-z_]\w*["']?|(?m::[ 	]*[|>][-+1-9]*[ 	]*$)`)
	shortFlag = regexp.MustCompile(`((?:^|\s)-p[ 	]+)\S+`)
	comment   = regexp.MustCompile(`(//)[^\n]*|(/\*)[\s\S]*?(\*/|\z)`) // a // comment to the end of its line; /* … */, or to the end if unclosed
)

const maxEvidence = 500 // characters (finding.evidence CHECK)

// Caps between a scanner and the worker (64 MiB): stdout per scanner, reports and their bytes per scan (2 to 5 runs
// share them), bytes per URL. Over the first three the scan fails, never a partial result.
const (
	maxDASTOutput  = 16 << 20
	maxDASTReports = 20000
	maxDASTHeld    = 16 << 20 // roughly: the reports' strings plus a fixed cost each
	maxURL         = 2048
)

// dastReps holds a scan's reports from all its runs; past either cap add only marks the overflow, and err says so.
type dastReps struct {
	list []dastReport
	held int
}

func (d *dastReps) add(r dastReport) {
	if len(d.list) > maxDASTReports || d.held > maxDASTHeld {
		return
	}
	d.held += 208 // sizeof(dastReport)
	for _, s := range []string{r.scanner, r.ruleID, r.title, r.description, r.solution, r.severity, r.url, r.method, r.param, r.evidence, r.tpl} {
		d.held += len(s)
	}
	for _, s := range r.refs {
		d.held += 16 + len(s)
	}
	d.list = append(d.list, r)
}

func (d *dastReps) err() error {
	if len(d.list) > maxDASTReports || d.held > maxDASTHeld {
		return &classErr{"scanner_failed", fmt.Errorf("over %d reports or %d MiB of them from the web app scanners", maxDASTReports, maxDASTHeld>>20)}
	}
	return nil
}

// capped parses at most maxDASTOutput bytes of a scanner's stdout; more fails the scan.
func capped(parse func(io.Reader, func(dastReport)) error, add func(dastReport)) func(io.Reader) error {
	return func(r io.Reader) error {
		lr := &io.LimitedReader{R: r, N: maxDASTOutput + 1}
		err := parse(lr, add)
		if lr.N <= 0 {
			return &classErr{"scanner_failed", fmt.Errorf("scanner output over %d bytes", maxDASTOutput)}
		}
		return err
	}
}

func redact(s string) string {
	return cut(scrub(s), maxEvidence)
}

// scrub is redact without the length cut (sast titles and descriptions quote the code they flag).
func scrub(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	for _, r := range redactions {
		if r.fn == nil {
			s = r.re.ReplaceAllString(s, r.with)
			continue
		}
		var b strings.Builder
		last := 0
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			sub := make([]string, len(m)/2)
			for i := range sub {
				if m[2*i] >= 0 {
					sub[i] = s[m[2*i]:m[2*i+1]]
				}
			}
			b.WriteString(s[last:m[0]] + r.fn(sub))
			last = m[1]
		}
		s = b.String() + s[last:]
	}
	return s
}

// Pinned DAST data (dbupdate): the nuclei-templates release tarball (sha256 = the release's own checksums file) and
// ZAP's passive beta rules add-on for 2.17 (sha256 from ZapVersions-2.17.xml). Layout under BERITE_VULNDB_DIR:
//
//	dast/nuclei-templates/   the unpacked tarball without its attack templates, world-readable
//	dast/nuclei-active/      the attack templates an active run may send (activeTemplate)
//	dast/zap-addons/         *.zap files ZAP loads at start
//	dast/metadata.json       release, digest and template counts (the guard compares against it)
const (
	nucleiTemplatesRelease = "v10.5.5"
	nucleiTemplatesURL     = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/" + nucleiTemplatesRelease + ".tar.gz"
	nucleiTemplatesSHA256  = "8c822cc932e5d61bc43ebd5802347c027ed47260067d55671d8c32e5e8c069fa"
	minTemplates           = 5000      // v10.5.5 has 14933 .yaml files; far fewer is damage
	minActive              = 2000      // attack templates kept for an active run; far fewer means activeTemplate no longer fits
	maxTemplates           = 256 << 20 // unpacked bytes; v10.5.5 is ~49 MB
	zapAddon               = "pscanrulesBeta-beta-50.zap"
	zapAddonURL            = "https://github.com/zaproxy/zap-extensions/releases/download/pscanrulesBeta-v50/" + zapAddon
)

var zapAddonSHA256 = "a979f7cd5d8be10e0338b417e006ec1e2f6ec79101010d570ddb5199892e921b" // a var only so tests can pin a fixture

// dastMeta is dast/metadata.json.
type dastMeta struct {
	Release, Digest string
	Templates       int    // .yaml files dbupdate kept
	Pruned          int    // .yaml files pruneTemplates took out of nuclei-templates
	Tree            string // treeDigest of nuclei-templates after pruning
	Active          int    // of the pruned ones, the .yaml files in nuclei-active
	ActiveTree      string // treeDigest of nuclei-active
	DownloadedAt    time.Time
}

// Detection-only templates: besides the tag filters, dbupdate takes out every template that could attack,
// change or leak from the target although its tags look harmless: a request other than GET/HEAD/OPTIONS, a literal
// host (third-party APIs, callback hosts), another port of the target's host, an attack payload or payload file, or an
// attack tag on any tags: line (Nuclei reads only info.tags). Payloads are looked for only in the request parts: info,
// matchers and extractors describe what to look for, not what is sent.
var (
	denyTagLine = regexp.MustCompile(`(?im)^\s*tags:.*\b(` + strings.ReplaceAll(nucleiETags, ",", "|") + `)\b`)
	reqMethod   = regexp.MustCompile(`(?im)^\s*(?:-\s*)?method:\s*["']?([a-z]+)|^\s*(?:-\s*\|[+-]?\s*)?([A-Z]+) \S+ HTTP/`)
	reqAttack   = regexp.MustCompile(`(?im)https?://[^{\s"'/]|^\s*host:\s*[^{\s]|etc/passwd|win\.ini|\.\./\.\./|%2e%2e[%/]|` +
		`sleep\(|waitfor\s+delay|benchmark\(|\$\{jndi:|\$\((id|whoami|uname|cat|echo|sleep|curl|wget|nslookup|ping|printf|expr)\b|` +
		`passw(or)?d=|pwd=|interactsh|oast\.|interact\.sh|burpcollaborator|dnslog|helpers/payloads/|` +
		`bytes=-|%23_|^\s*x-[\w-]*key:|database/export|` + // a crafted range, a placeholder, a made-up key, an export made on demand
		`^id:\s*(CVE-2023-54357|CVE-2026-100418|CVE-2026-107659|litellm-api-key-detect)\s*$|` + // would copy names, a key or a password into the finding
		otherPort)
)

// otherPort is a request to a fixed port of the target's host. Nuclei puts it in place of the target's own port, also
// after {{BaseURL}}, which already has one.
const otherPort = `\{\{(Host|Hostname|BaseURL|RootURL)\}\}:\d`

// Attack templates an active run may send: http only, none of the nucleiActiveETags on any tags: line, no other port
// of the target's host, no literal host (also percent-encoded), public IP or callback host, and no payload that deletes
// files or tables. The scanner's network has no way out, but the target can have one: a payload must not make it call a
// third party. shortcut: patterns, so a payload that builds a host or a delete at run time passes; list its id here if
// one turns up.
var (
	denyActiveTag = regexp.MustCompile(`(?im)^\s*tags:.*\b(` + strings.ReplaceAll(nucleiActiveETags, ",", "|") + `)\b`)
	topHTTP       = regexp.MustCompile(`(?m)^http:`)
	topOther      = regexp.MustCompile(`(?m)^(code|dns|file|headless|javascript|network|ssl|tcp|websocket|whois|workflows):`)
	denyActiveReq = regexp.MustCompile(`(?im)(https?|wss?|ftp|ldaps?|rmi|gopher|dict)(:|%(25)*3a)(//|(%(25)*2f){2})[^{\s"'/]|` +
		`^\s*host:\s*[^{\s]|^\s*(-\s*)?fuzzing:|interactsh|oast\.|interact\.sh|burpcollaborator|dnslog|` +
		`\brm[\s+]|\b(drop|truncate)[\s+]+(table|database)|\bdelete[\s+]+from|uninstall|` + otherPort)
	ipv4 = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
)

// activeTemplate reports whether an attack template goes to nuclei-active.
func activeTemplate(tpl []byte) bool {
	if !topHTTP.Match(tpl) || topOther.Match(tpl) || denyActiveTag.Match(tpl) {
		return false
	}
	req := requestText(string(tpl))
	return !denyActiveReq.MatchString(req) && !slices.ContainsFunc(ipv4.FindAllString(req, -1), func(s string) bool {
		ip, err := netip.ParseAddr(s)
		return err == nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
	})
}

// attacks reports whether a template is one pruneTemplates takes out of the detection templates.
func attacks(tpl []byte) bool {
	if denyTagLine.Match(tpl) {
		return true
	}
	req := requestText(string(tpl))
	for _, m := range reqMethod.FindAllStringSubmatch(req, -1) {
		if !slices.Contains([]string{"GET", "HEAD", "OPTIONS"}, strings.ToUpper(m[1]+m[2])) {
			return true
		}
	}
	return reqAttack.MatchString(req)
}

// requestText is a template without comments and its info, matchers and extractors blocks (YAML blocks end where
// the indentation drops back; a list may sit at its key's indentation).
func requestText(tpl string) string {
	var b strings.Builder
	skip := -1 // indentation of the key whose block is skipped
	for line := range strings.Lines(tpl) {
		t := strings.TrimLeft(line, " ")
		ind := len(line) - len(t)
		if strings.TrimSpace(t) == "" || t[0] == '#' || skip >= 0 && (ind > skip || ind == skip && strings.HasPrefix(t, "- ")) {
			continue
		}
		skip = -1
		if ind == 0 && strings.HasPrefix(t, "info:") || strings.HasPrefix(t, "matchers:") || strings.HasPrefix(t, "extractors:") {
			skip = ind
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

// pruneTemplates takes the templates that attacks() flags out of dir and returns how many: those an active run may
// send (activeTemplate) move to the same path under active, the others are deleted.
func pruneTemplates(dir, active string) (n int, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || !attacks(b) {
			return err
		}
		n++
		if !activeTemplate(b) {
			return os.Remove(p)
		}
		rel, _ := filepath.Rel(dir, p)
		dst := filepath.Join(active, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.Rename(p, dst)
	})
	return n, err
}

// treeDigest is a sha256 over the relative path and sha256 of every file under dir; anything but files and dirs is
// an error (Nuclei would follow a symlink).
func treeDigest(dir string) (string, error) {
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		fh := sha256.New()
		if _, err := io.Copy(fh, f); err != nil {
			return err
		}
		h.Write(append([]byte(rel), 0))
		h.Write(fh.Sum(nil))
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// updateDAST downloads the pinned templates and add-on into dir/dast (swapped in like the Trivy bundle).
func updateDAST(ctx context.Context, hc *http.Client, dir string) error {
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	archive := filepath.Join(tmp, "nuclei-templates.tar.gz")
	if err := download(ctx, hc, nucleiTemplatesURL, archive, nucleiTemplatesSHA256); err != nil {
		return fmt.Errorf("nuclei templates: %w", err)
	}
	next := filepath.Join(dir, "dast.new")
	os.RemoveAll(next)
	tpl, active, addons := filepath.Join(next, "nuclei-templates"), filepath.Join(next, "nuclei-active"), filepath.Join(next, "zap-addons")
	for _, d := range []string{next, tpl, active, addons} {
		if err := os.Mkdir(d, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o755); err != nil { // Mkdir applies the umask
			return err
		}
	}
	if err := untar(archive, tpl, maxTemplates); err != nil {
		return fmt.Errorf("nuclei templates: %w", err)
	}
	pruned, err := pruneTemplates(tpl, active)
	if err != nil {
		return fmt.Errorf("nuclei templates: %w", err)
	}
	n, tree, err := countTree(tpl, minTemplates)
	if err != nil {
		return fmt.Errorf("nuclei templates: %w", err)
	}
	nActive, activeTree, err := countTree(active, minActive)
	if err != nil {
		return fmt.Errorf("nuclei attack templates: %w", err)
	}
	addon := filepath.Join(addons, zapAddon)
	if err := download(ctx, hc, zapAddonURL, addon, zapAddonSHA256); err != nil {
		return fmt.Errorf("zap add-on: %w", err)
	}
	if err := os.Chmod(addon, 0o644); err != nil { // the scanners run as the DB owner, but the data is public
		return err
	}
	meta, _ := json.Marshal(dastMeta{Release: nucleiTemplatesRelease, Digest: "sha256:" + nucleiTemplatesSHA256, Templates: n,
		Pruned: pruned, Tree: tree, Active: nActive, ActiveTree: activeTree, DownloadedAt: time.Now().UTC()})
	if err := os.WriteFile(filepath.Join(next, "metadata.json"), meta, 0o644); err != nil {
		return err
	}
	return swapIn(dir, "dast")
}

// countTree counts the templates under dir (fewer than least is an error) and returns the dir's treeDigest.
func countTree(dir string, least int) (n int, tree string, err error) {
	if n, err = countFiles(dir, ".yaml"); err != nil {
		return 0, "", err
	}
	if n < least {
		return 0, "", fmt.Errorf("%d templates, want ≥ %d", n, least)
	}
	tree, err = treeDigest(dir)
	return n, tree, err
}

// CheckDAST is the freshness guard of a dast scan: the dbupdate stamp (age, like CheckVulnDB) and dir/dast holding
// the release this build pins, every template dbupdate counted and the add-on with its pinned sha256; the attack
// templates only for an active scan, so data from before they were kept still serves the others. A missing,
// partial or old bundle fails the scan, so it never ends as `done` with fewer checks than it should have run.
func CheckDAST(dir string, maxAge time.Duration, now time.Time, active bool) error {
	if err := checkStamp(dir, maxAge, now); err != nil {
		return err
	}
	if err := checkDASTBundle(filepath.Join(dir, "dast"), active); err != nil {
		var ce *classErr
		if errors.As(err, &ce) {
			return err
		}
		return &classErr{"vulndb_missing", fmt.Errorf("DAST data %w (run `berite dbupdate`)", err)}
	}
	return nil
}

func checkDASTBundle(dast string, active bool) error {
	var meta dastMeta
	b, err := os.ReadFile(filepath.Join(dast, "metadata.json"))
	if err == nil {
		err = json.Unmarshal(b, &meta)
	}
	if err == nil && meta.Digest == "" {
		err = errors.New("metadata.json has no digest")
	}
	if err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	if meta.Release != nucleiTemplatesRelease || meta.Digest != "sha256:"+nucleiTemplatesSHA256 || meta.Tree == "" {
		return &classErr{"vulndb_stale", fmt.Errorf("DAST data is nuclei-templates %s (detection-only pruning: %t), this build pins %s (run `berite dbupdate`)",
			meta.Release, meta.Tree != "", nucleiTemplatesRelease)}
	}
	n, err := countFiles(filepath.Join(dast, "nuclei-templates"), ".yaml")
	if err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	if want := max(meta.Templates, minTemplates); n < want {
		return fmt.Errorf("incomplete: %d of %d nuclei templates", n, want)
	}
	if tree, err := treeDigest(filepath.Join(dast, "nuclei-templates")); err != nil || tree != meta.Tree {
		return fmt.Errorf("changed: nuclei templates do not match the digest dbupdate recorded (%v)", err)
	}
	if active {
		if meta.ActiveTree == "" {
			return &classErr{"vulndb_stale", errors.New("DAST data has no attack templates for BERITE_DAST_NUCLEI=active (run `berite dbupdate`)")}
		}
		if tree, err := treeDigest(filepath.Join(dast, "nuclei-active")); err != nil || tree != meta.ActiveTree {
			return fmt.Errorf("changed: nuclei attack templates do not match the digest dbupdate recorded (%v)", err)
		}
	}
	f, err := os.Open(filepath.Join(dast, "zap-addons", zapAddon))
	if err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("missing: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != zapAddonSHA256 {
		return fmt.Errorf("incomplete: %s does not match its pinned sha256", zapAddon)
	}
	return nil
}

// countFiles counts the regular files under dir whose name ends in ext.
func countFiles(dir, ext string) (int, error) {
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.HasSuffix(p, ext) {
			n++
		}
		return err
	})
	return n, err
}

// stranger returns the first name of a container on the DAST network that answers to no host of the allow-list
// (by container name, alias, DNS name or address), "" if there is none. Berite's sandboxes don't count.
func stranger(members []docker.Member, allowed []string) string {
	for _, m := range members {
		if !m.Sandbox && !slices.ContainsFunc(m.Names, func(n string) bool {
			return n != "" && slices.ContainsFunc(allowed, func(o string) bool {
				u, err := url.Parse(o)
				return err == nil && strings.EqualFold(u.Hostname(), n)
			})
		}) {
			return m.Names[0]
		}
	}
	return ""
}

// runDAST is the dast scan of target (as stored by Create) by the scanners in names (scan.scanner): re-checked
// against the worker's allow-list, BERITE_DAST_ARTEMIS and BERITE_DAST_NUCLEI, the data guard and the network, then ZAP,
// Nuclei, the Artemis runs and Nuclei's active run, dedupe, upsert, SARIF, finish (fixed = not seen on this target
// again by the scanners that ran).
func (s *Service) runDAST(ctx context.Context, scanID int64, target, names string) error {
	if t, err := CheckTarget(s.DASTTargets, target); err != nil || t != target {
		return &classErr{"target_rejected", fmt.Errorf("target rejected by the worker: %v", err)}
	}
	var runs []*scanner
	allowed := strings.Split(s.dastNames(), ",")
	for _, sc := range []*scanner{&artemis, &artemisInject} {
		if !slices.Contains(strings.Split(names, ","), sc.name) {
			continue
		}
		// not target_rejected, which stops rescans: the next rescan records this worker's setting
		if !slices.Contains(allowed, sc.name) {
			return &classErr{"dast_artemis", fmt.Errorf("the scan asks for %s, but this worker's BERITE_DAST_ARTEMIS is %q",
				sc.name, cmp.Or(s.DASTArtemis, "off"))}
		}
		runs = append(runs, sc)
	}
	active := slices.Contains(strings.Split(names, ","), nucleiActive.name)
	if active && !slices.Contains(allowed, nucleiActive.name) { // as above, not target_rejected
		return &classErr{"dast_nuclei", fmt.Errorf("the scan asks for %s, but this worker's BERITE_DAST_NUCLEI is %q",
			nucleiActive.name, cmp.Or(s.DASTNuclei, "detect"))}
	}
	if err := CheckDAST(s.VulnDB, s.VulnDBMaxAge, time.Now(), active); err != nil {
		return err
	}
	// The only egress control a sandbox has: without an internal network, ZAP and Nuclei could reach any host.
	if internal, err := s.sandbox().Internal(ctx, s.DASTNetwork); err != nil || !internal {
		return &classErr{"dast_network", fmt.Errorf("BERITE_DAST_NETWORK %q must exist and be internal (%v)", s.DASTNetwork, err)}
	}
	// A scan reaches every container on the network, so only allow-listed targets may be on it (besides
	// Berite's own sandboxes). shortcut: checked once before the scan; a container that joins during it is not seen.
	members, err := s.sandbox().Members(ctx, s.DASTNetwork)
	if err != nil {
		return &classErr{"dast_network", fmt.Errorf("BERITE_DAST_NETWORK %q: %w", s.DASTNetwork, err)}
	}
	if name := stranger(members, s.DASTTargets); name != "" {
		return &classErr{"dast_network", fmt.Errorf("container %q on BERITE_DAST_NETWORK %q is not a BERITE_DAST_TARGETS host; "+
			"a scan could reach it, so only targets may be on that network", name, s.DASTNetwork)}
	}
	user, err := owner(s.VulnDB) // the scanners read the DB dir; never root
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	dast := filepath.Join(s.VulnDB, "dast")
	var held dastReps
	add := held.add

	zp := zap
	origin, _ := originOf(target)
	zp.cmd = append(slices.Clip(zap.cmd), target, "1", origin) // spider 1 minute
	spec := docker.Spec{User: user, Network: s.DASTNetwork, Hosts: hostOf(target), Mounts: []docker.Mount{
		{Type: "bind", Source: filepath.Join(dast, "zap-addons"), Target: "/addons", ReadOnly: true}, docker.Tmp,
		{Type: "tmpfs", Target: "/home/zap", TmpfsOptions: &docker.Tmpfs{Mode: 0o1777}},
		{Type: "tmpfs", Target: "/zap/wrk", TmpfsOptions: &docker.Tmpfs{Mode: 0o1777}}}}
	var gaps []coverageGap
	zp.done = func(stderr string) error { // no such line, for whatever reason: not known to be finished
		if !slices.Contains(strings.Split(stderr, "\n"), zapCrawled) {
			gaps = append(gaps, dastGap(zap.name, zapCutReason, []string{}))
		}
		return nil
	}
	steps(ctx).start(zp.title)
	if err := s.sandboxed(ctx, &zp, spec, capped(parseZAP, add)); err != nil {
		return err
	}
	steps(ctx).end(zp.title)

	// Nuclei and Artemis send at most DASTRate requests a second; stopping each run after DASTMaxRequests/DASTRate
	// seconds caps its requests. A run cut short there fails (request_cap): a partial run must not mark anything fixed.
	window := time.Duration(s.DASTMaxRequests/max(s.DASTRate, 1)) * time.Second
	windowed := func(sc *scanner, spec docker.Spec, parse func(io.Reader, func(dastReport)) error) error {
		wctx, cancel := context.WithTimeout(ctx, window)
		defer cancel()
		steps(ctx).start(sc.title)
		if err := s.sandboxed(wctx, sc, spec, capped(parse, add)); err != nil {
			if ctx.Err() == nil && errors.Is(wctx.Err(), context.DeadlineExceeded) {
				return &classErr{"request_cap", fmt.Errorf("%s still running after %s = BERITE_DAST_MAX_REQUESTS %d / BERITE_DAST_RATE %d",
					sc.name, window, s.DASTMaxRequests, s.DASTRate)}
			}
			return err
		}
		steps(ctx).end(sc.title)
		return nil
	}
	nu := nuclei
	nu.cmd = append(slices.Clip(nuclei.cmd), "-rl", strconv.Itoa(s.DASTRate), "-u", target)
	spec = docker.Spec{User: user, Network: s.DASTNetwork, Hosts: hostOf(target), Mounts: []docker.Mount{
		{Type: "bind", Source: filepath.Join(dast, "nuclei-templates"), Target: "/templates", ReadOnly: true}, docker.Tmp}}
	if err := windowed(&nu, spec, parseNuclei); err != nil {
		return err
	}

	// Artemis takes no path, so it scans from the origin's root.
	for _, sc := range runs {
		run := *sc
		run.cmd = append(slices.Clip(sc.cmd), origin+"/", strconv.Itoa(s.DASTRate))
		spec = docker.Spec{User: artemisUser, Network: s.DASTNetwork, Hosts: hostOf(target), Pids: 1024, Mounts: []docker.Mount{docker.Tmp}}
		err := windowed(&run, spec, parseArtemis(run.name))
		if cut := (*artemisCut)(nil); errors.As(err, &cut) {
			slog.Warn("artemis checks not finished", "scan", scanID, "err", cut)
			gaps = append(gaps, dastGap(run.name, run.title+" did not finish every check, so its earlier findings stay open", cut.checks))
			steps(ctx).end(run.title)
		} else if err != nil {
			return err
		}
	}
	if active { // last: its payloads can leave the target in a state the other runs should not see
		run := nucleiActive
		run.cmd = append(slices.Clip(nucleiActive.cmd), "-rl", strconv.Itoa(s.DASTRate), "-u", target)
		spec = docker.Spec{User: user, Network: s.DASTNetwork, Hosts: hostOf(target), Mounts: []docker.Mount{
			{Type: "bind", Source: filepath.Join(dast, "nuclei-templates"), Target: "/templates", ReadOnly: true},
			{Type: "bind", Source: filepath.Join(dast, "nuclei-active"), Target: "/active", ReadOnly: true}, docker.Tmp}}
		if err := windowed(&run, spec, parseNucleiActive); err != nil {
			return err
		}
	}
	if err := held.err(); err != nil {
		return err
	}
	reps := held.list
	// A stop-at-first-match template reports whichever of its paths answers first (swagger.json or .yaml), so
	// it is one finding per site, like ZAP's.
	if tpls, err := os.OpenRoot(filepath.Join(dast, "nuclei-templates")); err == nil {
		first := map[string]bool{}
		for i, r := range reps {
			v, ok := first[r.tpl]
			if !ok && r.tpl != "" {
				b, _ := tpls.ReadFile(strings.TrimPrefix(r.tpl, "/templates/"))
				v = stopFirst.Match(b)
				first[r.tpl] = v
			}
			reps[i].site = r.site || v
		}
		tpls.Close()
	}

	return s.saveDAST(ctx, scanID, origin, reps, gaps)
}

// dastGap is the coverage gap of a scanner that did not check everything (checks: what it left out, if it says so).
func dastGap(scanner, reason string, checks []string) coverageGap {
	return coverageGap{File: ".", Check: "dast", Scanner: scanner, Count: 1, Examples: checks, Reason: reason}
}

// saveDAST merges reps into findings of origin, saves them on the origin's root (a finding is one per origin, whatever
// path the scan started from; finish lets only a scan of the target that saw one last fix it) and ends the scan.
// gaps: the scanners that did not check everything, so what they reported earlier stays open.
func (s *Service) saveDAST(ctx context.Context, scanID int64, origin string, reps []dastReport, gaps []coverageGap) error {
	found, raw := mergeDAST(origin, reps)
	batch := s.dastBatch(scanID, origin, found)
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := s.Pool.SendBatch(ctx, batch).Close(); err != nil {
		return err
	}
	for _, g := range gaps {
		if err := s.keepOpen(ctx, scanID, origin+"/", map[string][]string{g.Scanner: {"."}}); err != nil {
			return err
		}
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif")); err != nil {
		return err
	}
	return s.finish(ctx, scanID, origin+"/", raw, nil, gaps)
}
