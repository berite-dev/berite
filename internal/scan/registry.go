package scan

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/web"
)

// Images from a registry (Harbor, Gitea, Forgejo, AWS ECR): each line of BERITE_SCAN_REGISTRY_IMAGES is one thing Berite watches.

// maxRegistryLines: the worker runs one scan at a time and scheduled lines last, so with more of them one round could
// take over a day.
const maxRegistryLines = 100

// registryLine is project/image:tag as the download program takes it (deploy/fetch), on Gitea and Forgejo owner/image:tag:
// / in the image's name, * and ? in the tag make it a pattern.
var registryLine = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+|/)[a-z0-9]+)*` +
	`(:[A-Za-z0-9_*?][A-Za-z0-9_.*?-]{0,127})?$`)

// registryLines reads BERITE_SCAN_REGISTRY_IMAGES (comma-separated) for the registry called host. Its errors give a line's
// place, never its text.
func registryLines(v, host string) (lines []string, err error) {
	for i, l := range strings.Split(v, ",") {
		if l = strings.TrimSpace(l); l == "" || slices.Contains(lines, l) {
			continue
		}
		m := registryLine.FindStringSubmatch(l)
		switch {
		case host == "":
			return nil, errors.New("BERITE_SCAN_REGISTRY_IMAGES needs BERITE_SCAN_REGISTRY_URL")
		case m == nil || len(l) > 255 || strings.HasPrefix(l, host+"/"):
			return nil, fmt.Errorf("BERITE_SCAN_REGISTRY_IMAGES: line %d is not [<project or owner>/]<image>:<tag> without the registry's address (* and ? make the tag a pattern)", i+1)
		case m[1] == "": // the newest of all tags could be a test build, whose scan would close production's findings
			return nil, fmt.Errorf("BERITE_SCAN_REGISTRY_IMAGES: line %d names no tag: add one (:stable) or a pattern (:v2.*)", i+1)
		}
		lines = append(lines, l)
	}
	if len(lines) > maxRegistryLines {
		return nil, fmt.Errorf("BERITE_SCAN_REGISTRY_IMAGES: at most %d lines, not %d", maxRegistryLines, len(lines))
	}
	return lines, nil
}

// RegistryLogin reads what only the worker gets: BERITE_SCAN_REGISTRY_USER, _PASSWORD and _CA_FILE, and the download
// sandbox's BERITE_FETCH_NETWORK and BERITE_FETCH_PROXY.
func RegistryLogin(getenv func(string) string, r *Registry) error {
	r.user, r.password, r.ca = getenv("BERITE_SCAN_REGISTRY_USER"), getenv("BERITE_SCAN_REGISTRY_PASSWORD"), getenv("BERITE_SCAN_REGISTRY_CA_FILE")
	r.network, r.proxy = cmp.Or(getenv("BERITE_FETCH_NETWORK"), "berite_fetch"), getenv("BERITE_FETCH_PROXY")
	if r.URL == "" && r.user+r.password+r.ca != "" {
		return errors.New("BERITE_SCAN_REGISTRY_USER, BERITE_SCAN_REGISTRY_PASSWORD and BERITE_SCAN_REGISTRY_CA_FILE need BERITE_SCAN_REGISTRY_URL")
	}
	if (r.user == "") != (r.password == "") {
		return errors.New("BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD: set both or neither")
	}
	if r.ca != "" {
		if _, err := caClient("BERITE_SCAN_REGISTRY_CA_FILE", r.ca); err != nil {
			return err
		}
	}
	if u, err := url.Parse(r.proxy); r.proxy != "" && (err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "") {
		return errors.New("BERITE_FETCH_PROXY: want http://<host>:<port> (a CONNECT proxy on BERITE_FETCH_NETWORK)")
	}
	return nil
}

// images are the lines' names: the registry's host in front. The name is a scan's path and image and its findings' asset, so
// a change of how it is made would close and reopen every finding.
func (r *Registry) images() []string {
	out := make([]string, len(r.lines))
	for i, l := range r.lines {
		out[i] = r.name + "/" + l
	}
	return out
}

const (
	maxFetchAnswer = 64 << 10
	// maxImageAge: new secret rules and expiring certificates show only in an image's files, never in its package list.
	maxImageAge = "7 days"
)

// fetchTimeout is the download program's own limit; its container is stopped fetchKill later, as the program reads no
// clock while it parses a manifest. Vars for the tests.
var fetchTimeout, fetchKill = 10 * time.Minute, 30 * time.Second

// registryImage is scan.registry: the image the line named at the last try. The limits it met stay in the DB.
type registryImage struct {
	Tag      string     `json:"tag,omitempty"`
	Digest   string     `json:"digest,omitempty"`   // what the tag points to: the index of a multi-platform image
	Platform string     `json:"platform,omitempty"` // of the image that was scanned
	Size     int64      `json:"size,omitempty"`     // bytes, compressed
	PushedAt *time.Time `json:"pushed_at,omitempty"`
	Message  string     `json:"message,omitempty"` // why the try failed; harmless text (say), partly the registry's
	SameAs   int64      `json:"same_as,omitempty"` // the full scan of this same image, whose package list was checked again
	MaxBytes int64      `json:"max_bytes,omitempty"`
	MaxFiles int64      `json:"max_files,omitempty"`
}

// fetchAnswer is the download program's line of JSON (deploy/fetch). Everything in it is the registry's to choose.
type fetchAnswer struct {
	Tag       string     `json:"tag"`
	Digest    string     `json:"digest"`
	Platform  string     `json:"platform"`
	Size      int64      `json:"size"`
	PushedAt  *time.Time `json:"pushed_at"`
	Unchanged bool       `json:"unchanged"` // the digest is the known one: no file
	Error     string     `json:"error"`
	Message   string     `json:"message"`
}

var (
	fetchTag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	// sha512 is accepted: Harbor's list may give one, and Berite only compares and shows it
	fetchDigest = regexp.MustCompile(`^(sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128})$`)
	// fetchClasses are the errors the program may report, true if a retry can help.
	fetchClasses = map[string]bool{"registry_unreachable": true, "sandbox_error": true, "registry_auth": false, "registry_cert": false,
		"registry_not_configured": false, "image_missing": false, "image_too_large": false, "image_unsupported": false}
	urlScheme = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://`)
	urlQuery  = regexp.MustCompile(`\?\S*`) // a signed storage link's
)

// parseFetch reads the program's answer for line: one JSON object and nothing else. An odd answer is an error, never an
// empty result, which would close the line's findings.
func parseFetch(out []byte, line, known string) (a fetchAnswer, err error) {
	if len(out) > maxFetchAnswer {
		return a, fmt.Errorf("an answer over %d bytes", maxFetchAnswer)
	}
	if err := json.Unmarshal(out, &a); err != nil {
		return a, err
	}
	if _, ok := fetchClasses[a.Error]; a.Error != "" && !ok {
		return a, fmt.Errorf("unknown error class %q", clean(a.Error, 50))
	} else if ok {
		if !fetchTag.MatchString(a.Tag) {
			a.Tag = ""
		}
		if !fetchDigest.MatchString(a.Digest) {
			a.Digest = ""
		}
		return a, nil
	}
	_, pattern, _ := strings.Cut(line, ":")
	named, _ := path.Match(pattern, a.Tag)
	lower, _ := path.Match(strings.ToLower(pattern), a.Tag) // Gitea and Forgejo keep tags in lower case
	switch {
	case !fetchTag.MatchString(a.Tag) || !named && !lower:
		return a, errors.New("a tag the line doesn't name")
	case !fetchDigest.MatchString(a.Digest):
		return a, errors.New("no digest")
	case a.Size < 0:
		return a, errors.New("a negative size")
	case a.Unchanged != (a.Digest == known):
		return a, errors.New("unchanged doesn't fit the digest")
	}
	return a, nil
}

// say makes text from the download program harmless to store and show: without the login, a link's scheme or query, one
// line, at most 300 characters. inert goes first: a hidden character inside the password would keep hide from finding it.
func (r *Registry) say(s string) string {
	s = scrub(oneLine(inert(s)))
	for _, v := range []string{base64.StdEncoding.EncodeToString([]byte(r.user + ":" + r.password)), r.password, r.user} {
		if v != "AWS" { // everyone's user name at ECR, and a word of the messages about it
			s = hide(s, oneLine(inert(v))) // as s is by now
		}
	}
	return cut(urlQuery.ReplaceAllString(urlScheme.ReplaceAllString(s, ""), ""), 300)
}

// enqueueLine queues a scan of the line called name. A scheduled one may find the image unchanged and skip the download.
func (s *Service) enqueueLine(ctx context.Context, db interface {
	Begin(context.Context) (pgx.Tx, error)
}, name string, scheduled bool) (id int64, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO scan (path, image, scanner, type) VALUES ($1, $1, $2, 'registry') RETURNING id`, name, imageScanners).Scan(&id); err != nil {
			return err
		}
		return queue.Enqueue(ctx, tx, JobKind, map[string]any{"scan_id": id, "scheduled": scheduled})
	})
	return id, err
}

// runRegistry scans the image the line called asset names now: downloaded as a file by a program in its own sandbox,
// then scanned like a local image (runImage). Any failure ends in an error before finish, so no finding is closed.
func (s *Service) runRegistry(ctx context.Context, scanID int64, asset string, scheduled bool) error {
	img := registryImage{MaxBytes: cmp.Or(s.ImageMaxBytes, maxImageBytes), MaxFiles: cmp.Or(s.ImageMaxFiles, maxImageFiles)}
	save := func() error {
		_, err := s.Pool.Exec(ctx, "UPDATE scan SET registry = $2 WHERE id = $1", scanID, img)
		return err
	}
	fail := func(class, msg string, detail error) error { // detail goes to the log and job.last_error only
		img.Message = s.Registry.say(msg)
		err := fmt.Errorf("%s: %s", asset, img.Message)
		if detail != nil {
			err = fmt.Errorf("%w: %s", err, s.Registry.say(detail.Error()))
		}
		if !fetchClasses[class] && class != "proxy_not_ready" { // that one is the worker's own
			err = fmt.Errorf("%w: %w", queue.ErrNoRetry, err)
		}
		return &classErr{class, errors.Join(err, save())}
	}
	i := slices.Index(s.Registry.images(), asset)
	switch {
	case s.NoImages:
		return fail("registry_not_configured", errNoRegistry, nil)
	case i < 0:
		return fail("registry_not_configured", "not a line of BERITE_SCAN_REGISTRY_IMAGES", nil)
	case s.Registry.password == "":
		return fail("registry_not_configured", "BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD are not set", nil)
	}
	if err := save(); err != nil { // an earlier try's image and message are not this one's
		return err
	}
	if err := CheckVulnDB(s.VulnDB, s.VulnDBMaxAge, time.Now()); err != nil { // before a download nothing could use
		return err
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	out := filepath.Join(blob, "fetch")
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	defer os.Remove(blob) // only if a failure left it empty
	defer os.RemoveAll(out)
	steps(ctx).start(imageDownload)
	var last lastImage
	if scheduled {
		var err error
		if last, err = s.lastImage(ctx, scanID, asset, img); err != nil {
			return err
		}
	}
	a, err := s.fetch(ctx, scanID, s.Registry.lines[i], last.Digest, img.MaxBytes, out)
	if a.Unchanged {
		a.Platform, a.Size, a.PushedAt = last.Platform, last.Size, cmp.Or(a.PushedAt, last.PushedAt) // not looked up again
		if last.refused != "" {
			a.Error, a.Message = last.refused, last.Message
		} else {
			img.SameAs = last.id
		}
	}
	img.Tag, img.Digest, img.Platform, img.Size, img.PushedAt = a.Tag, a.Digest, clean(oneLine(a.Platform), 64), a.Size, a.PushedAt
	if a.Error != "" {
		return fail(a.Error, a.Message, err)
	}
	if err := save(); err != nil {
		return err
	}
	if img.SameAs != 0 {
		return s.recheck(ctx, scanID, img.SameAs, asset)
	}
	err = s.runImage(ctx, scanID, asset, filepath.Join(out, "image.tar"))
	if class := errClass(ctx, err); class == "image_too_large" || class == "image_unsupported" { // seen only once it was unpacked
		return fail(class, strings.TrimPrefix(err.Error(), queue.ErrNoRetry.Error()+": "), nil)
	}
	return err
}

// lastImage is the line's image as Berite last read it whole, or refused it (refused: the class).
type lastImage struct {
	registryImage
	id      int64
	refused string
}

// lastImage finds the image a scheduled scan of asset need not download again: that of its last full scan, if that is
// young enough and its exports are still there, or one refused under limits no lower than now's. Else it is empty.
// A scan that failed while saving may have left findings of its own image, so it ends the search too, and so does a scan
// of a local image of that name (made while the line was not in the settings). The last one to run counts, not the highest
// id: a scheduled scan waits, also for a retry, while one started by hand runs.
func (s *Service) lastImage(ctx context.Context, scanID int64, asset string, now registryImage) (lastImage, error) {
	var l lastImage
	var status, class string
	var young bool
	err := s.Pool.QueryRow(ctx, `SELECT id, status, coalesce(error, ''), registry, coalesce(finished_at > now() - $3::interval, false) FROM scan
		WHERE path = $1 AND type = 'registry' AND id <> $2 AND (registry ? 'digest' OR saving_at IS NOT NULL) AND NOT registry ? 'same_as'
		AND (status = 'done' OR status = 'failed' AND error IN ('image_too_large', 'image_unsupported') OR saving_at IS NOT NULL)
		AND NOT EXISTS (SELECT 1 FROM scan n WHERE n.path = $1 AND n.type <> 'registry' AND n.started_at > scan.started_at)
		ORDER BY started_at DESC NULLS LAST LIMIT 1`, asset, scanID, maxImageAge).Scan(&l.id, &status, &class, &l.registryImage, &young)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return lastImage{}, nil
	case err != nil:
		return l, err
	case status == "done" && young && s.hasExports(l.id):
		return l, nil
	case status == "failed" && (class == "image_too_large" || class == "image_unsupported") && now.MaxBytes <= l.MaxBytes && now.MaxFiles <= l.MaxFiles:
		l.refused = class
		return l, nil
	}
	return lastImage{}, nil
}

// sbomExports are a scan's files that a re-check copies.
var sbomExports = []string{"sbom.cdx.json", "sbom.spdx.json"}

func (s *Service) hasExports(id int64) bool {
	return !slices.ContainsFunc(sbomExports, func(f string) bool {
		fi, err := os.Stat(filepath.Join(s.BlobDir, "scans", strconv.FormatInt(id, 10), f))
		return err != nil || !fi.Mode().IsRegular()
	})
}

// recheck is the scan of an image that is still the one the scan full read: full's package list is matched against
// today's vulnerability data. The image's files weren't read, so the findings from them (secrets, image config, crypto)
// stay open, and full's gaps in them and its crypto inventory are this scan's too.
func (s *Service) recheck(ctx context.Context, scanID, full int64, asset string) error {
	dbUser, err := owner(s.VulnDB)
	if err != nil {
		return &classErr{"vulndb_missing", err}
	}
	steps(ctx).end(imageDownload)
	steps(ctx).skip(syft.title, gitleaks.title, betterleaks.title, trivy.title, trivyCrypto.title)
	dir := filepath.Join(s.BlobDir, "scans")
	blob := filepath.Join(dir, strconv.FormatInt(scanID, 10))
	for _, name := range sbomExports {
		f, err := os.Open(filepath.Join(dir, strconv.FormatInt(full, 10), name))
		if err != nil {
			return err
		}
		dst := filepath.Join(blob, name)
		err = writeFile(dst, func(w io.Writer) error { _, err := io.Copy(w, f); return err })
		f.Close()
		if err = errors.Join(err, os.Chmod(dst, 0o644)); err != nil { // the matchers run as the vuln DB's owner
			return err
		}
	}
	queueUpsert, flush := s.upserter(ctx, scanID, "", asset)
	raw, osvGaps, eolGaps, err := s.matchDeps(ctx, filepath.Join(blob, sbomExports[0]), dbUser, asset, queueUpsert, nil)
	if err != nil {
		return err
	}
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	var gaps []coverageGap
	if err := s.Pool.QueryRow(ctx, `UPDATE scan s SET crypto = f.crypto FROM scan f WHERE s.id = $1 AND f.id = $2 RETURNING f.coverage_gaps`, scanID, full).Scan(&gaps); err != nil {
		return err
	}
	gaps = slices.DeleteFunc(gaps, func(g coverageGap) bool { return !slices.Contains([]string{"secrets", "iac", "crypto"}, g.Check) }) // the others are found anew
	vexGaps, err := s.scanVEX(ctx, scanID, asset, asset, nil)
	if err != nil {
		return err
	}
	if err := s.keepOSVOpen(ctx, scanID, asset, osvGaps); err != nil {
		return err
	}
	all := []string{"."}
	if err := s.keepOpen(ctx, scanID, asset, map[string][]string{gitleaks.name: all, betterleaks.name: all, trivy.name: all, trivyCrypto.name: all}); err != nil {
		return err
	}
	// what full's scanners reported (or a re-check of it carried on) is this scan's report too: its SARIF lists it
	if _, err := s.Pool.Exec(ctx, `UPDATE finding_source fs SET last_seen_scan_id = $1 FROM finding f WHERE f.id = fs.finding_id AND f.asset = $2 AND f.kind <> 'dependency'
		AND fs.last_seen_scan_id IN (SELECT id FROM scan WHERE path = $2 AND (id = $3 OR type = 'registry' AND registry->>'same_as' = $3::text))`, scanID, asset, full); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(blob, "findings.sarif"), eolGaps...); err != nil {
		return err
	}
	return s.finish(ctx, scanID, asset, raw, nil, slices.Concat(osvGaps, eolGaps, gaps, vexGaps))
}

// rescanLines queues a scan of each line of BERITE_SCAN_REGISTRY_IMAGES whose newest scan ended over interval ago, or
// that has none yet. Unlike other assets a line goes on after every failure, as the next push or a fixed setting can end
// it; it stops only when it leaves the settings. Two lines on one image are two assets: tomorrow they can be two images.
func (s *Service) rescanLines(ctx context.Context, tx pgx.Tx, interval time.Duration) (n int, err error) {
	if s.NoImages {
		return 0, nil
	}
	// a canceled scan counts, or a canceled first scan would start again within a minute
	rows, _ := tx.Query(ctx, `SELECT l.name FROM unnest($1::text[]) WITH ORDINALITY l(name, n)
		LEFT JOIN LATERAL (SELECT status, finished_at FROM scan WHERE path = l.name AND type = 'registry' ORDER BY id DESC LIMIT 1) s ON true
		WHERE s.status IS NULL OR s.status NOT IN ('queued', 'running') AND s.finished_at < now() - $2::interval ORDER BY l.n`, s.Registry.images(), interval)
	due, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, name := range due {
		if _, err := s.enqueueLine(ctx, tx, name, true); err != nil {
			return n, err
		}
		n++
	}
	return n, err
}

// errNoRegistry: the download container needs a network and a proxy the chart doesn't have yet.
const errNoRegistry = "images from a registry can't be scanned with BERITE_SANDBOX=kubernetes yet"

// fetch runs the download program for line in a sandbox on BERITE_FETCH_NETWORK, which reaches the registry only through
// BERITE_FETCH_PROXY, open for the registry's hosts until fetch returns. It writes out/image.tar, or no file if the tag
// still points at the digest known. The login is a 0400 file, bind-mounted read-only and removed when the program ends:
// never in argv, env, a log or the DB. A failure is the answer's Error, whether the program or the worker saw it; err is
// what only the log should have about it.
func (s *Service) fetch(ctx context.Context, scanID int64, line, known string, maxBytes int64, out string) (a fetchAnswer, err error) {
	r := &s.Registry
	noRun := fetchAnswer{Error: "sandbox_error", Message: "the download container could not run"}
	odd := fetchAnswer{Error: "sandbox_error", Message: "the download program gave no usable answer"}
	if internal, err := s.sandbox().Internal(ctx, r.network); err != nil || !internal {
		return fetchAnswer{Error: "registry_not_configured",
			Message: "the network " + r.network + " is missing or not internal: add registry to COMPOSE_PROFILES"}, err
	}
	if err := errors.Join(os.Mkdir(out, 0o700), os.MkdirAll(s.CloneDir, 0o700)); err != nil { // RunJob's cleanup took a killed try's away
		return noRun, err
	}
	login := filepath.Join(s.CloneDir, strconv.FormatInt(scanID, 10)+".token") // cleanup removes it after a crash
	j, err := json.Marshal(map[string]string{"username": r.user, "password": r.password})
	if err == nil {
		err = os.WriteFile(login, j, 0o400)
	}
	defer os.Remove(login)
	if err != nil {
		return noRun, err
	}
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 { // never root
		uid, gid = 65534, 65534
		if err := errors.Join(os.Lchown(out, uid, gid), os.Lchown(login, uid, gid)); err != nil {
			return noRun, err
		}
	}
	spec := docker.Spec{Image: FetchImage(s.Images), Network: r.network, Memory: 512 << 20, User: fmt.Sprintf("%d:%d", uid, gid), Hosts: hostOf(cmp.Or(r.proxy, r.URL)),
		Cmd: []string{"-url=" + r.URL, "-image=" + line, "-max-bytes=" + strconv.FormatInt(maxBytes, 10), "-timeout=" + fetchTimeout.String(), "-login=/run/berite/login.json"},
		Mounts: []docker.Mount{{Type: "bind", Source: out, Target: "/out"},
			{Type: "bind", Source: login, Target: "/run/berite/login.json", ReadOnly: true}}}
	if known != "" {
		spec.Cmd = append(spec.Cmd, "-known="+known)
	}
	if r.ca != "" {
		spec.Cmd = append(spec.Cmd, "-ca=/run/berite/ca.pem")
		spec.Mounts = append(spec.Mounts, docker.Mount{Type: "bind", Source: r.ca, Target: "/run/berite/ca.pem", ReadOnly: true})
	}
	if r.proxy != "" {
		spec.Env = []string{"HTTPS_PROXY=" + r.proxy}
	}
	var answer []byte
	fctx, cancel := context.WithTimeout(ctx, fetchTimeout+fetchKill)
	defer cancel()
	var open []string
	for _, h := range r.Hosts {
		open = append(open, "host "+hostPort(h))
	}
	closeProxy, err := s.openProxy(fctx, r.proxy, open...)
	if err != nil {
		return fetchAnswer{Error: "proxy_not_ready", Message: err.Error()}, nil
	}
	defer closeProxy()
	exit, stderr, err := s.sandbox().Run(fctx, spec, func(r io.Reader) (err error) {
		answer, err = io.ReadAll(io.LimitReader(r, maxFetchAnswer+1))
		return err
	})
	switch {
	case err != nil && ctx.Err() == nil && fctx.Err() != nil:
		return fetchAnswer{Error: "registry_unreachable", Message: "the download took over " + fetchTimeout.String()}, nil
	case err != nil:
		return noRun, err
	}
	if a, err = parseFetch(answer, line, known); err != nil || (exit == 0) != (a.Error == "") {
		return odd, fmt.Errorf("exit %d (%v) %s", exit, err, stderr)
	}
	if a.Error == "" && !a.Unchanged {
		if fi, err := os.Lstat(filepath.Join(out, "image.tar")); err != nil || !fi.Mode().IsRegular() { // never a planted link
			return odd, fmt.Errorf("it left no image file (%v)", err)
		}
	}
	return a, nil
}

// createLine is POST /v1/scans {"image": name} for a line's name: always a full scan.
func (s *Service) createLine(w http.ResponseWriter, r *http.Request, name string) {
	if s.NoImages {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": errNoRegistry})
		return
	}
	id, err := s.started(r.Context(), name, "", func(tx pgx.Tx) (int64, error) { return s.enqueueLine(r.Context(), tx, name, false) })
	if err != nil {
		slog.Error("create registry scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": "queued"})
}

// ReportRegistry records whether this worker has the registry's login: the api sees neither name nor password.
func (s *Service) ReportRegistry(ctx context.Context) error {
	if s.Registry.URL == "" {
		return nil
	}
	_, err := s.Pool.Exec(ctx, `INSERT INTO registry_state (id, login_set) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET login_set = EXCLUDED.login_set, updated_at = now()`, s.Registry.password != "")
	return err
}

// registryLast is a line in GET /v1/registry with its last scan that ended done or failed; null: none yet.
type registryLast struct {
	Image      string     `json:"image"` // what POST /v1/scans takes
	ScanID     *int64     `json:"scan_id"`
	Status     *string    `json:"status"`
	Error      *string    `json:"error"`   // failed: its class
	Message    *string    `json:"message"` // failed: why, if known; partly the registry's text
	FinishedAt *time.Time `json:"finished_at"`
}

// RegistryInfo handles GET /v1/registry: the registry's host (null: none set up, or on Kubernetes, which can't scan its
// images yet), whether the worker has the login (null before a worker reported) and the lines, in the settings' order.
func (s *Service) RegistryInfo(w http.ResponseWriter, r *http.Request) {
	if s.Registry.URL == "" || s.NoImages {
		web.JSON(w, http.StatusOK, map[string]any{"host": nil, "login_set": nil, "lines": []registryLast{}})
		return
	}
	var loginSet *bool
	err := s.Pool.QueryRow(r.Context(), "SELECT (SELECT login_set FROM registry_state WHERE id = 1)").Scan(&loginSet)
	lines := []registryLast{}
	if err == nil {
		rows, _ := s.Pool.Query(r.Context(), `SELECT l.name, s.id, s.status, s.error, s.registry->>'message', s.finished_at FROM unnest($1::text[]) WITH ORDINALITY l(name, n)
			LEFT JOIN LATERAL (SELECT * FROM scan WHERE path = l.name AND type = 'registry' AND status IN ('done', 'failed') ORDER BY id DESC LIMIT 1) s ON true
			ORDER BY l.n`, s.Registry.images())
		lines, err = pgx.CollectRows(rows, pgx.RowToStructByPos[registryLast])
	}
	if err != nil {
		slog.Error("registry state", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	web.JSON(w, http.StatusOK, map[string]any{"host": s.Registry.name, "login_set": loginSet, "lines": lines})
}
