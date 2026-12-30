// Command fetch downloads one container image from a registry (Harbor, Gitea, Forgejo, AWS ECR) as a file, for Berite's image
// scan: it finds the tag, checks what is behind it and writes a docker-archive. It prints one line of JSON (result) and
// exits 0, or 1 with an error class in it.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

const (
	maxArtifacts = 5000    // in the list for a pattern; no page is empty but the last, so there are no more pages than that
	maxPage      = 4 << 20 // bytes of one page of the list (Harbor: 25 images, all their labels): decoding a hostile one takes 80 times as much
	maxConfig    = 4 << 20 // bytes of an image config, as much as the worker reads
	maxManifest  = 1 << 20 // bytes of a manifest or an index
	maxLayers    = 500
	maxMessage   = 1000
)

// The error classes: Berite's worker decides by them whether to try again.
const (
	notConfigured = "registry_not_configured"
	refused       = "registry_auth"
	unreachable   = "registry_unreachable"
	untrusted     = "registry_cert"
	missing       = "image_missing"
	tooLarge      = "image_too_large"
	unsupported   = "image_unsupported"
	local         = "sandbox_error" // the file could not be written
)

// result is the line on stdout.
type result struct {
	Tag       string    `json:"tag,omitempty"`
	Digest    string    `json:"digest,omitempty"`    // what the tag points to: the index of a multi-platform image
	Platform  string    `json:"platform,omitempty"`  // of the image in the file
	Size      int64     `json:"size,omitempty"`      // of its layers, compressed
	PushedAt  time.Time `json:"pushed_at,omitzero"`  // of the tag; only for a pattern
	Unchanged bool      `json:"unchanged,omitempty"` // Digest is the known one: nothing downloaded
	Error     string    `json:"error,omitempty"`
	Message   string    `json:"message,omitempty"`
}

// failure is an error with its class and a message in our own words.
type failure struct{ class, msg string }

func (f *failure) Error() string { return f.msg }

func fail(class, format string, a ...any) *failure { return &failure{class, fmt.Sprintf(format, a...)} }

// errDamaged marks what the library says about an image's content, once its manifest had the right digest.
var errDamaged = errors.New("damaged")

type options struct {
	url, image, known, login, ca, out string
	max                               int64
	timeout                           time.Duration
}

var (
	// lineRe is project/repository[:tag], with / in the repository; a pattern has * and ? in the tag. Some registries (Azure)
	// also have images without a project.
	lineRe = regexp.MustCompile(`^(?:([a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)/)?([a-z0-9]+(?:(?:[._]|__|-+|/)[a-z0-9]+)*)` +
		`(?::([A-Za-z0-9_*?][A-Za-z0-9_.*?-]{0,127}))?$`)
	tagRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	// signatureRe is a tag signing tools make for what belongs to an image: sha256-<its digest>[.sig]
	signatureRe = regexp.MustCompile(`^sha256-[0-9a-f]{64}`)
	platformRe  = regexp.MustCompile(`^linux(/[a-z0-9_.]{1,32}){1,2}$`)
	// aboutImage are the paths where a 404 is about the image: a list, a manifest or a blob. /v2/ and a token's are not.
	aboutImage = regexp.MustCompile(`^/api/|^/v2/.+/(manifests|blobs)/`)
	imagePart  = regexp.MustCompile(`^/v2/.+/(manifests|blobs)/`)
	// ecrHost is an AWS ECR registry's name, with its region. deploy/git-proxy and internal/scan have the same rule.
	ecrHost = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr\.([a-z]{2}(?:-[a-z]+)+-[0-9]+)\.amazonaws\.com$`)
	keyID   = regexp.MustCompile(`^AKIA[A-Z0-9]{12,124}$`) // of an access key that doesn't expire
	// awsKey is an access key's id anywhere in a login: a temporary key's, in the wrong field, in quotes, beside a space
	awsKey  = regexp.MustCompile(`A[KS]IA[A-Z0-9]{12}`)
	awsType = regexp.MustCompile(`^[A-Za-z]{1,64}$`)
)

func main() {
	var o options
	flag.StringVar(&o.url, "url", "", "the registry's address, https://host[:port]")
	flag.StringVar(&o.image, "image", "", "project/image:tag (Gitea: owner/image:tag), or a pattern with * and ? as the tag")
	flag.StringVar(&o.known, "known", "", "digest already known: if the tag still points to it, nothing is downloaded")
	flag.Int64Var(&o.max, "max-bytes", 0, "largest sum of the image's compressed layers")
	flag.StringVar(&o.login, "login", "", `file with the login: {"username": "...", "password": "..."}; for AWS ECR an access key's id and its secret`)
	flag.StringVar(&o.ca, "ca", "", "file with a CA (PEM) to trust on top of the public ones")
	flag.DurationVar(&o.timeout, "timeout", 10*time.Minute, "time limit of the whole run")
	flag.StringVar(&o.out, "out", "/out/image.tar", "file to write")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	var res result
	err := fetch(ctx, o, &res)
	if err != nil {
		f := explain(ctx, o, err)
		res.Error, res.Message = f.class, printable(f.msg)
		if f.class != unsupported && f.class != tooLarge { // the worker may pass it as -known: only for what a retry can't change
			res.Digest = ""
		}
	}
	json.NewEncoder(os.Stdout).Encode(res)
	if err != nil {
		os.Exit(1)
	}
}

// printable is s without control characters and line breaks, at most maxMessage bytes: a host name or a certificate can
// carry them.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	return strings.ToValidUTF8(s[:min(len(s), maxMessage)], "")
}

func fetch(ctx context.Context, o options, res *result) error {
	os.Remove(o.out) // an older run's file must not pass for this one's
	u, err := url.Parse(o.url)
	if err != nil || u.Hostname() == "" || *u != (url.URL{Scheme: "https", Host: u.Host, Path: u.Path}) || strings.Trim(u.Path, "/") != "" {
		return fail(notConfigured, "the registry's address must be https://host or https://host:port") // not repeated: it may hold a login
	}
	line := lineRe.FindStringSubmatch(o.image)
	if line == nil {
		return fail(notConfigured, "%q is not [<project or owner>/]<image>:<tag>, where the tag may be a pattern like v2.*", o.image)
	}
	project, repository, tag := line[1], line[2], line[3]
	if tag == "" {
		return fail(notConfigured, "%s names no tag: add one (%[1]s:stable) or a pattern (%[1]s:v2.*)", o.image)
	}
	var login authn.Basic
	if b, err := os.ReadFile(o.login); err != nil || json.Unmarshal(b, &login) != nil || login.Username == "" || login.Password == "" {
		return fail(notConfigured, "the login file must be readable JSON with a username and a password")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if o.ca != "" {
		if b, err := os.ReadFile(o.ca); err != nil || !roots.AppendCertsFromPEM(b) {
			return fail(notConfigured, "the CA file must be readable and hold PEM certificates")
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone() // its proxy is HTTPS_PROXY
	tr.TLSClientConfig = &tls.Config{RootCAs: roots}
	tr.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, req *http.Request, resp *http.Response) error {
		if resp.StatusCode != http.StatusOK {
			return fail(unreachable, "the proxy did not connect to %s (HTTP %d)", req.Host, resp.StatusCode)
		}
		return nil
	}
	reg, err := name.NewRegistry(u.Host)
	if err != nil {
		return fail(notConfigured, "the registry's address has no valid host name")
	}
	repo := reg.Repo(project, repository)
	if region := ecrRegion(u); region != "" {
		if login, err = ecrLogin(ctx, region, login, tr); err != nil {
			return err
		}
	} else if awsKey.MatchString(login.Username + "\n" + login.Password) { // any other registry would get the secret itself
		return fail(notConfigured, "the login is an AWS access key, but the address is not https://<account id>.dkr.ecr.<region>.amazonaws.com: nothing was sent")
	}
	w := &wire{tr, address(u), maxManifest}
	// First the login alone, as docker login does it: a token that names no image. For an image in a public project
	// Harbor gives a wrong login a token like nobody's, and the scan would pass. The library sends the login to the
	// address the registry names, so wire checks that it is the registry's own.
	challenge, err := transport.Ping(ctx, reg, w)
	if err != nil {
		return err
	}
	if strings.EqualFold(challenge.Scheme, "bearer") {
		_, err = transport.Exchange(ctx, reg, &login, w, nil, challenge)
	} else { // a registry without tokens
		_, err = get(ctx, "https://"+u.Host+"/v2/", login, w)
	}
	if err != nil {
		return err
	}
	puller, err := remote.NewPuller(remote.WithAuth(&login), remote.WithTransport(w))
	if err != nil {
		return err
	}

	if strings.ContainsAny(tag, "*?") {
		list := &wire{tr, address(u), maxPage}
		if isGitea(challenge) {
			*res, err = newestGitea(ctx, fmt.Sprintf("https://%s/api/v1/packages/%s", u.Host, project), repository, login, strings.ToLower(tag), list)
		} else if challenge.Parameters["service"] != "harbor-registry" {
			return fail(notConfigured, "Berite can't list the tags of this kind of registry: name one tag instead of the pattern %s", tag)
		} else { // Harbor wants the / in a repository's name encoded twice
			api := fmt.Sprintf("https://%s/api/v2.0/projects/%s/repositories/%s/artifacts", u.Host, project, url.PathEscape(url.PathEscape(repository)))
			*res, err = newest(ctx, api, login, tag, list)
		}
		if err != nil {
			return err
		}
		if res.Tag == "" {
			return fail(missing, "no tag in %s/%s matches %s", project, repository, tag)
		}
		tag = res.Tag
	}
	if res.Digest == "" { // only Harbor's list has it
		head, err := puller.Head(ctx, repo.Tag(tag))
		if err != nil {
			return err
		}
		res.Tag, res.Digest = tag, head.Digest.String()
	}
	if res.Digest == o.known {
		res.Unchanged = true
		return nil
	}
	img, err := check(ctx, puller, w, repo, o.max, res)
	if err != nil {
		return err
	}
	return write(o.out, repo.Tag(res.Tag), img)
}

// ecrRegion is the AWS region of an ECR registry, "" for any other registry.
func ecrRegion(u *url.URL) string {
	if m := ecrHost.FindStringSubmatch(strings.ToLower(u.Hostname())); m != nil {
		return m[1]
	}
	return ""
}

// ecrLogin asks AWS for the login of its registries in region, which lasts 12 hours. Of the access key only the id and a
// signature are sent. No error repeats AWS's text, which can hold both.
func ecrLogin(ctx context.Context, region string, key authn.Basic, tr http.RoundTripper) (login authn.Basic, err error) {
	if !keyID.MatchString(key.Username) { // the two swapped would send the secret
		return login, fail(notConfigured, "AWS ECR needs an access key: its id (AKIA...) as the user and its secret as the password")
	}
	host := "api.ecr." + region + ".amazonaws.com"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/", strings.NewReader("{}"))
	if err != nil {
		return login, err
	}
	signECR(req, "{}", region, key, time.Now())
	resp, err := (&http.Client{Transport: &wire{tr, address(req.URL), maxManifest}}).Do(req)
	if err != nil {
		return login, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body) // limited, see wire
	if err != nil {
		return login, err
	}
	var answer struct {
		Type              string `json:"__type"` // of an error, some with a name space: com.amazon.x#AccessDeniedException
		AuthorizationData []struct {
			AuthorizationToken []byte // user:password; AWS sends it in base64
		}
	}
	bad := json.Unmarshal(b, &answer)
	if resp.StatusCode == http.StatusOK {
		if bad == nil && len(answer.AuthorizationData) > 0 {
			login.Username, login.Password, _ = strings.Cut(string(answer.AuthorizationData[0].AuthorizationToken), ":")
		}
		if login.Username == "" || login.Password == "" {
			return login, fail(unreachable, "%s gave no usable answer", host)
		}
		return login, nil
	}
	kind, said := answer.Type[strings.LastIndex(answer.Type, "#")+1:], fmt.Sprintf("HTTP %d", resp.StatusCode)
	if awsType.MatchString(kind) {
		said += ", " + kind
	}
	switch kind { // the status is 400 for most of them
	case "AccessDeniedException":
		return login, fail(refused, "the access key may not ask for ECR's password (%s): allow it ecr:GetAuthorizationToken on the resource *", said)
	case "UnrecognizedClientException", "InvalidSignatureException", "RequestExpired":
	default:
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			return login, fail(unreachable, "%s answered %s", host, said)
		}
	}
	// AWS takes a signature for 5 minutes, and has the same type for a late one as for a wrong secret
	if now, err := http.ParseTime(resp.Header.Get("Date")); err == nil && time.Since(now).Abs() > 5*time.Minute {
		return login, fail(refused, "the clock of this computer is wrong by %s, so AWS refused the request (%s): set the clock", time.Since(now).Abs().Round(time.Minute), said)
	}
	return login, fail(refused, "AWS refused the access key (%s): its id or its secret is wrong, or it is disabled or deleted", said)
}

// signECR makes r, a POST of body to ECR's API, a GetAuthorizationToken signed with key (AWS Signature Version 4).
func signECR(r *http.Request, body, region string, key authn.Basic, now time.Time) {
	const kind, target = "application/x-amz-json-1.1", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"
	const signed = "content-type;host;x-amz-date;x-amz-target"
	at := now.UTC().Format("20060102T150405Z")
	r.Header.Set("Content-Type", kind)
	r.Header.Set("X-Amz-Date", at)
	r.Header.Set("X-Amz-Target", target)
	request := fmt.Sprintf("POST\n/\n\ncontent-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-target:%s\n\n%s\n%x", kind, r.URL.Host, at, target, signed, sha256.Sum256([]byte(body)))
	scope := at[:8] + "/" + region + "/ecr/aws4_request"
	mac := []byte("AWS4" + key.Password)
	for _, s := range append(strings.Split(scope, "/"), fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", at, scope, sha256.Sum256([]byte(request)))) {
		h := hmac.New(sha256.New, mac)
		h.Write([]byte(s))
		mac = h.Sum(nil)
	}
	r.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", key.Username, scope, signed, mac))
}

// newest is the tag pushed last of those that match pattern ("" if none does), from Harbor's artifact list at api. The
// tag's own push time counts: moving a tag to an old image leaves the image's as it was.
func newest(ctx context.Context, api string, login authn.Basic, pattern string, tr http.RoundTripper) (result, error) {
	var best result
	for page, n := 1, 0; ; page++ {
		b, err := get(ctx, fmt.Sprintf("%s?with_tag=true&sort=-push_time&page_size=25&page=%d", api, page), login, tr)
		if err != nil {
			return result{}, err
		}
		var artifacts []struct {
			Digest v1.Hash
			Tags   []struct {
				Name     string
				PushTime time.Time `json:"push_time"`
			}
		}
		if err := json.Unmarshal(b, &artifacts); err != nil {
			return result{}, err
		}
		if len(artifacts) == 0 {
			return best, nil
		}
		if n += len(artifacts); n > maxArtifacts {
			return result{}, fail(notConfigured, "over %d images in this repository: name one tag instead of the pattern %s", maxArtifacts, pattern)
		}
		for _, a := range artifacts {
			for _, t := range a.Tags {
				if ok, _ := path.Match(pattern, t.Name); !ok || signatureRe.MatchString(t.Name) {
					continue
				}
				if !tagRe.MatchString(t.Name) || t.PushTime.IsZero() || a.Digest.Hex == "" || unwritable(t.PushTime) {
					return result{}, errors.New("a tag without a valid name, push time or digest")
				}
				if cmp.Or(t.PushTime.Compare(best.PushedAt), strings.Compare(t.Name, best.Tag)) > 0 {
					best = result{Tag: t.Name, Digest: a.Digest.String(), PushedAt: t.PushTime}
				}
			}
		}
	}
}

// isGitea tells Gitea and Forgejo from Harbor by where they send clients for a token. The service alone is GitLab's too,
// and in front of the path there may be ROOT_URL's. It only chooses the list: the login goes to the same address either way.
func isGitea(c *transport.Challenge) bool {
	realm, err := url.Parse(c.Parameters["realm"])
	return err == nil && c.Parameters["service"] == "container_registry" && strings.HasSuffix(realm.Path, "/v2/token")
}

// newestGitea is newest for Gitea and Forgejo, without the digest. Each tag is a version of the package and is made anew
// on every push, so its created_at is the tag's push time. Both servers keep tags in lower case.
func newestGitea(ctx context.Context, api, name string, login authn.Basic, pattern string, tr http.RoundTripper) (result, error) {
	var best result
	for page, n := 1, 0; ; page++ { // q finds every package with name in its own
		b, err := get(ctx, fmt.Sprintf("%s?type=container&q=%s&limit=50&page=%d", api, url.QueryEscape(name), page), login, tr)
		if err != nil {
			return result{}, err
		}
		var versions []struct {
			Name, Version string
			CreatedAt     time.Time `json:"created_at"`
		}
		if err := json.Unmarshal(b, &versions); err != nil {
			return result{}, err
		}
		if len(versions) == 0 {
			return best, nil
		}
		if n += len(versions); n > maxArtifacts {
			return result{}, fail(notConfigured, "over %d tags in the list for this image: name one tag instead of the pattern %s", maxArtifacts, pattern)
		}
		for _, v := range versions {
			ok, _ := path.Match(pattern, v.Version)
			if !ok || v.Name != name || signatureRe.MatchString(v.Version) || strings.HasPrefix(v.Version, "sha256:") { // the last: pushed without a tag
				continue
			}
			if !tagRe.MatchString(v.Version) || v.CreatedAt.IsZero() || unwritable(v.CreatedAt) {
				return result{}, errors.New("a tag without a valid name or push time")
			}
			if cmp.Or(v.CreatedAt.Compare(best.PushedAt), strings.Compare(v.Version, best.Tag)) > 0 {
				best = result{Tag: v.Version, PushedAt: v.CreatedAt}
			}
		}
	}
}

// get asks the registry for link with the login itself, not a token made from it. Any answer but 200 is an error.
func get(ctx context.Context, link string, login authn.Basic, tr http.RoundTripper) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(login.Username, login.Password)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := transport.CheckError(resp, http.StatusOK); err != nil {
		return nil, err
	}
	return io.ReadAll(resp.Body) // limited, see wire
}

// unwritable is a time JSON has no form for, like an offset of 24 hours: it would leave no line on stdout.
func unwritable(t time.Time) bool { _, err := t.MarshalJSON(); return err != nil }

// check reads the manifest behind res.Digest and the image's config, and refuses what Berite can't scan before any
// layer is requested. It adds the platform and the size to res.
func check(ctx context.Context, puller *remote.Puller, w *wire, repo name.Repository, limit int64, res *result) (v1.Image, error) {
	d, err := puller.Get(ctx, repo.Digest(res.Digest)) // by digest: the tag may move meanwhile
	if err != nil {
		return nil, err
	}
	if d.MediaType.IsIndex() {
		list, err := v1.ParseIndexManifest(bytes.NewReader(d.Manifest))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errDamaged, err)
		}
		one := pick(list.Manifests)
		if one == nil {
			return nil, fail(unsupported, "none of its images is for Linux")
		}
		if d, err = puller.Get(ctx, repo.Digest(one.Digest.String())); err != nil {
			return nil, err
		}
	}
	w.max = math.MaxInt64 // from here on a size is stated and checked
	const other = "not a container image with layers, but a Helm chart, a signature or something else"
	m, err := v1.ParseManifest(bytes.NewReader(d.Manifest))
	if err != nil || !d.MediaType.IsImage() || !m.Config.MediaType.IsConfig() || len(m.Layers) == 0 {
		return nil, fail(unsupported, other)
	}
	if len(m.Layers) > maxLayers { // the library reads the whole manifest again for each
		return nil, fail(unsupported, "it has over %d layers", maxLayers)
	}
	left := limit // counted down: a sum of stated sizes could wrap
	for _, l := range m.Layers {
		switch {
		case strings.HasSuffix(string(l.MediaType), "zstd"):
			return nil, fail(unsupported, "a layer is compressed with zstd: build the image with gzip layers")
		case !l.MediaType.IsLayer(): // an old signature's config says image, only its layer tells
			return nil, fail(unsupported, other)
		case l.Size < 0: // the library takes -1 for "any size"
			return nil, fail(unsupported, "a layer states a negative size")
		case l.Size > left:
			return nil, fail(tooLarge, "its compressed layers are over the limit of %d bytes", limit)
		}
		left -= l.Size
	}
	if m.Config.Size < 0 || m.Config.Size > maxConfig {
		return nil, fail(unsupported, "its config is over the limit of %d bytes", maxConfig)
	}
	img, err := d.Image()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDamaged, err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errDamaged, err)
	}
	p := v1.Platform{OS: cfg.OS, Architecture: cfg.Architecture, Variant: cfg.Variant}.String()
	if !platformRe.MatchString(p) {
		return nil, fail(unsupported, "its config names no Linux platform")
	}
	res.Platform, res.Size = p, limit-left
	return img, nil
}

// pick is the image of an index to scan: linux/amd64, else the first Linux one, nil if there is none. An attestation
// is for unknown/unknown.
func pick(list []v1.Descriptor) (first *v1.Descriptor) {
	for i, d := range list {
		if d.Platform == nil || d.Platform.OS != "linux" {
			continue
		}
		if d.Platform.Architecture == "amd64" {
			return &list[i]
		}
		if first == nil {
			first = &list[i]
		}
	}
	return first
}

// write downloads img into the file out as a docker-archive, under another name until it is complete.
func write(out string, tag name.Tag, img v1.Image) error {
	os.Remove(out + ".part")
	f, err := os.OpenFile(out+".part", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never through a link
	if err != nil {
		return err
	}
	err = tarball.Write(tag, img, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(out+".part", out)
	}
	if err != nil {
		os.Remove(out + ".part")
		return fmt.Errorf("%w: %w", errDamaged, err)
	}
	return nil
}

// wire is the only way to the network. It never speaks plain http, which the library falls back to on a private
// address, login included, and lets nobody redirect the login. It marks each network error, so what comes unmarked is
// about the content.
type wire struct {
	next  http.RoundTripper
	login string // the only address that may get an Authorization header
	max   int64  // bytes of one body
}

// address is u's host and port in one form, to compare.
func address(u *url.URL) string {
	return strings.ToLower(net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "443")))
}

type netError struct {
	host string
	err  error
}

func (e *netError) Error() string { return e.err.Error() }
func (e *netError) Unwrap() error { return e.err }

func (w *wire) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, &netError{req.URL.Host, errors.New("not https")}
	}
	if req.Header.Get("Authorization") != "" && address(req.URL) != w.login {
		return nil, fail(unreachable, "the registry asks for the login at %s, which is not the address in Berite's settings: use the address the registry has in its own settings, and let a proxy in front of it pass on the Host header", req.URL.Host)
	}
	resp, err := w.next.RoundTrip(req)
	if err != nil {
		return nil, &netError{req.URL.Host, err}
	}
	// Only an image's parts may lie elsewhere (a storage host): not the login, nor the answer that says where to send it.
	if resp.StatusCode/100 == 3 && (req.Header.Get("Authorization") != "" || req.URL.Path == "/v2/") && !imagePart.MatchString(req.URL.Path) {
		resp.Body.Close()
		return nil, fail(unreachable, "%s answered HTTP %d", req.URL.Host, resp.StatusCode)
	}
	if req.Method == http.MethodGet { // the library would believe it for an old manifest type instead of hashing
		resp.Header.Del("Docker-Content-Digest")
	}
	b := body{http.MaxBytesReader(nil, resp.Body, w.max), resp.Body, req.URL.Host}
	// The status says it all, and a body longer than it states (Forgejo, HTTP/2) can't be read. Only AWS's API, the one
	// asked with POST, gives its reason in the body alone.
	if resp.StatusCode >= 400 && req.Method != http.MethodPost {
		b.Reader = http.NoBody
	}
	resp.Body = b
	return resp, nil
}

type body struct {
	io.Reader
	io.Closer
	host string
}

func (b body) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err != nil && err != io.EOF {
		err = &netError{b.host, err}
	}
	return n, err
}

// explain gives err its class and a message without the library's or the registry's own words: those can repeat a
// login, a token or a signed link.
func explain(ctx context.Context, o options, err error) *failure {
	var (
		f      *failure
		answer *transport.Error
		long   *http.MaxBytesError
		broken *netError
		cert   *tls.CertificateVerificationError
		op     *net.OpError
		req    *url.Error
		errno  syscall.Errno
	)
	switch {
	case errors.As(err, &f):
		return f
	case ctx.Err() != nil:
		return fail(unreachable, "not finished within the time limit of %s", o.timeout)
	case errors.As(err, &long) && long.Limit == maxPage:
		return fail(unreachable, "the list of this repository's images is too big to read: name one tag instead of a pattern")
	case errors.As(err, &long): // cut before its digest was checked: it may be one wrong answer, so nothing to store
		return fail(unreachable, "its manifest is over %d MiB", maxManifest>>20)
	case errors.As(err, &answer):
		host, code := answer.Request.URL.Host, answer.StatusCode
		registry, _ := url.Parse(o.url)
		switch {
		case address(answer.Request.URL) != address(registry): // a storage host: its 403 says nothing about the login
		case (code == http.StatusUnauthorized || code == http.StatusForbidden) && ecrRegion(registry) != "": // the access key itself was fine
			return fail(refused, "ECR refused the download (HTTP %d): the access key needs ecr:BatchGetImage and ecr:GetDownloadUrlForLayer on this repository, or there is no such repository, or the password ended meanwhile (scan again)", code)
		case code == http.StatusUnauthorized || code == http.StatusForbidden:
			return fail(refused, "the registry refused the login (HTTP %d): it has expired, is disabled or deleted, its password is wrong, or it may not list and pull this image", code)
		case code == http.StatusNotFound && aboutImage.MatchString(answer.Request.URL.Path): // image_missing says that the login works
			return fail(missing, "not in the registry, or a part of it is missing (HTTP 404): %s", o.image)
		}
		return fail(unreachable, "%s answered HTTP %d", host, code)
	case errors.As(err, &broken) && errors.As(broken, &cert):
		if errors.As(cert.Err, new(x509.HostnameError)) { // its text repeats the names in the certificate
			return fail(untrusted, "the certificate of %s is for another name", broken.host)
		}
		return fail(untrusted, "the certificate of %s is not trusted: %v", broken.host, cert.Err)
	case errors.As(err, &broken) && errors.As(broken, &op):
		return fail(unreachable, "no connection to %s: %v", broken.host, op)
	case errors.As(err, &broken):
		return fail(unreachable, "the connection to %s was cut, or it is not https", broken.host)
	case errors.As(err, &req): // a redirect the library refuses, e.g. to a private address
		host := "the registry"
		if u, err := url.Parse(req.URL); err == nil {
			host = u.Host
		}
		return fail(unreachable, "no usable answer from %s, or a redirect to it that is not allowed", host)
	case errors.As(err, &errno):
		return fail(local, "the image could not be written: %v", errno)
	case errors.Is(err, errDamaged): // the image itself or only this transfer: nobody can tell, so it is tried again
		return fail(unreachable, "a part of the image is damaged, or not what its manifest states")
	}
	return fail(unreachable, "the answer is not one a registry gives: check the address")
}
