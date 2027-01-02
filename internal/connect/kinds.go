package connect

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Values are the settings or the login of a connection, by field. Each is a text so far.
type Values map[string]any

// field is a field of a kind. check returns what is saved, or why it is refused. That text never repeats the value:
// people paste a login into the wrong field.
type field struct {
	name  string
	check func(any) (any, error)
}

// kind is what a connection of it consists of, in the order in which it is locked. That order and the names can't change.
type kind struct{ settings, login []field }

var kinds = map[string]kind{
	"github": {[]field{{"address", text(githubAddress)}}, []field{{"token", text(token)}}},
	"gitlab": {[]field{{"address", text(gitAddress)}, {"ca", text(certificates)}}, []field{{"token", text(token)}}},
	"gitea":  {[]field{{"address", text(gitAddress)}, {"ca", text(certificates)}}, []field{{"token", text(token)}}}, // also Forgejo
}

// Check returns what gets saved for what somebody typed, such as an address in lower case. The worker asks it again.
func Check(name string, settings, login Values) (Content, error) {
	k, ok := kinds[name]
	if !ok {
		return Content{}, errors.New("kind must be one of: " + strings.Join(slices.Sorted(maps.Keys(kinds)), ", "))
	}
	c := Content{Kind: name}
	var err error
	if c.Settings, err = checkAll("settings", k.settings, settings); err != nil {
		return Content{}, err
	}
	if c.Login, err = checkAll("login", k.login, login); err != nil {
		return Content{}, err
	}
	return c, nil
}

func checkAll(what string, fields []field, in Values) (Values, error) {
	var names []string
	for _, f := range fields {
		names = append(names, f.name)
	}
	if !slices.Equal(slices.Sorted(maps.Keys(in)), slices.Sorted(slices.Values(names))) {
		return nil, errors.New(what + " must have these fields and no other, also the empty ones: " + strings.Join(names, ", "))
	}
	out := Values{}
	for _, f := range fields {
		v, err := f.check(in[f.name])
		if err != nil {
			return nil, err
		}
		out[f.name] = v
	}
	return out, nil
}

// HasLogin is false for a connection that only reaches what is public.
func (c Content) HasLogin() bool {
	for _, v := range c.Login {
		if v != "" {
			return true
		}
	}
	return false
}

// text is the check of a field that holds a text.
func text(check func(string) (string, error)) func(any) (any, error) {
	return func(v any) (any, error) {
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("each field must be a text")
		}
		return check(s)
	}
}

func token(v string) (string, error) {
	if len(v) > 4096 || strings.ContainsFunc(v, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return "", errors.New("token must be at most 4096 letters, digits and signs, without a space or a line break")
	}
	return v, nil
}

func githubAddress(raw string) (string, error) {
	a, err := address(raw)
	if err == nil && a != "https://github.com" {
		err = errors.New("address must be https://github.com for the kind github")
	}
	return a, err
}

// gitAddress is the address of a GitLab, Gitea or Forgejo. Their login must not reach GitHub.
func gitAddress(raw string) (string, error) {
	a, err := address(raw)
	if a == "https://github.com" || a == "https://api.github.com" {
		err = errors.New("address is GitHub's: choose the kind github")
	}
	return a, err
}

var (
	hostRe = regexp.MustCompile(`^[a-z0-9-]([a-z0-9.-]*[a-z0-9-])?$`) // what the proxies take (deploy/git-proxy/entrypoint.sh)
	// a name that ends in a number is an IPv4 address, for browsers and for the C library: 127.1, 0x7f.1, 2130706433
	numberRe = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)
	// what /etc/hosts of a container calls itself
	ownNames = []string{"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}

	errOwn = errors.New("address leads to the machine Berite runs on, or to no server at all (localhost, 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16)")
)

// address returns https://<host>[:port] in lower case, with the port only if it isn't 443. A name is not looked up, so one
// that leads to this machine passes: the proxies refuse the dangerous ports for every name.
func address(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Path != "" && u.Path != "/" || strings.ContainsAny(raw, "?#") {
		return "", errors.New("address must be https://<host> or https://<host>:<port>, without a path or a login")
	}
	host, port := strings.ToLower(u.Hostname()), 443
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
			return "", errors.New("address: the port must be 1 to 65535")
		}
	}
	switch {
	case strings.Contains(host, ":"):
		return "", errors.New("address: IPv6 doesn't work here, use the server's name or its IPv4 address")
	case len(host) > 253 || !hostRe.MatchString(host):
		return "", errors.New("address: the host may have letters, digits, . and - only, and no . at its start or end")
	case slices.Contains(ownNames, host) || strings.HasSuffix(host, ".localhost"):
		return "", errOwn
	case port == 80 || port == 3128 || port == 10250:
		return "", errors.New("address: Berite never connects to port 80, 3128 or 10250")
	}
	if numberRe.MatchString(host) {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return "", errors.New("address: write an IPv4 address as four plain numbers, such as 10.0.0.5")
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.As4()[0] == 0 {
			return "", errOwn
		}
	}
	if port != 443 {
		host += ":" + strconv.Itoa(port)
	}
	return "https://" + host, nil
}

// certificates returns only the certificates of a PEM text, without comments around them. Empty = none.
func certificates(pemText string) (string, error) {
	if strings.Contains(pemText, "PRIVATE KEY") {
		return "", errors.New("ca holds a private key: leave only the certificates")
	}
	var out strings.Builder
	n := 0
	for b, rest := pem.Decode([]byte(pemText)); b != nil; b, rest = pem.Decode(rest) {
		if _, err := x509.ParseCertificate(b.Bytes); err != nil || b.Type != "CERTIFICATE" {
			n = -1
			break
		}
		n++
		out.Write(pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}))
	}
	// Go skips a block that is cut off or damaged
	if n != strings.Count(pemText, "-----BEGIN ") || n == 0 && strings.TrimSpace(pemText) != "" {
		return "", errors.New("ca must be the text of one or more certificates (PEM), each from BEGIN CERTIFICATE to END CERTIFICATE")
	}
	return out.String(), nil
}
