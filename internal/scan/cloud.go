package scan

import (
	"bufio"
	"cmp"
	"context"
	"crypto/md5"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/web"
)

// cloudNames are the providers POST /v1/scans {"cloud": …} takes.
var cloudNames = []string{"aws", "azure", "gcp", "oci", k8s}

// prowler is the cloud posture scanner: Prowler 5.55.0 (Apache-2.0), our own build (deploy/prowler);
// BERITE_PROWLER_IMAGE overrides it. No registry in the name, so a missing image fails the scan instead of pulling
// upstream's. It writes JSON-OCSF and its ERROR log to /out (per scan, the only writable bind); stdout is progress
// only. -z: FAIL results don't make exit code 3. Needs more than the usual sandbox (1 GiB OOMs; 256 pids gives
// "can't start new thread").
var prowler = scanner{
	name:  "prowler",
	title: "Prowler",
	image: "berite-prowler:5.55.0-b1",
	cmd: []string{"-M", "json-ocsf", "-o", "/out", "-F", "prowler", "--no-banner", "--no-color", "-z",
		"--log-level", "ERROR", "--log-file", "/out/prowler.log"},
	// AWS_DEFAULT_REGION: a few Prowler clients are built without a region (else NoRegionError);
	// shortcut: us-east-1 suits the commercial partition only, add a BERITE_AWS_REGION when GovCloud/China accounts come.
	env:     []string{"HOME=/tmp", "TMPDIR=/tmp", "AWS_EC2_METADATA_DISABLED=true", "AWS_DEFAULT_REGION=us-east-1"},
	kind:    "cloud",
	version: "5.55.0",
	memory:  4 << 30,
	failed:  func(_ int, stderr string) string { return cloudFailed(stderr) },
}

const prowlerPids = 1024

// Caps on what Prowler leaves in /out: a bigger report fails the scan instead of filling memory or the DB; a bigger log
// makes the scan blind. The field and result caps apply while the report streams in, before the decoder buffers a
// value (the worker has 64 MiB).
const (
	maxProwlerOutput  = 1 << 30
	maxProwlerResults = 200_000
	maxJSONString     = 1 << 20 // one JSON string (jsonCaps: Prowler, SAST and govulncheck output)
	maxJSONValue      = 4 << 20 // one result object or field (real ones: a few KiB)
	maxProwlerLog     = 64 << 20
	maxProwlerLogLine = 1 << 20
	maxProwlerLogMsg  = 64 << 10 // kept of one record's message; only its start is matched
	maxErroredKeys    = 4 << 20  // bytes of resource keys held for checks that errored (cloudResults)
)

// cloudExcluded are the checks never run, per provider: the *_shodan ones call shodan.io (with no key they only log an
// error); codepipeline_project_repo_private HEADs github.com/gitlab.com, which cloud-proxy refuses, and Prowler reads a
// refused call as "private" (a false PASS). Their open findings stay open (runCloud).
var cloudExcluded = map[string][]string{"aws": {"ec2_elastic_ip_shodan", "codepipeline_project_repo_private"},
	"azure": {"network_public_ip_shodan"}, "gcp": {"compute_public_address_shodan"}}

// CloudAccount is one provider's cloud scanning config, from the worker's env (ParseClouds).
type CloudAccount struct {
	Env    []string       // credentials (+ endpoint settings), KEY=value: only the Prowler sandbox's env; never argv, logs, the DB or the api
	Args   []string       // provider flags (role ARN, auth mode, key file path inside the sandbox): no secrets
	Mounts []docker.Mount // GCP: the service account key file; Azure: the emulator's CA; read-only
	Hosts  []string       // the API hosts a scan reaches (GET /v1/outbound)
	// Direct: an endpoint override (BERITE_<P>_ENDPOINT_URL) on the cloud network, reached without cloud-proxy, so a
	// host Prowler hard-codes elsewhere (Azure's Graph for the tenant name) can't resolve instead of reaching the cloud.
	Direct bool
	// Config: OCI's config file (OCIDs, key fingerprint, the key's path in the sandbox), written to the report dir for
	// each run because Prowler takes OCI credentials only from such a file; the key itself stays a read-only mount.
	// Kubernetes: the kubeconfig, the same way (its token stays a mount). ConfigFile is its name in the report dir.
	Config, ConfigFile string
	// Account: OCI's configured tenancy, or the cluster's name. The report names it too; one naming another fails
	// the scan, so it can never close that account's findings.
	Account string
}

// cloudPublicEnv are the Env keys that hold no secret: secretsOut keeps them (they explain a failure).
var cloudPublicEnv = []string{"AWS_ENDPOINT_URL", "BERITE_AZURE_ENDPOINT_URL", "AZURE_AUTHORITY_HOST", "REQUESTS_CA_BUNDLE",
	"SSL_CERT_FILE", "BERITE_GCP_ENDPOINT_URL", "BERITE_OCI_ENDPOINT_URL"}

// prowlerProvider is Prowler's name for a provider where it differs from Berite's.
var prowlerProvider = map[string]string{"oci": "oraclecloud"}

// endpointHost is host[:port] of an endpoint override that is exactly <scheme>://host[:port][/] with one of schemes,
// else "".
func endpointHost(v string, schemes ...string) string {
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || !slices.Contains(schemes, u.Scheme) || strings.TrimSuffix(v, "/") != u.Scheme+"://"+u.Host {
		return ""
	}
	// an empty or out-of-range port would only fail at run time
	if port, err := strconv.Atoi(cmp.Or(u.Port(), "1")); err != nil || port < 1 || port > 65535 || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	return u.Host
}

// regularFile reports whether f is the absolute path of a regular file the worker can see.
func regularFile(f string) bool {
	fi, err := os.Stat(f)
	return err == nil && fi.Mode().IsRegular() && filepath.IsAbs(f)
}

// cloudVars says per provider what turns it on (the 400 text when it is off).
var cloudVars = map[string]string{
	"aws":   "BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY",
	"azure": "BERITE_AZURE_TENANT_ID, BERITE_AZURE_CLIENT_ID and BERITE_AZURE_CLIENT_SECRET",
	"gcp":   "BERITE_GCP_CREDENTIALS_FILE",
	"oci":   "BERITE_OCI_TENANCY_ID, BERITE_OCI_USER_ID, BERITE_OCI_KEY_FILE and BERITE_OCI_REGION",
	k8s:     "BERITE_K8S_URL, BERITE_K8S_CLUSTER, BERITE_K8S_TOKEN_FILE and BERITE_K8S_CA_FILE",
}

var roleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)

// ocid is an OCI resource id, ocid1.<type>.<realm>.[region].<unique id>: nothing that could break a line of the config
// file. ociRegion: a region name (us-ashburn-1, us-gov-phoenix-1).
var (
	ocid      = regexp.MustCompile(`^ocid1\.[a-z]+\.[a-z0-9]+\.[a-z0-9-]*\.[a-z0-9]{1,255}$`)
	ociRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
)

// pemCA reports whether f is the absolute path of a regular file holding at least one PEM certificate that parses
// (never reads a FIFO or device).
func pemCA(f string) bool {
	if !regularFile(f) {
		return false
	}
	b, _ := os.ReadFile(f)
	return x509.NewCertPool().AppendCertsFromPEM(b)
}

// ociFingerprint is the fingerprint OCI gives an API key (MD5 of the public key's DER, hex pairs with colons) of the
// unencrypted PEM RSA private key in f, or "" if f isn't one.
func ociFingerprint(f string) string {
	if !regularFile(f) {
		return ""
	}
	b, _ := os.ReadFile(f)
	blk, _ := pem.Decode(b)
	if blk == nil {
		return ""
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if err != nil || !ok {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(fmt.Sprintf("% x", md5.Sum(der)), " ", ":") // #nosec G401 G501 -- OCI's key id, not a security hash
}

// ParseClouds reads the cloud credentials (worker): a provider with none set is off (absent from the map); a
// half-set provider is an error, so a typo never silently turns cloud scanning off.
func ParseClouds(getenv func(string) string) (map[string]*CloudAccount, error) {
	out := map[string]*CloudAccount{}
	id, secret, token, role, endpoint := getenv("BERITE_AWS_ACCESS_KEY_ID"), getenv("BERITE_AWS_SECRET_ACCESS_KEY"),
		getenv("BERITE_AWS_SESSION_TOKEN"), getenv("BERITE_AWS_ROLE_ARN"), getenv("BERITE_AWS_ENDPOINT_URL")
	switch {
	case (id == "") != (secret == ""):
		return nil, errors.New("BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY: set both or neither")
	case id == "" && (token != "" || role != "" || endpoint != ""):
		// The sandbox has no other credentials (no instance metadata, no web identity token): a role needs keys to assume it.
		return nil, errors.New("BERITE_AWS_SESSION_TOKEN, BERITE_AWS_ROLE_ARN and BERITE_AWS_ENDPOINT_URL need BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY")
	case role != "" && !roleARN.MatchString(role):
		return nil, errors.New("BERITE_AWS_ROLE_ARN: want arn:aws:iam::<12-digit account>:role/<name>")
	case id != "":
		a := &CloudAccount{Env: []string{"AWS_ACCESS_KEY_ID=" + id, "AWS_SECRET_ACCESS_KEY=" + secret},
			Args: append([]string{"--excluded-check"}, cloudExcluded["aws"]...), Hosts: []string{"*.amazonaws.com"}}
		if token != "" {
			a.Env = append(a.Env, "AWS_SESSION_TOKEN="+token)
		}
		if role != "" {
			a.Args = append(a.Args, "--role", role)
		}
		if endpoint != "" {
			h := endpointHost(endpoint, "http", "https")
			if h == "" {
				return nil, errors.New("BERITE_AWS_ENDPOINT_URL: want http(s)://<host>[:port] of an AWS-compatible API")
			}
			a.Env, a.Hosts, a.Direct = append(a.Env, "AWS_ENDPOINT_URL="+strings.TrimSuffix(endpoint, "/")), []string{h}, true
		}
		out["aws"] = a
	}
	tenant, client, csecret := getenv("BERITE_AZURE_TENANT_ID"), getenv("BERITE_AZURE_CLIENT_ID"), getenv("BERITE_AZURE_CLIENT_SECRET")
	azEndpoint, azCA := getenv("BERITE_AZURE_ENDPOINT_URL"), getenv("BERITE_AZURE_CA_FILE")
	switch n := len(slices.DeleteFunc([]string{tenant, client, csecret}, func(v string) bool { return v == "" })); {
	case n > 0 && n < 3:
		return nil, errors.New("BERITE_AZURE_TENANT_ID, BERITE_AZURE_CLIENT_ID, BERITE_AZURE_CLIENT_SECRET: set all three or none")
	case n == 0 && azEndpoint != "":
		return nil, errors.New("BERITE_AZURE_ENDPOINT_URL needs BERITE_AZURE_TENANT_ID, BERITE_AZURE_CLIENT_ID and BERITE_AZURE_CLIENT_SECRET")
	case azCA != "" && azEndpoint == "":
		// the CA is trusted only for an emulator, never next to the real cloud's public CAs
		return nil, errors.New("BERITE_AZURE_CA_FILE needs BERITE_AZURE_ENDPOINT_URL")
	case n == 3:
		a := &CloudAccount{Env: []string{"AZURE_TENANT_ID=" + tenant, "AZURE_CLIENT_ID=" + client, "AZURE_CLIENT_SECRET=" + csecret},
			Args: append([]string{"--sp-env-auth", "--excluded-check"}, cloudExcluded["azure"]...), Hosts: []string{"login.microsoftonline.com", "management.azure.com", "graph.microsoft.com",
				"api.loganalytics.io", "*.vault.azure.net"}} // = cloud-proxy's azure allow-list (TestOutboundProxies)
		if azEndpoint != "" {
			// https only: the Azure SDKs send a token over TLS only
			h := endpointHost(azEndpoint, "https")
			if h == "" {
				return nil, errors.New("BERITE_AZURE_ENDPOINT_URL: want https://<host>[:port] of an Azure-compatible API")
			}
			// one host for the token, ARM, Graph and Logs (the patched Prowler, deploy/prowler/Dockerfile)
			e := strings.TrimSuffix(azEndpoint, "/")
			a.Env, a.Hosts, a.Direct = append(a.Env, "BERITE_AZURE_ENDPOINT_URL="+e, "AZURE_AUTHORITY_HOST="+e), []string{h}, true
		}
		if azCA != "" {
			if !pemCA(azCA) {
				return nil, errors.New("BERITE_AZURE_CA_FILE: want the absolute path of a PEM CA file the worker can read")
			}
			// replaces the public CA bundle for this run (requests + httpx): only the emulator's certificate verifies
			a.Env = append(a.Env, "REQUESTS_CA_BUNDLE=/creds/azure-ca.pem", "SSL_CERT_FILE=/creds/azure-ca.pem")
			a.Mounts = []docker.Mount{{Type: "bind", Source: azCA, Target: "/creds/azure-ca.pem", ReadOnly: true}}
		}
		out["azure"] = a
	}
	f, gcpEndpoint := getenv("BERITE_GCP_CREDENTIALS_FILE"), getenv("BERITE_GCP_ENDPOINT_URL")
	if f == "" && gcpEndpoint != "" {
		return nil, errors.New("BERITE_GCP_ENDPOINT_URL needs BERITE_GCP_CREDENTIALS_FILE")
	}
	if f != "" {
		if !regularFile(f) {
			return nil, errors.New("BERITE_GCP_CREDENTIALS_FILE: want the absolute path of a service account key file (JSON) the worker can read")
		}
		// exact keys, as google-auth reads them (a map, so "Type" can't stand in for "type"); never logged
		var key map[string]any
		if b, err := os.ReadFile(f); err != nil || json.Unmarshal(b, &key) != nil || key["type"] != "service_account" {
			return nil, errors.New(`BERITE_GCP_CREDENTIALS_FILE: want a service account key file (JSON, "type": "service_account") the worker can read`)
		}
		a := &CloudAccount{Args: append([]string{"--credentials-file", "/creds/gcp.json", "--excluded-check"}, cloudExcluded["gcp"]...),
			Mounts: []docker.Mount{{Type: "bind", Source: f, Target: "/creds/gcp.json", ReadOnly: true}}, Hosts: []string{"*.googleapis.com"}}
		// token_uri gets the signed token request, and --credentials-file skips Prowler's own check of it: only
		// Google's token endpoints, or the emulator's with an endpoint setting
		uri, _ := key["token_uri"].(string)
		ok := uri == "https://oauth2.googleapis.com/token" || uri == "https://accounts.google.com/o/oauth2/token"
		if gcpEndpoint != "" {
			h := endpointHost(gcpEndpoint, "http", "https")
			if h == "" {
				return nil, errors.New("BERITE_GCP_ENDPOINT_URL: want http(s)://<host>[:port] of a GCP-compatible API")
			}
			e := strings.TrimSuffix(gcpEndpoint, "/")
			a.Env, a.Hosts, a.Direct, ok = []string{"BERITE_GCP_ENDPOINT_URL=" + e}, []string{h}, true, strings.HasPrefix(uri, e+"/")
		}
		if !ok {
			return nil, errors.New("BERITE_GCP_CREDENTIALS_FILE: the key's token_uri must be https://oauth2.googleapis.com/token, or <BERITE_GCP_ENDPOINT_URL>/token with that setting")
		}
		out["gcp"] = a
	}
	tenancy, user, keyFile, region := getenv("BERITE_OCI_TENANCY_ID"), getenv("BERITE_OCI_USER_ID"), getenv("BERITE_OCI_KEY_FILE"), getenv("BERITE_OCI_REGION")
	ociEndpoint, ociCA := getenv("BERITE_OCI_ENDPOINT_URL"), getenv("BERITE_OCI_CA_FILE")
	switch n := len(slices.DeleteFunc([]string{tenancy, user, keyFile, region}, func(v string) bool { return v == "" })); {
	case n > 0 && n < 4:
		return nil, errors.New("BERITE_OCI_TENANCY_ID, BERITE_OCI_USER_ID, BERITE_OCI_KEY_FILE, BERITE_OCI_REGION: set all four or none")
	case n == 0 && ociEndpoint != "":
		return nil, errors.New("BERITE_OCI_ENDPOINT_URL needs " + cloudVars["oci"])
	case ociCA != "" && ociEndpoint == "":
		return nil, errors.New("BERITE_OCI_CA_FILE needs BERITE_OCI_ENDPOINT_URL")
	case n == 4:
		fp := ociFingerprint(keyFile) // never logged: the key's id, derived so it can't disagree with the key
		switch {
		case !strings.HasPrefix(tenancy, "ocid1.tenancy.") || !ocid.MatchString(tenancy):
			return nil, errors.New("BERITE_OCI_TENANCY_ID: want the tenancy's OCID (ocid1.tenancy.<realm>..<id>)")
		case !strings.HasPrefix(user, "ocid1.user.") || !ocid.MatchString(user):
			return nil, errors.New("BERITE_OCI_USER_ID: want the API key user's OCID (ocid1.user.<realm>..<id>)")
		case !ociRegion.MatchString(region):
			return nil, errors.New("BERITE_OCI_REGION: want the tenancy's home region, e.g. us-ashburn-1")
		case fp == "":
			return nil, errors.New("BERITE_OCI_KEY_FILE: want the absolute path of the API key's unencrypted PEM RSA private key, readable by the worker")
		}
		// group bits stay allowed: the sandbox user may read the key through SCAN_GID
		if fi, err := os.Stat(keyFile); err == nil && fi.Mode().Perm()&0o007 != 0 {
			return nil, errors.New("BERITE_OCI_KEY_FILE: the key is readable by other users (chmod 0400)")
		}
		// --log-level WARNING (the last one counts): Prowler logs a compartment it could not list only as a warning
		a := &CloudAccount{Args: []string{"--oci-config-file", "/out/oci.config", "--log-level", "WARNING"},
			Mounts:  []docker.Mount{{Type: "bind", Source: keyFile, Target: "/creds/oci.pem", ReadOnly: true}},
			Hosts:   []string{"*.oraclecloud.com"}, // = cloud-proxy's oci allow-list (TestOutboundProxies)
			Account: tenancy, ConfigFile: "oci.config",
			Config: fmt.Sprintf("[DEFAULT]\nuser=%s\nfingerprint=%s\nkey_file=/creds/oci.pem\ntenancy=%s\nregion=%s\n", user, fp, tenancy, region)}
		if ociEndpoint != "" {
			// https only, like Azure: the signed requests never go over plain HTTP
			h := endpointHost(ociEndpoint, "https")
			if h == "" {
				return nil, errors.New("BERITE_OCI_ENDPOINT_URL: want https://<host>[:port] of an OCI-compatible API")
			}
			// one host for every service (the patched oci SDK, deploy/prowler/Dockerfile)
			a.Env, a.Hosts, a.Direct = []string{"BERITE_OCI_ENDPOINT_URL=" + strings.TrimSuffix(ociEndpoint, "/")}, []string{h}, true
		}
		if ociCA != "" {
			if !pemCA(ociCA) {
				return nil, errors.New("BERITE_OCI_CA_FILE: want the absolute path of a PEM CA file the worker can read")
			}
			a.Env = append(a.Env, "REQUESTS_CA_BUNDLE=/creds/oci-ca.pem", "SSL_CERT_FILE=/creds/oci-ca.pem")
			a.Mounts = append(a.Mounts, docker.Mount{Type: "bind", Source: ociCA, Target: "/creds/oci-ca.pem", ReadOnly: true})
		}
		out["oci"] = a
	}
	kube, err := parseKube(getenv)
	if err != nil {
		return nil, err
	} else if kube != nil {
		out[k8s] = kube
	}
	return out, nil
}

// ReportClouds records at worker start which providers are configured and the hosts their scans reach (the api reads it
// for POST /v1/scans and GET /v1/outbound; it never sees the credentials).
func (s *Service) ReportClouds(ctx context.Context) error {
	for _, p := range cloudNames {
		hosts := []string{}
		if c := s.Clouds[p]; c != nil {
			hosts = c.Hosts
		}
		if _, err := s.Pool.Exec(ctx, `INSERT INTO cloud_provider (name, configured, hosts) VALUES ($1, $2, $3)
			ON CONFLICT (name) DO UPDATE SET configured = EXCLUDED.configured, hosts = EXCLUDED.hosts, updated_at = now()`,
			p, s.Clouds[p] != nil, hosts); err != nil {
			return err
		}
	}
	return nil
}

// createCloud handles POST /v1/scans {"cloud": "aws" | "azure" | "gcp" | "oci" | "kubernetes"}: 400 unless the worker reported that
// provider configured. The provider is the scan's path and its findings' asset.
func (s *Service) createCloud(w http.ResponseWriter, r *http.Request, provider string, other bool) {
	if other {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "give either path, target, repo_id, image or cloud"})
		return
	}
	if !slices.Contains(cloudNames, provider) {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "cloud must be aws, azure, gcp, oci or kubernetes"})
		return
	}
	var on bool
	err := s.Pool.QueryRow(r.Context(), "SELECT configured FROM cloud_provider WHERE name = $1", provider).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !on {
		web.JSON(w, http.StatusBadRequest, map[string]string{"error": "cloud scanning not configured: set " + cloudVars[provider] + " for the worker"})
		return
	}
	var id int64
	var status string
	wait := -1.0 // seconds until the minimum interval has passed; < 0 = may start now
	if err == nil {
		err = auth.Change(r.Context(), s.Pool, func(tx pgx.Tx) (auth.Line, error) {
			// One queued or running scan per provider (the worker has one account per provider), and none within
			// CloudMinInterval of the last finished one, so a token can't sweep the account back to back (a cluster
			// scan is a few list calls and what you run after each fix, so it has no such pause). Concurrent
			// requests take turns (47 = this lock's key space).
			pause := s.CloudMinInterval
			if provider == k8s {
				pause = 0
			}
			if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(47, hashtext($1))`, provider); err != nil {
				return auth.Line{}, err
			}
			err := tx.QueryRow(r.Context(), `SELECT id, status FROM scan WHERE cloud = $1 AND status IN ('queued', 'running') ORDER BY id LIMIT 1`,
				provider).Scan(&id, &status)
			if !errors.Is(err, pgx.ErrNoRows) {
				return auth.Line{}, err
			}
			if err := tx.QueryRow(r.Context(), `SELECT coalesce(extract(epoch FROM max(finished_at) + $2::float8 * interval '1 second' - now()), -1)
				-- a run that reached the account counts, even if it did not finish
				FROM scan WHERE cloud = $1 AND (status = 'done' OR status IN ('canceled', 'failed') AND started_at IS NOT NULL)`,
				provider, pause.Seconds()).Scan(&wait); err != nil || wait > 0 {
				return auth.Line{}, err
			}
			status = "queued"
			id, err = s.enqueue(r.Context(), tx, provider, cloudScanner(provider).name, false, nil, nil, nil, nil, nil, &provider, "")
			return s.startLine(provider, "", id), err
		})
	}
	if err != nil {
		slog.Error("create cloud scan", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if wait > 0 {
		article := "an" // AWS, Azure, OCI
		if provider == "gcp" {
			article = "a"
		}
		w.Header().Set("Retry-After", strconv.Itoa(int(wait)+1))
		web.JSON(w, http.StatusTooManyRequests, map[string]string{"error": fmt.Sprintf("%s %s scan finished less than %s ago (BERITE_CLOUD_MIN_INTERVAL): try again in %ds",
			article, cloudEco[provider], s.CloudMinInterval, int(wait)+1)})
		return
	}
	w.Header().Set("Location", "/v1/scans/"+strconv.FormatInt(id, 10))
	web.JSON(w, http.StatusAccepted, map[string]any{"id": id, "status": status})
}

// cloudReport is one Prowler FAIL result.
type cloudReport struct {
	check, title, severity, status, account, region, service, resource, remediation string
	refs                                                                            []string
	compliance                                                                      string // JSON {"framework": ["id", …]}; "" = none
}

// cloudCounts are a scan's Prowler results by outcome (scan.cloud_results). MANUAL results (checks Prowler can't
// decide, e.g. "security contact registered") are only counted, like PASS; so is a PASS of a check or service that
// errored in the same scan, under Manual; muted ones (Prowler's default mutelist: Control Tower resources) too.
type cloudCounts struct {
	Pass   int `json:"pass"`
	Fail   int `json:"fail"`
	Manual int `json:"manual"`
	Muted  int `json:"muted"`
}

// jsonCaps fails a JSON stream as soon as one string runs over maxJSONString bytes or one value at depth base (an
// element or member of the array or object open at that depth; base 0: each top-level value) over maxJSONValue, so
// json.Decoder never buffers a hostile value whole. The error is an *overCap (in a scanner_failed
// classErr: Prowler fails on it, SAST and govulncheck make it a gap).
type jsonCaps struct {
	r                      io.Reader
	base, depth, str, elem int
	inStr, esc             bool
}

func (j *jsonCaps) Read(p []byte) (int, error) {
	n, err := j.r.Read(p[:min(len(p), 64<<10)]) // small reads: the check runs before the decoder's buffer grows much past a cap
	for _, c := range p[:n] {
		if j.depth >= j.base {
			j.elem++
		}
		switch {
		case j.inStr:
			j.str++
			switch {
			case j.esc:
				j.esc = false
			case c == '\\':
				j.esc = true
			case c == '"':
				j.inStr, j.str = false, 0
			}
		case c == '"':
			j.inStr = true
		case c == '{' || c == '[':
			j.depth++
		case c == '}' || c == ']':
			if j.depth--; j.depth <= j.base {
				j.elem = 0
			}
		case c == ',' && j.depth == j.base:
			j.elem = 0
		}
		if j.str > maxJSONString {
			return 0, &classErr{"scanner_failed", &overCap{fmt.Sprintf("report had a string over %d MB", maxJSONString>>20)}}
		}
		if j.elem > maxJSONValue {
			return 0, &classErr{"scanner_failed", &overCap{fmt.Sprintf("report had a value over %d MB", maxJSONValue>>20)}}
		}
	}
	return n, err
}

// parseProwler streams Prowler's JSON-OCSF array: FAIL results go to add, every result (its check, region, account
// and resource, not yet made inert) to seen, so the scan knows which checks ran where and on what. A PASS whose check
// or service is in notRun (it errored in this scan) counts as Manual: it may rest on a call that failed, which Prowler
// reads as an empty list.
func parseProwler(r io.Reader, add func(cloudReport) error, seen func(cloudReport), notRun map[string]bool) (n cloudCounts, err error) {
	dec := json.NewDecoder(&jsonCaps{r: r, base: 1})
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return n, fmt.Errorf("prowler output: want a JSON array (%v)", err)
	}
	for i := 0; dec.More(); i++ {
		if i >= maxProwlerResults {
			return n, &classErr{"scanner_failed", fmt.Errorf("prowler: over %d results", maxProwlerResults)}
		}
		var o struct {
			StatusCode string `json:"status_code"`
			Status     string
			Severity   string
			Detail     string `json:"status_detail"`
			Metadata   struct {
				EventCode string `json:"event_code"`
			}
			FindingInfo struct{ Title string } `json:"finding_info"`
			Resources   []struct {
				UID, Region string
				Group       struct{ Name string }
			}
			Cloud struct {
				Account struct{ UID string }
				Region  string
			}
			Remediation struct {
				Desc       string
				References []string
			}
			Unmapped struct {
				AdditionalURLs []string            `json:"additional_urls"`
				Compliance     map[string][]string `json:"compliance"`
			}
		}
		if err := dec.Decode(&o); err != nil {
			return n, fmt.Errorf("prowler output: %w", err)
		}
		rep := cloudReport{check: o.Metadata.EventCode, title: o.FindingInfo.Title, status: o.Detail, account: o.Cloud.Account.UID,
			region: o.Cloud.Region, remediation: o.Remediation.Desc, severity: wordSeverity(o.Severity)}
		if strings.EqualFold(o.Severity, "informational") {
			rep.severity = "info"
		}
		if len(o.Resources) > 0 {
			rep.resource, rep.service, rep.region = o.Resources[0].UID, o.Resources[0].Group.Name, cmp.Or(o.Resources[0].Region, rep.region)
		}
		if rep.service == "" {
			rep.service, _, _ = strings.Cut(rep.check, "_") // check ids are <service>_<what>
		}
		seen(rep)
		switch {
		case o.Status == "Suppressed":
			n.Muted++
			continue
		case o.StatusCode == "MANUAL" || o.StatusCode == "PASS" && (notRun[rep.check] || notRun[rep.service]):
			n.Manual++
			continue
		case o.StatusCode == "PASS":
			n.Pass++
			continue
		case o.StatusCode != "FAIL":
			continue
		}
		n.Fail++
		if rep.check == "" || rep.account == "" {
			return n, fmt.Errorf("prowler output: a FAIL result without check id or account")
		}
		for _, u := range slices.Concat(o.Remediation.References, o.Unmapped.AdditionalURLs) {
			if (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && !slices.Contains(rep.refs, u) && len(rep.refs) < 10 && len(u) <= 2000 {
				rep.refs = append(rep.refs, u)
			}
		}
		if len(o.Unmapped.Compliance) > 0 {
			for k, v := range o.Unmapped.Compliance { // a few dozen frameworks per check today; keep a hostile report small
				if len(o.Unmapped.Compliance) > 100 || len(k) > 100 {
					delete(o.Unmapped.Compliance, k)
				} else if len(v) > 50 {
					o.Unmapped.Compliance[k] = v[:50]
				}
			}
			b, _ := json.Marshal(o.Unmapped.Compliance)
			rep.compliance = string(b)
		}
		for _, p := range []*string{&rep.title, &rep.status, &rep.remediation, &rep.resource, &rep.region, &rep.service, &rep.account, &rep.check} {
			// Inert: no bidi or control characters (a spoofed name in the app, SARIF or a terminal)
			*p = cut(Inert(strings.ToValidUTF8(strings.ReplaceAll(*p, "\x00", ""), ""), 4000), 4000)
		}
		if err := add(rep); err != nil {
			return n, err
		}
	}
	// More() is false at "}" too, so "[}", "[…]]" and "[…]x" end here: only "]" then EOF is a whole report.
	if t, err := dec.Token(); err != nil || t != json.Delim(']') {
		return n, fmt.Errorf("prowler output: want the array's closing ] (%v)", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return n, fmt.Errorf("prowler output: data after the array (%v)", err)
	}
	return n, nil
}

// cut shortens s to at most n runes. It copies only what it keeps: s can be megabytes.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i, end := 0, 0
	for at := range s {
		switch i {
		case n - 1:
			end = at
		case n:
			return s[:end] + "…"
		}
		i++
	}
	return s
}

// Reasons of a check:"cloud" coverage gap: a service's checks could not read (all of) its data, so their results there
// are incomplete; Prowler logs it and moves on, which would otherwise look like a pass.
const (
	cloudDenied      = "access denied: the scanner's credentials may not read this (grant the read-only policies in the docs, \"Cloud accounts\")"
	cloudUnsupported = "the cloud API does not support a call these checks need (not offered in that region or partition, or not emulated)"
	cloudUnreachable = "the service's API endpoint could not be reached (network, proxy allow-list or a region that is not enabled)"
	cloudCheckFailed = "the check itself failed in Prowler, so it reported nothing"
	cloudUnreadable  = "the service's answer could not be read by Prowler"
	cloudDropped     = "Prowler dropped a result of this check it could not read, so its earlier findings stay open"
	cloudBlind       = "Prowler's error log could not be read in full, so any check here may have failed unseen: its earlier findings stay open"
	cloudDisabled    = "the service's API is disabled in the project, so its checks skipped it: its earlier findings stay open"
)

// logGCPAPI is GCP's "API disabled" error (lib/service/service.py); m[1] is the API (cloudkms, storage, …).
var logGCPAPI = regexp.MustCompile(`^([a-z0-9]+) API has not been used in project `)

// gcpAPIServices are the Prowler services (check id prefixes) whose checks skip a project where that API is
// disabled, where they differ from the API's own name; the first one gets the gap.
// shortcut: read off Prowler 5.55.0's services/*/…_service.py and its client users; re-check on a Prowler bump.
var gcpAPIServices = map[string][]string{
	"cloudkms": {"kms"}, "storage": {"cloudstorage"}, "sqladmin": {"cloudsql"}, "container": {"gke"}, "notebooks": {"vertexai"},
	"cloudfunctions": {"cloudfunction"}, "accessapproval": {"iam"}, "essentialcontacts": {"iam"},
	"serviceusage":         {"serviceusage", "apikeys", "artifacts", "gcr", "gemini", "iam"},
	"cloudresourcemanager": {"cloudresourcemanager", "iam", "cloudstorage", "accesscontextmanager"},
}

var cloudEco = map[string]string{"aws": "AWS", "azure": "Azure", "gcp": "GCP", "oci": "OCI", k8s: "Kubernetes"}

// pyStr is a value as Python's repr writes a str or None: '…' or "…" with backslash escapes.
const pyStr = `(?:None|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")`

var (
	logRegion  = regexp.MustCompile(`^([a-z]{2}(?:-[a-z]+)+-[0-9]+|global|[a-z]+[0-9]*) -- `)
	awsRegion  = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[0-9]+$`)
	logCall    = regexp.MustCompile(`\(([A-Za-z0-9.]*)\) when calling the ([A-Za-z0-9]+) operation`)
	logClass   = regexp.MustCompile(`([A-Za-z]+(?:Error|Exception|Denied))(?:\[[0-9]+\]|:)`)
	logCheckID = regexp.MustCompile(`^([a-z0-9]+(?:_[a-z0-9]+)+) -- `)
	// module finding (prowler/lib/outputs/finding.py): "Check <id> has no resource_uid." or a ValidationError quoting
	// CheckMetadata(…, CheckID='<id>', …) first, before any resource field.
	logDropped = regexp.MustCompile(`^Check ([a-z0-9]+(?:_[a-z0-9]+)+) has no |CheckID='([a-z0-9]+(?:_[a-z0-9]+)+)'`)
	// the oci SDK's ServiceError (status, code, operation) and the head of an OCI service thread's error. The server's
	// request id and message come between code and operation: each is read whole as a Python string literal, so text
	// inside them can't pose as the operation.
	logOCIError = regexp.MustCompile(`ServiceError\[[0-9]+\]: \{'target_service': '[a-z_]*', 'status': (-?[0-9]+), 'code': '([A-Za-z]*)'` +
		`(?:, 'opc-request-id': ` + pyStr + `, 'message': ` + pyStr + `, 'operation_name': '([a-z_]+)')?`)
	logOCIThread = regexp.MustCompile(`^([A-Z_]+) - Error in `)
)

// cloudLog is what Prowler's ERROR log says went wrong: the coverage gaps (one per service and reason), and the
// checks and services that errored (their open findings stay open where they reported nothing). dropped: checks with
// a result Prowler dropped, so every open finding of theirs stays open, also where they ran. blind != "" (why): the
// log could not be read in full, so any check may have failed unseen: every open finding stays open. erred: {check
// or service, scope} of each error; scope "" = everywhere, else the AWS region or the GCP project / Azure subscription.
type cloudLog struct {
	gaps                      []coverageGap
	checks, services, dropped []string
	blind                     string
	erred                     map[[2]string]bool
}

// logRecord is the head of one record of Prowler's log file: the fields before the message never hold a quote
// (asctime, file:line, level name, Python module name).
var logRecord = regexp.MustCompile(`^\{"timestamp": "[^"]*", "filename": "[^"]*", "level": "([A-Z]+)", "module": "([A-Za-z0-9_]*)", "message": "`)

// parseProwlerLog reads Prowler's --log-file. That is a printf template, not JSON (prowler/lib/logger.py:20): a message
// with `"` or a newline goes in raw (e.g. every GCP HttpError), so it is read as records, not lines: a line starting
// `{"timestamp": "` opens one, its head gives level and module, the message runs to the record's closing `"}`. Text
// outside a record, a head that doesn't parse, a record not closed, an error without its check id, a line over
// maxProwlerLogLine, a log over maxProwlerLog or a read error make the log blind. Only the error class, the API
// operation, its error code and the region make it into a gap: never the free-text message, which can quote
// resource names and request details.
func parseProwlerLog(r io.Reader, provider string) (out cloudLog) {
	eco := cloudEco[provider]
	byKey := map[[2]string]*coverageGap{}
	var order [][2]string
	out.erred = map[[2]string]bool{}
	// add counts one error against the check (or, without one, the whole service) and its gap
	add := func(service, check, scope, reason, example string) {
		out.erred[[2]string{cmp.Or(check, service), scope}] = true
		if check != "" && !slices.Contains(out.checks, check) {
			out.checks = append(out.checks, check)
		} else if check == "" && !slices.Contains(out.services, service) {
			out.services = append(out.services, service)
		}
		k := [2]string{service, reason}
		g := byKey[k]
		if g == nil {
			g = &coverageGap{Check: "cloud", Service: service, Ecosystem: eco, Examples: []string{}, Reason: reason}
			byKey[k] = g
			order = append(order, k)
		}
		g.Count++
		if example != "" && len(g.Examples) < 5 && !slices.Contains(g.Examples, example) {
			g.Examples = append(g.Examples, cut(example, 200))
		}
	}
	record := func(level, module, msg string) {
		if provider == "oci" && module == "oraclecloud_provider" && level != "INFO" && level != "DEBUG" {
			// a region, compartment or service client Prowler could not set up: it audits the rest as if that were all
			out.blind = "Prowler could not set up every region, compartment or service client"
			return
		}
		if level != "ERROR" && level != "CRITICAL" {
			return
		}
		if strings.Contains(msg, "Shodan API Key") { // the *_shodan checks are excluded (cloudExcluded); older images may still log it
			return
		}
		service, check, scope := strings.TrimSuffix(module, "_service"), "", ""
		reason, example := cloudUnreadable, ""
		if module == "check" {
			m := logCheckID.FindStringSubmatch(msg)
			if m == nil {
				out.blind = "a check error without its check id"
				return
			}
			check, msg, reason = m[1], msg[len(m[0]):], cloudCheckFailed
			service, _, _ = strings.Cut(check, "_")
			example = check
		} else if module == "finding" {
			// Prowler dropped a result it could not turn into a Finding: that resource's open finding of the
			// check must stay open even where the check ran. The free text is not read further.
			m := logDropped.FindStringSubmatch(msg)
			if m == nil {
				out.blind = "a dropped result without its check id"
				return
			}
			check, msg, reason = m[1]+m[2], "", cloudDropped
			service, _, _ = strings.Cut(check, "_")
			example = check
			if !slices.Contains(out.dropped, check) {
				out.dropped = append(out.dropped, check)
			}
		} else if module == "service" && provider == "gcp" {
			// lib/service/service.py: a service's checks skip every project where its API is disabled or its state
			// unknown; only the disabled message names the API, so any other error here may hide any service.
			m := logGCPAPI.FindStringSubmatch(msg)
			if m == nil {
				out.blind = "a GCP API check error without the API's name"
				return
			}
			svcs := gcpAPIServices[m[1]]
			if svcs == nil {
				svcs = []string{m[1]}
			}
			// one gap per record; the other services that need this API keep their findings open too
			add(svcs[0], "", "", cloudDisabled, m[1]+" API disabled")
			for _, svc := range svcs[1:] {
				out.erred[[2]string{svc, ""}] = true
				if !slices.Contains(out.services, svc) {
					out.services = append(out.services, svc)
				}
			}
			return
		} else if module == "service" && provider == "oci" {
			// lib/service/service.py: a thread of one service (a region or compartment) failed; only its name says which
			m := logOCIThread.FindStringSubmatch(msg)
			if m == nil {
				out.blind = "an OCI service error without the service's name"
				return
			}
			service, msg = strings.ToLower(m[1]), msg[len(m[0]):]
		} else {
			if !strings.HasSuffix(module, "_service") && !strings.HasSuffix(module, "_provider") && logCheckID.MatchString(module+" -- ") {
				// a check's own module (services/<svc>/<check>/<check>.py) logs what broke inside it: that check failed
				check, reason = module, cloudCheckFailed
				service, _, _ = strings.Cut(check, "_")
			}
			// The prefix scopes the error: AWS logs the call's region (S3's per-bucket calls use the bucket's own
			// region; a denied one logs no prefix), GCP the project, Azure "Subscription ID: <id>". Else: everywhere.
			if head, _, ok := strings.Cut(msg, " -- "); ok {
				switch id, sub := strings.CutPrefix(head, "Subscription ID: "); {
				case provider == "aws" && awsRegion.MatchString(head), provider == "gcp":
					scope = head
				case provider == "azure" && sub:
					scope = id
				}
			}
			if m := logRegion.FindStringSubmatch(msg); m != nil {
				example, msg = m[1]+": ", msg[len(m[0]):]
			}
		}
		if m := logCall.FindStringSubmatch(msg); m != nil {
			example += m[2] + " (" + cmp.Or(m[1], "error") + ")"
			switch code := strings.ToLower(m[1]); {
			case strings.Contains(code, "denied") || strings.Contains(code, "unauthorized") || strings.Contains(code, "forbidden") ||
				strings.Contains(code, "authorization") || code == "unrecognizedclientexception" || code == "invalidclienttokenid":
				reason = cloudDenied
			case strings.Contains(code, "unsupported") || strings.Contains(code, "unknownoperation") || strings.Contains(code, "invalidaction") ||
				strings.Contains(msg, "not supported") || strings.Contains(msg, "is not supported"):
				reason = cloudUnsupported
			}
		} else if m := logOCIError.FindStringSubmatch(msg); m != nil {
			example += cmp.Or(m[3], "error") + " (" + m[2] + ")"
			switch {
			// OCI answers a call the policy doesn't allow with 404 NotAuthorizedOrNotFound
			case strings.Contains(m[2], "NotAuthorized") || m[2] == "NotAuthenticated" || m[1] == "401" || m[1] == "403":
				reason = cloudDenied
			case m[1] == "404" || m[1] == "405" || m[1] == "501":
				reason = cloudUnsupported
			}
		} else if m := logClass.FindStringSubmatch(msg); m != nil {
			if !strings.HasSuffix(example, ": ") && example != "" {
				example += ": "
			}
			example += m[1]
			switch {
			case strings.Contains(m[1], "EndpointConnection") || strings.Contains(m[1], "Timeout") || strings.Contains(m[1], "ConnectionClosed") ||
				strings.Contains(m[1], "ProxyConnection") || m[1] == "ConnectError" || m[1] == "ServiceRequestError" || // httpx, azure-core
				m[1] == "RequestException": // the oci SDK: no answer at all
				reason = cloudUnreachable
			case strings.Contains(m[1], "Denied") || strings.Contains(m[1], "Authorization") || strings.Contains(m[1], "Forbidden") ||
				strings.Contains(msg, m[1]+"[") && (strings.Contains(msg, "<HttpError 403 ") || strings.Contains(msg, "(AuthorizationFailed)")):
				reason = cloudDenied // GCP 403 (missing role or API disabled), Azure AuthorizationFailed; prefix = project / subscription
			}
		}
		if service == "" || len(service) > 64 {
			service = "prowler"
		}
		add(service, check, scope, reason, strings.TrimSuffix(example, ": "))
	}

	lr := &io.LimitedReader{R: r, N: maxProwlerLog + 1}
	br := bufio.NewReaderSize(lr, maxProwlerLogLine)
	var level, module, last string
	var msg strings.Builder
	open := false
	end := func() {
		if !open {
			return
		}
		if open = false; !strings.HasSuffix(last, `"}`) {
			out.blind = "a log record that does not end"
			return
		}
		record(level, module, strings.TrimSuffix(msg.String(), `"}`))
	}
	for {
		b, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			out.blind = fmt.Sprintf("a log line over %d bytes", maxProwlerLogLine)
			break
		}
		if len(b) == 0 && err == io.EOF { // after the last newline
			break
		}
		line := strings.TrimSuffix(string(b), "\n")
		if strings.HasPrefix(line, `{"timestamp": "`) {
			end()
			m := logRecord.FindStringSubmatch(line)
			if m == nil {
				out.blind = "a log record that does not parse"
				continue
			}
			open, level, module = true, m[1], m[2]
			msg.Reset()
			line = line[len(m[0]):]
		} else if !open && line != "" {
			out.blind = "log text outside a record"
		} else if open && msg.Len() < maxProwlerLogMsg {
			msg.WriteByte('\n')
		}
		if open {
			last = line
			if msg.Len() < maxProwlerLogMsg {
				msg.WriteString(line)
			}
		}
		if err == io.EOF {
			break
		} else if err != nil {
			out.blind = "the log could not be read"
			break
		}
	}
	end()
	if lr.N <= 0 {
		out.blind = fmt.Sprintf("a log over %d bytes", maxProwlerLog)
	}
	// without Cloud Guard's configuration Prowler drops this check's reporting-region filter, so it can PASS on the error
	if provider == "oci" && slices.Contains(out.services, "cloudguard") && !slices.Contains(out.checks, "events_rule_cloudguard_problems") {
		out.checks = append(out.checks, "events_rule_cloudguard_problems")
	}
	for _, k := range order {
		out.gaps = append(out.gaps, *byKey[k])
	}
	return out
}

// cloudAuth marks Prowler's own start-up failures that mean the credentials don't work (it exits before any check).
var cloudAuth = regexp.MustCompile(`InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|UnrecognizedClientException|NoCredentials|` +
	`AccessDenied|AuthorizationFailed|ClientAuthenticationError|invalid_grant|AADSTS[0-9]+|RefreshError|DefaultCredentialsError|` +
	`Failed to load service account credentials|OCIAuthenticationError|OCIInvalidTenancyError|NotAuthenticated`)

// cloudUnreach marks a Prowler run that could not reach the cloud API at all (endpoint down, cloud-proxy missing or
// refusing, no DNS): a network problem, not bad credentials.
var cloudUnreach = regexp.MustCompile(`EndpointConnectionError|ProxyConnectionError|ConnectTimeoutError|Could not connect to the endpoint|` +
	`Failed to resolve|Name or service not known|Temporary failure in name resolution|Tunnel connection failed|Unable to connect to proxy|TransportError|` +
	`ServerNotFoundError|Failed to establish a new connection|ConnectionRefusedError|` + // httplib2 (GCP) without DNS; urllib3 (Azure), refused
	`CERTIFICATE_VERIFY_FAILED|SSLCertVerificationError`) // a wrong or missing BERITE_AZURE_CA_FILE: TLS, not the credentials

// secretsOut replaces every credential value of c in msg (stderr, errors): they must never reach logs or job.last_error.
func secretsOut(msg string, c *CloudAccount) string {
	for _, e := range c.Env {
		if k, v, _ := strings.Cut(e, "="); len(v) >= 4 && !slices.Contains(cloudPublicEnv, k) {
			msg = strings.ReplaceAll(msg, v, "[redacted]")
		}
	}
	return msg
}

// runCloud is the cloud scan of provider: Prowler (a cluster: Kubescape, kubescape.go) in a sandbox on BERITE_CLOUD_NETWORK (internal; the cloud API
// is reached through BERITE_CLOUD_PROXY, open for it while the sandbox runs, or an emulator on that network), its FAIL
// results upserted as cloud findings, its errors as coverage gaps. A finding is fixed when its check ran in its region
// and no longer fails there; where a check reported nothing and it or its service errored, its open findings stay open
// (never a silent pass).
func (s *Service) runCloud(ctx context.Context, scanID int64, provider string) error {
	c := s.Clouds[provider]
	if c == nil {
		return &classErr{"cloud_not_configured", fmt.Errorf("cloud scanning for %s is not configured on this worker (%s)", provider, cloudVars[provider])}
	}
	if internal, err := s.sandbox().Internal(ctx, s.CloudNetwork); err != nil || !internal {
		return &classErr{"cloud_network", fmt.Errorf("BERITE_CLOUD_NETWORK %q must exist and be internal (%v)", s.CloudNetwork, err)}
	}
	blob := filepath.Join(s.BlobDir, "scans", strconv.FormatInt(scanID, 10))
	pr := *cloudScanner(provider)
	out := filepath.Join(blob, pr.name)
	if err := os.MkdirAll(blob, 0o750); err != nil {
		return err
	}
	os.RemoveAll(out) // a retried attempt's leftovers
	if err := os.Mkdir(out, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(out)
	if c.Config != "" { // no secret in it; 0o644 so a root worker's sandbox user can read it
		if err := os.WriteFile(filepath.Join(out, c.ConfigFile), []byte(c.Config), 0o644); err != nil {
			return err
		}
	}
	user := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if os.Getuid() == 0 { // never run the sandbox as root
		user = "65534:65534"
		if err := os.Chown(out, 65534, 65534); err != nil {
			return err
		}
	}
	pids := int64(0) // the usual cap
	if provider != k8s {
		pr.cmd, pids = slices.Concat([]string{cmp.Or(prowlerProvider[provider], provider)}, pr.cmd, c.Args), prowlerPids
	}
	pr.env = slices.Concat(pr.env, c.Env)
	proxy, open := s.CloudProxy, "cloud "+provider
	if provider == k8s {
		open = "host " + hostPort(c.Hosts[0])
	}
	if c.Direct {
		proxy = ""
	}
	if proxy != "" {
		pr.env = append(pr.env, "HTTPS_PROXY="+proxy, "HTTP_PROXY="+proxy, "https_proxy="+proxy, "http_proxy="+proxy)
	}
	spec := docker.Spec{User: user, Network: s.CloudNetwork, Pids: pids, Hosts: hostOf(proxy),
		Mounts: slices.Concat([]docker.Mount{{Type: "bind", Source: out, Target: "/out"}, docker.Tmp}, c.Mounts)}
	if c.Direct {
		spec.Hosts = c.Hosts // an emulator's endpoint (tests)
	}
	steps(ctx).start(pr.title)
	err := func() error {
		closeProxy, err := s.openProxy(ctx, proxy, open)
		if err != nil {
			return err
		}
		defer closeProxy()
		return s.sandboxed(ctx, &pr, spec, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
	}()
	clear(pr.env)
	if err != nil {
		return &classErr{errClass(ctx, err), errors.New(secretsOut(err.Error(), c))}
	}
	steps(ctx).end(pr.title)
	if err := s.saving(ctx, scanID); err != nil {
		return err
	}
	if provider == k8s {
		return s.kubeResults(ctx, scanID, c.Account, out)
	}
	return s.cloudResults(ctx, scanID, provider, out)
}

// cloudFailed classes a failed Prowler run on its raw stderr tail: unreachable before auth, since a refused or
// unresolvable login host is not bad keys.
func cloudFailed(stderr string) string {
	switch {
	case cloudUnreach.MatchString(stderr):
		return "cloud_unreachable"
	case cloudAuth.MatchString(stderr):
		return "cloud_auth"
	}
	return ""
}

// cloudResults turns what Prowler left in out (scans/<id>/prowler: report + log) into findings, gaps, the fixed count
// and the scan's SARIF file next to out.
func (s *Service) cloudResults(ctx context.Context, scanID int64, provider, out string) error {
	// Prowler wrote these as the sandbox user: read them through os.Root so a planted symlink can't point outside.
	root, err := os.OpenRoot(out)
	if err != nil {
		return err
	}
	defer root.Close()
	var lg cloudLog
	if f, err := root.Open("prowler.log"); err != nil { // Prowler creates it at start, so missing = unreadable
		lg.blind = "the log could not be opened"
	} else {
		lg = parseProwlerLog(f, provider)
		f.Close()
	}
	f, err := root.Open("prowler.ocsf.json")
	if err != nil {
		return &classErr{"scanner_failed", fmt.Errorf("prowler wrote no JSON-OCSF report: %w", err)}
	}
	defer f.Close()
	queueUpsert, flush := s.upserter(ctx, scanID, "", provider)
	ran, accounts := map[string]bool{}, []string{}
	want, foreign := "", false
	if c := s.Clouds[provider]; c != nil {
		want = c.Account
	}
	errForeign := &classErr{"scanner_failed", errors.New("prowler: the report names another tenancy than the configured one")}
	notRun := map[string]bool{} // checks and services that errored: their passes are not counted as passed
	for _, x := range slices.Concat(lg.checks, lg.services) {
		notRun[x] = true
	}
	for _, g := range lg.gaps {
		notRun[g.Service] = true
	}
	var got []cloudReport // check, service, region, account and resource of each result of a check in notRun
	gotBytes := 0
	lr := &io.LimitedReader{R: f, N: maxProwlerOutput + 1}
	counts, err := parseProwler(lr, func(r cloudReport) error {
		if foreign { // seen ran first for this result
			return errForeign
		}
		return queueUpsert(up{key: s.fingerprint(key("cloud", provider, r.account, r.region, r.check, r.resource)), kind: "cloud",
			scanner: prowler.name, ruleID: r.check, title: r.title, severity: r.severity, description: r.status, resource: r.resource,
			resolution: r.remediation, refs: r.refs, account: r.account, region: r.region, service: r.service, compliance: r.compliance})
	}, func(r cloudReport) {
		foreign = foreign || want != "" && r.account != want
		ran[r.check+" "+r.region+" "+r.account] = true // per account: one scan covers several subscriptions/projects
		if r.account != "" && !slices.Contains(accounts, r.account) {
			accounts = append(accounts, r.account)
		}
		if notRun[r.check] || notRun[r.service] { // a check that errored: only the resources it reported on may turn fixed
			if gotBytes += len(r.check) + len(r.service) + len(r.region) + len(r.account) + len(r.resource); gotBytes <= maxErroredKeys {
				got = append(got, cloudReport{check: r.check, service: r.service, region: r.region, account: r.account, resource: r.resource})
			}
		}
	}, notRun)
	if lr.N <= 0 {
		return &classErr{"scanner_failed", fmt.Errorf("prowler report over %d bytes", maxProwlerOutput)}
	}
	if err != nil {
		if ce := (*classErr)(nil); !errors.As(err, &ce) {
			err = &classErr{"scanner_failed", err}
		}
		return err
	}
	if foreign {
		return errForeign
	}
	if err := flush(); err != nil {
		return err
	}
	seen := make([]string, 0, len(ran))
	for k := range ran {
		seen = append(seen, k)
	}
	// A result of an errored check counts as read unless the error was in its own scope: a PASS there may rest on the
	// failed call (Prowler reads it as an empty list). A GCP or Azure prefix that is no account of this scan (a region,
	// a zone) scopes nothing, so it covers everywhere.
	for k := range lg.erred {
		if k[1] != "" && provider != "aws" && !slices.Contains(accounts, k[1]) {
			lg.erred[[2]string{k[0], ""}] = true
		}
	}
	keys := make([]string, 0, len(got))
	for _, r := range got {
		at := r.account
		if provider == "aws" {
			at = r.region
		}
		if !lg.erred[[2]string{r.check, ""}] && !lg.erred[[2]string{r.service, ""}] && !lg.erred[[2]string{r.check, at}] && !lg.erred[[2]string{r.service, at}] {
			keys = append(keys, r.check+" "+r.region+" "+r.account+" "+r.resource)
		}
	}
	if lg.blind != "" {
		// An error may have gone unseen, so every service is a blind gap and no finding of this scan's
		// accounts may turn fixed; the gaps name every service that reported or has open findings.
		var svcs []string
		if err := s.Pool.QueryRow(ctx, `SELECT array_agg(DISTINCT x ORDER BY x) FROM (SELECT split_part(unnest($1::text[]), '_', 1)
			UNION SELECT unnest($2::text[]) UNION SELECT service FROM finding WHERE asset = $3 AND kind = 'cloud' AND status = 'open'
			AND account = ANY($4) AND service IS NOT NULL) t(x)`, seen, lg.services, provider, accounts).Scan(&svcs); err != nil {
			return err
		}
		if len(svcs) == 0 {
			svcs = []string{"prowler"}
		}
		for _, svc := range svcs {
			lg.gaps = append(lg.gaps, coverageGap{Check: "cloud", Service: svc, Ecosystem: cloudEco[provider], Count: 1, Examples: []string{lg.blind},
				Reason: cloudBlind})
		}
		lg.checks, lg.services = nil, nil
		counts.Manual, counts.Pass = counts.Manual+counts.Pass, 0 // any pass may rest on an unseen error
	}
	// Only this scan's accounts; another account's findings are never "seen" here. A check or service that errored
	// keeps open every finding whose resource got no result of its own (Prowler logs an unreadable bucket and reports
	// the readable one next to it); past maxErroredKeys of such results, or on OCI, all its open findings stay open.
	// OCI: the account is the whole tenancy but a failure hits one compartment, so a check or service that errored
	// keeps all its open findings open, also where it ran. shortcut: per service, not per region; scope it by the
	// record's region if multi-region tenancies need it.
	if _, err := s.Pool.Exec(ctx, `UPDATE finding SET last_seen_scan_id = $1
		WHERE asset = $2 AND kind = 'cloud' AND status = 'open' AND last_seen_scan_id <> $1 AND account = ANY($6)
		AND ($7 OR rule_id = ANY($8) OR ($9 OR NOT (rule_id || ' ' || coalesce(region, '') || ' ' || account || ' ' || coalesce(resource, '') = ANY($3)))
		AND (rule_id = ANY($4) OR service = ANY($5)))`,
		scanID, provider, keys, lg.checks, lg.services, accounts, lg.blind != "", lg.dropped, provider == "oci" || gotBytes > maxErroredKeys); err != nil {
		return err
	}
	if _, err := s.Pool.Exec(ctx, `UPDATE scan SET cloud_accounts = $2, cloud_results = $3 WHERE id = $1`, scanID, accounts, counts); err != nil {
		return err
	}
	if err := s.writeSARIF(ctx, scanID, filepath.Join(filepath.Dir(out), "findings.sarif")); err != nil {
		return err
	}
	return s.finish(ctx, scanID, provider, counts.Fail, nil, lg.gaps)
}
