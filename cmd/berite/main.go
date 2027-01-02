// Command berite is the single Berite binary. Roles:
//
//	berite api          HTTP server: landing page, /v1 API, /mcp (BERITE_MCP), /metrics (BERITE_METRICS_TOKEN)
//	berite worker       runs queued scan jobs in Docker sandboxes; --new-key <name>, for a BERITE_CONNECTION_KEY that is
//	                    lost: deletes the saved logins that the new one, with this name, doesn't open, then exits
//	berite all          api + worker in one process (single-node dev)
//	berite docker-guard the only process with the Docker socket: serves the calls internal/docker makes on
//	                    BERITE_GUARD_SOCKET (worker) and BERITE_GUARD_DBUPDATE_SOCKET (dbupdate) and checks every
//	                    container-create body. In compose, worker and dbupdate reach Docker only through it;
//	                    pointing them at the real socket is for local dev only.
//	berite healthcheck  exits 0 if the local /healthz answers 200 (for distroless HEALTHCHECK; with
//	                    BERITE_GUARD_SOCKET set, the docker-guard's); `healthcheck ready`: 0 once a worker on
//	                    Kubernetes has passed its sandbox self-checks (/run/berite/ready exists)
//	berite migrate      applies the embedded migrations, then exits; run it as the owner role
//	berite admin        for whoever has a shell in the api's container: makes an Admin and prints a one-time link,
//	                    lists the accounts, tokens and connections (--list), signs everybody out and ends all tokens
//	                    (--signout)
//	berite dbupdate     downloads the vulnerability DBs, the Trivy checks bundle and the DAST data (Nuclei templates, a
//	                    ZAP add-on) into BERITE_VULNDB_DIR, then exits; the only step with network
//	                    (grype.anchore.io, osv-vulnerabilities.storage.googleapis.com, ghcr.io +
//	                    pkg-containers.githubusercontent.com, github.com + codeload.github.com +
//	                    release-assets.githubusercontent.com); no DATABASE_URL
//
// api, worker and all only check that the schema is current: they run as DML-only roles.
// Config comes only from BERITE_* env vars and DATABASE_URL (docs/run/configuration.md).
package main

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/berite-dev/berite/internal/ai"
	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/connect"
	"github.com/berite-dev/berite/internal/db"
	"github.com/berite-dev/berite/internal/docker"
	"github.com/berite-dev/berite/internal/dockerguard"
	"github.com/berite-dev/berite/internal/kube"
	"github.com/berite-dev/berite/internal/mcp"
	"github.com/berite-dev/berite/internal/queue"
	"github.com/berite-dev/berite/internal/sarif"
	"github.com/berite-dev/berite/internal/scan"
	"github.com/berite-dev/berite/internal/web"
)

var version = "dev" // set with -ldflags "-X main.version=..."

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// absEnv is env as an absolute path: the Docker daemon resolves bind-mount sources on the host.
func absEnv(key, def string) string {
	p, err := filepath.Abs(env(key, def))
	if err != nil {
		return env(key, def)
	}
	return p
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, nil)))
	role := ""
	if len(os.Args) > 1 {
		role = os.Args[1]
	}
	if role == "healthcheck" {
		if len(os.Args) > 2 && os.Args[2] == "ready" {
			os.Exit(ready())
		}
		os.Exit(healthcheck())
	}
	if !slices.Contains([]string{"api", "worker", "all", "migrate", "dbupdate", "docker-guard", "admin"}, role) {
		fmt.Fprintln(os.Stderr, "usage: berite api|worker|all|migrate|dbupdate|docker-guard|healthcheck|admin")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if role == "admin" {
		if err := admin(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if role == "worker" && len(os.Args) > 2 {
		if err := newKey(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var err error
	if role == "docker-guard" {
		err = dockerGuard(ctx)
	} else if role == "dbupdate" {
		err = dbUpdate(ctx)
	} else {
		err = run(ctx, role)
	}
	if err != nil {
		slog.Error("exit", "err", err)
		os.Exit(1)
	}
}

// admin is `berite admin`. The person at the terminal gets the link, the container's output gets the log's line.
func admin(ctx context.Context, args []string) error {
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Check(ctx, pool); err != nil {
		return err
	}
	address, err := publicURL()
	if err != nil {
		return err
	}
	// This process has an output of its own. In a container, process 1 is the api. Elsewhere this isn't allowed, and the
	// line stays on the terminal.
	if f, err := os.OpenFile("/proc/1/fd/2", os.O_WRONLY|os.O_APPEND, 0); err == nil {
		defer f.Close()
		slog.SetDefault(slog.New(slog.NewTextHandler(f, nil)))
	}
	accounts := auth.New(pool, cmp.Or(address, auth.DefaultAddress))
	accounts.SharedToken = strings.TrimSpace(os.Getenv("BERITE_API_TOKEN")) // --list says whether it is on
	if err := accounts.Command(ctx, args, os.Stdout); err != nil || args[0] != "--list" {
		return err
	}
	return connect.Print(ctx, pool, os.Stdout)
}

// newKey is `berite worker --new-key <name>`. On Kubernetes the worker's pod runs it at each start while worker.newKey is
// set, so a name that isn't the key's is no error: it deletes nothing, and the worker says what is wrong.
func newKey(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "--new-key" || args[1] == "" {
		return errors.New("usage: berite worker [--new-key <name of the new BERITE_CONNECTION_KEY>]")
	}
	keys, err := connect.NewKeys(os.Getenv("BERITE_CONNECTION_KEY"))
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Wait(ctx, pool, 2*time.Second); err != nil {
		return err
	}
	said, err := keys.Forget(ctx, pool, args[1])
	if err == nil {
		fmt.Println(said)
	}
	return err
}

// publicURL is BERITE_PUBLIC_URL without a / at the end; "" = not set.
func publicURL() (string, error) {
	v := strings.TrimSuffix(os.Getenv("BERITE_PUBLIC_URL"), "/")
	if v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return "", errors.New("BERITE_PUBLIC_URL: want the app's public http(s) URL, e.g. https://berite.example.com")
		}
	}
	return v, nil
}

func run(ctx context.Context, role string) error {
	started := time.Now()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	proxyDir, cloneDir := os.Getenv("BERITE_PROXY_DIR"), absEnv("BERITE_CLONE_DIR", "/var/lib/berite/clones")
	if role == "worker" || role == "all" {
		// Before anything that can wait or fail: a worker that died in a scan left its server open and its login on disk.
		left := &scan.Service{ProxyDir: proxyDir, CloneDir: cloneDir}
		left.EmptyLists()
		left.RemoveTokens()
	}
	pool, err := db.Open(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	defer pool.Close()
	if role == "migrate" {
		if err := skippedUpgrade(ctx, pool); err != nil {
			return err
		}
		return db.Migrate(ctx, pool)
	}
	if err := db.Wait(ctx, pool, 2*time.Second); err != nil {
		return err
	}
	sandbox := env("BERITE_SANDBOX", "docker")
	if sandbox != "docker" && sandbox != "kubernetes" {
		return errors.New("BERITE_SANDBOX: want docker or kubernetes (default docker)")
	}
	svc := &scan.Service{Pool: pool, Started: started, Root: os.Getenv("BERITE_SCAN_ROOT"), BlobDir: absEnv("BERITE_BLOB_DIR", "/var/lib/berite/blobs"),
		Tool: sarif.Tool{Name: "Berite", Version: version, InformationURI: env("BERITE_SOURCE_URL", "https://github.com/berite-dev/berite")}, ChatRoles: chatRoles}
	// Both roles check targets: the api on POST /v1/scans, the worker again before it runs a dast scan.
	if svc.DASTTargets, err = scan.ParseTargets(os.Getenv("BERITE_DAST_TARGETS")); err != nil {
		return err
	}
	// Both roles: the api records the Artemis runs a new dast scan gets, the worker refuses any it does not allow.
	if svc.DASTArtemis = env("BERITE_DAST_ARTEMIS", "off"); !slices.Contains(scan.ArtemisModes, svc.DASTArtemis) {
		return errors.New("BERITE_DAST_ARTEMIS: want off, detect or inject (default off)")
	}
	// Same for Nuclei's attack templates.
	if svc.DASTNuclei = env("BERITE_DAST_NUCLEI", "detect"); !slices.Contains(scan.NucleiModes, svc.DASTNuclei) {
		return errors.New("BERITE_DAST_NUCLEI: want detect or active (default detect)")
	}
	for _, t := range svc.DASTTargets {
		if h, _, _ := net.SplitHostPort(strings.SplitN(t, "://", 2)[1]); h == "localhost" || net.ParseIP(h).IsLoopback() {
			slog.Warn("BERITE_DAST_TARGETS: a scan container cannot reach the host's loopback; use the target's address on BERITE_DAST_NETWORK", "target", t)
		}
	}
	// Both roles check repo URLs against the hosts; tokens go to the worker, webhook secrets to the api.
	if svc.GitHub, svc.GitLab, svc.Gitea, err = scan.NewGitHosts(os.Getenv); err != nil {
		return err
	}
	// Both roles: the api answers 409 while BERITE_OPENPROJECT_URL is unset; the token and CA go to the worker.
	if svc.OpenProject, err = scan.NewOpenProject(os.Getenv); err != nil {
		return err
	}
	// Both roles: BERITE_CHAT and its URL. Each role keeps only its own token: alerts are the worker's, commands the api's.
	if svc.Chat, err = scan.NewChat(os.Getenv); err != nil {
		return err
	}
	if role == "api" {
		svc.Chat.AlertToken = ""
	} else if role == "worker" {
		svc.Chat.CommandToken = ""
	}
	// Both roles: the app's links in PR/MR comments, OpenProject work packages and chat messages.
	if svc.PublicURL, err = publicURL(); err != nil {
		return err
	}
	if svc.Taiga, err = scan.NewTaiga(os.Getenv); err != nil { // the same for BERITE_TAIGA_*
		return err
	}
	if svc.Registry, err = scan.NewRegistry(os.Getenv); err != nil { // both roles: the address and the lines
		return err
	}
	// Both roles read the rescan interval (the worker rescans, the api shows next_rescan_at); "" = off.
	if svc.RescanInterval, err = rescanInterval(os.Getenv("BERITE_RESCAN_INTERVAL")); err != nil {
		return err
	}
	// The api starts no cloud scan within this long after the provider's last finished one; "" = 1h, 0 = none.
	if svc.CloudMinInterval, err = time.ParseDuration(env("BERITE_CLOUD_MIN_INTERVAL", "1h")); err != nil || svc.CloudMinInterval < 0 {
		return errors.New("BERITE_CLOUD_MIN_INTERVAL: want a Go duration >= 0 (default 1h; 0 = no minimum)")
	}
	// The api role answers 409 while AI assist is off and records the model; the worker calls it.
	if svc.AI, err = ai.ParseConfig(os.Getenv); err != nil {
		return err
	}
	// The api looks image refs up in the host's Docker (read-only inspect); the worker also runs the sandboxes there.
	// Kubernetes has no host Docker: image scans are refused (v1) and the worker runs sandboxes as pods.
	if svc.NoImages = sandbox == "kubernetes"; !svc.NoImages {
		svc.Docker = docker.New(env("BERITE_DOCKER_SOCKET", "/var/run/docker.sock"))
	}

	var wg sync.WaitGroup
	errc := make(chan error, 1)
	if role == "worker" || role == "all" {
		timeout, err := time.ParseDuration(env("BERITE_SCAN_TIMEOUT", "15m"))
		if err != nil {
			return fmt.Errorf("BERITE_SCAN_TIMEOUT: %w", err)
		}
		if svc.VulnDBMaxAge, err = time.ParseDuration(env("BERITE_VULNDB_MAX_AGE", "48h")); err != nil || svc.VulnDBMaxAge <= 0 {
			return errors.New("BERITE_VULNDB_MAX_AGE: want a positive Go duration, e.g. 48h")
		}
		svc.VulnDB = absEnv("BERITE_VULNDB_DIR", "/var/lib/berite/vulndb")
		if err := scan.CheckVulnDB(svc.VulnDB, svc.VulnDBMaxAge, time.Now()); err != nil {
			slog.Warn("scans will fail until the vulnerability DB is updated", "err", err) // checked again per scan
		}
		if err := svc.ReportVulnDB(ctx); err != nil {
			return fmt.Errorf("report the vulnerability DB: %w", err)
		}
		svc.Images = images()
		// Cloud credentials stay in the worker and go only into the Prowler sandbox's env.
		if svc.Clouds, err = scan.ParseClouds(os.Getenv); err != nil {
			return err
		}
		svc.CloudNetwork = env("BERITE_CLOUD_NETWORK", "berite_cloud")
		if svc.CloudProxy = os.Getenv("BERITE_CLOUD_PROXY"); svc.CloudProxy != "" {
			if u, err := url.Parse(svc.CloudProxy); err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" {
				return errors.New("BERITE_CLOUD_PROXY: want http://<host>:<port> (a CONNECT proxy on BERITE_CLOUD_NETWORK)")
			}
		}
		if os.Getenv("BERITE_OPENGREP_RULES") != "" {
			svc.OpengrepRules = absEnv("BERITE_OPENGREP_RULES", "")
		}
		if svc.GoModCache, err = goModCache(os.Getenv("BERITE_GO_MODCACHE")); err != nil {
			return err
		}
		svc.DASTNetwork = env("BERITE_DAST_NETWORK", "berite_dast")
		svc.GitHub.Token, svc.GitLab.Token, svc.Gitea.Token = os.Getenv("BERITE_GITHUB_TOKEN"), os.Getenv("BERITE_GITLAB_TOKEN"), os.Getenv("BERITE_GITEA_TOKEN")
		if err := scan.GitCA(os.Getenv, &svc.GitLab, &svc.Gitea); err != nil {
			return err
		}
		svc.OpenProject.Token = os.Getenv("BERITE_OPENPROJECT_TOKEN")
		if err := scan.OpenProjectCA(os.Getenv, &svc.OpenProject); err != nil {
			return err
		}
		if err := scan.ChatCA(os.Getenv, &svc.Chat); err != nil {
			return err
		}
		svc.Taiga.Token = os.Getenv("BERITE_TAIGA_TOKEN")
		if err := scan.TaigaCA(os.Getenv, &svc.Taiga); err != nil {
			return err
		}
		if err := scan.RegistryLogin(os.Getenv, &svc.Registry); err != nil {
			return err
		}
		svc.Worker, svc.APIProxy = true, os.Getenv("HTTPS_PROXY")
		if svc.Keys, err = connect.NewKeys(os.Getenv("BERITE_CONNECTION_KEY")); err != nil {
			return err
		}
		// Before it changes or uses anything: with a wrong key it must not act like a new install.
		if err := svc.Keys.Start(ctx, pool); err != nil {
			return err
		}
		envs, err := svc.EnvLogins(os.Getenv)
		if err != nil {
			return err
		}
		if err := svc.Keys.TakeOver(ctx, pool, envs); err != nil {
			return fmt.Errorf("save the logins from .env as connections: %w", err)
		}
		if err := svc.ReportEnv(ctx); err != nil {
			return fmt.Errorf("report the addresses in .env: %w", err)
		}
		svc.GitNetwork, svc.CloneDir, svc.ProxyDir = env("BERITE_GIT_NETWORK", "berite_git"), cloneDir, proxyDir
		if svc.RepoMaxBytes, err = strconv.ParseInt(env("BERITE_REPO_MAX_BYTES", "2147483648"), 10, 64); err != nil || svc.RepoMaxBytes < 1 {
			return errors.New("BERITE_REPO_MAX_BYTES: want the largest repo tree to scan in bytes, an integer >= 1 (default 2147483648 = 2 GiB)")
		}
		if svc.RepoMaxFiles, err = strconv.ParseInt(env("BERITE_REPO_MAX_FILES", "300000"), 10, 64); err != nil || svc.RepoMaxFiles < 1 {
			return errors.New("BERITE_REPO_MAX_FILES: want the most files a scanned repo tree may have, an integer >= 1 (default 300000)")
		}
		if svc.ImageMaxBytes, err = strconv.ParseInt(env("BERITE_IMAGE_MAX_BYTES", "8589934592"), 10, 64); err != nil || svc.ImageMaxBytes < 1 {
			return errors.New("BERITE_IMAGE_MAX_BYTES: want the largest image to scan in bytes, export and unpacked layers, an integer >= 1 (default 8589934592 = 8 GiB)")
		}
		if svc.ImageMaxFiles, err = strconv.ParseInt(env("BERITE_IMAGE_MAX_FILES", "500000"), 10, 64); err != nil || svc.ImageMaxFiles < 1 {
			return errors.New("BERITE_IMAGE_MAX_FILES: want the most files an image's layers may hold together, an integer >= 1 (default 500000)")
		}
		if svc.GitProxy = os.Getenv("BERITE_GIT_PROXY"); svc.GitProxy != "" {
			if u, err := url.Parse(svc.GitProxy); err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" {
				return errors.New("BERITE_GIT_PROXY: want http://<host>:<port> (a CONNECT proxy on BERITE_GIT_NETWORK)")
			}
		}
		if scan.InRoot(svc.Root, svc.CloneDir) {
			return errors.New("BERITE_CLONE_DIR must not be inside BERITE_SCAN_ROOT")
		}
		svc.DASTRate, err = strconv.Atoi(env("BERITE_DAST_RATE", "50"))
		if err != nil || svc.DASTRate < 1 {
			return errors.New("BERITE_DAST_RATE: want requests per second, an integer >= 1")
		}
		svc.DASTMaxRequests, err = strconv.Atoi(env("BERITE_DAST_MAX_REQUESTS", "30000"))
		if err != nil || svc.DASTMaxRequests < svc.DASTRate {
			return errors.New("BERITE_DAST_MAX_REQUESTS: want an integer >= BERITE_DAST_RATE")
		}
		svc.LicenseDeny = scan.ParseDeny(env("BERITE_LICENSE_DENY", scan.DefaultLicenseDeny))
		svc.SASTMinSeverity = env("BERITE_SAST_MIN_SEVERITY", "medium")
		if !slices.Contains(scan.SASTSeverities, svc.SASTMinSeverity) {
			return errors.New("BERITE_SAST_MIN_SEVERITY: want low, medium or high (default medium); Bandit/gosec/Opengrep findings below it are not reported")
		}
		if k := os.Getenv("BERITE_FINGERPRINT_KEY"); k != "" {
			if svc.FPKey, err = hex.DecodeString(k); err != nil || len(svc.FPKey) < 32 {
				return errors.New("BERITE_FINGERPRINT_KEY: want >= 32 bytes as hex (openssl rand -hex 32)")
			}
		} else {
			slog.Warn("BERITE_FINGERPRINT_KEY not set: secret fingerprints are unkeyed SHA-256 (guessable offline from a DB dump)")
		}
		if n, err := svc.Rekey(ctx); err != nil {
			return fmt.Errorf("rekey findings: %w", err)
		} else if n > 0 {
			slog.Info("findings rekeyed with BERITE_FINGERPRINT_KEY", "n", n)
		}
		if n, err := svc.FailStale(ctx); err != nil {
			slog.Error("fail stale scans", "err", err)
		} else if n > 0 {
			slog.Warn("stale scans marked failed", "n", n)
		}
		failStaleRequests(ctx, svc)
		auth.Prune(ctx, pool)
		pruned := time.Now()
		svc.Sandbox = svc.Docker
		if sandbox == "kubernetes" {
			if svc.GoModCache != "" || svc.OpengrepRules != "" {
				return errors.New("BERITE_GO_MODCACHE and BERITE_OPENGREP_RULES are host dirs: not supported with BERITE_SANDBOX=kubernetes")
			}
			kc, err := kubeClient("worker", svc.BlobDir, svc.VulnDB, svc.Root)
			if err != nil {
				return err
			}
			svc.Sandbox = kc
		}
		// sandboxes an earlier run of this worker left when it died mid-scan (no job of this run has started yet)
		if n, err := svc.Sandbox.RemoveLeftovers(ctx); err != nil {
			slog.Warn("sandboxes left by an earlier run not removed", "err", err)
		} else if n > 0 {
			slog.Warn("removed sandboxes left by an earlier run of this worker", "n", n)
		}
		if kc, ok := svc.Sandbox.(*kube.Client); ok {
			if err := markReady(readyFile, func() error { return sandboxChecks(ctx, kc, scan.SandboxImages(images())) }); err != nil {
				return err
			}
		}
		if err := svc.ReportProviders(ctx); err != nil {
			return fmt.Errorf("report git providers: %w", err)
		}
		if err := svc.ReportClouds(ctx); err != nil {
			return fmt.Errorf("report cloud providers: %w", err)
		}
		if err := svc.ReportOpenProject(ctx); err != nil {
			return fmt.Errorf("report OpenProject: %w", err)
		}
		if err := svc.ReportChat(ctx); err != nil {
			return fmt.Errorf("report chat: %w", err)
		}
		if err := svc.ReportTaiga(ctx); err != nil {
			return fmt.Errorf("report Taiga: %w", err)
		}
		if err := svc.ReportRegistry(ctx); err != nil {
			return fmt.Errorf("report the registry: %w", err)
		}
		// one LISTEN connection per queue worker (scans, AI, integrations) plus one for the jobs: a smaller pool hangs the first job
		if n := pool.Config().MaxConns; n < 4 {
			return fmt.Errorf("worker: the database pool needs at least 4 connections, DATABASE_URL has pool_max_conns=%d", n)
		}
		w := &queue.Worker{Pool: pool, Handlers: map[string]queue.Handler{scan.JobKind: sweepFirst(svc.Sandbox, svc.RunJob)}, Lease: timeout}
		wg.Go(func() { w.Run(ctx) })
		// AI calls on their own worker: one at a time, never behind a scan. Off, it fails each request at once.
		aiw := &queue.Worker{Pool: pool, Handlers: map[string]queue.Handler{scan.AIJobKind: svc.RunAI}, Lease: svc.AI.Timeout + time.Minute}
		wg.Go(func() { aiw.Run(ctx) })
		// Integrations (OpenProject and Taiga sends and project refreshes, chat alerts, PR/MR feedback retries) on their
		// own worker: a click or an alert never waits behind a scan or an AI call.
		opw := &queue.Worker{Pool: pool, Handlers: map[string]queue.Handler{scan.OpenProjectSendJob: svc.RunOpenProjectSend,
			scan.OpenProjectProjectsJob: svc.RunOpenProjectProjects, scan.ChatAlertJob: svc.RunChatAlert,
			scan.TaigaSendJob: svc.RunTaigaSend, scan.TaigaProjectsJob: svc.RunTaigaProjects, scan.FeedbackJob: svc.RunFeedback,
			connect.TestJob: svc.RunConnectionTest}, Lease: 2 * time.Minute}
		wg.Go(func() {
			svc.FollowConnections(ctx) // git-api-proxy is open then, or had 10 s
			opw.Run(ctx)
		})
		svc.CheckTokens(ctx)                     // on their own: a git server that hangs holds up nothing
		wg.Go(func() { svc.RunBeat(ctx) })       // the api tells a running worker from one that can't start
		wg.Go(func() { svc.RunRescans(ctx) })    // returns at once when BERITE_RESCAN_INTERVAL is empty
		wg.Go(func() { svc.RunMatrixSync(ctx) }) // Matrix commands; returns at once unless BERITE_CHAT=matrix reads them
		// a worker killed on a job's last attempt leaves its scan and files until the lease ends: sweep them
		wg.Go(func() {
			for t := time.NewTicker(5 * time.Minute); ; {
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
					if _, err := svc.FailStale(ctx); err != nil && ctx.Err() == nil {
						slog.Error("fail stale scans", "err", err)
					}
					failStaleRequests(ctx, svc)
					svc.FollowConnections(ctx)
					if n, err := svc.DeleteOldPRFindings(ctx); err != nil && ctx.Err() == nil {
						slog.Error("delete old PR findings", "err", err)
					} else if n > 0 {
						slog.Info("PR findings fixed over 90 days ago deleted", "n", n)
					}
					if time.Since(pruned) >= 24*time.Hour {
						auth.Prune(ctx, pool)
						pruned = time.Now()
					}
					// Docker's sweep runs only between scans (sweepFirst): it would take a running scan's sandbox; Kubernetes' skips it
					if kc, ok := svc.Sandbox.(*kube.Client); ok {
						if err := kubeTick(ctx, kc, scan.SandboxImages(images())); err != nil {
							errc <- err
							return
						}
					}
				}
			}
		})
		slog.Info("worker started", "scan_root", svc.Root, "blob_dir", svc.BlobDir, "vulndb", svc.VulnDB, "rescan_interval", svc.RescanInterval,
			"ai_model", svc.AI.Model, "ai_pr_notes", svc.AI.PRNotes)
	}
	if role == "api" || role == "all" {
		svc.GitHubSecret, svc.GitLabSecret, svc.GiteaSecret = os.Getenv("BERITE_GITHUB_WEBHOOK_SECRET"), os.Getenv("BERITE_GITLAB_WEBHOOK_SECRET"), os.Getenv("BERITE_GITEA_WEBHOOK_SECRET")
		wg.Go(func() {
			if err := serve(ctx, pool, svc); err != nil {
				errc <- err
			}
		})
	}
	select {
	case err = <-errc:
		cancel()
	case <-ctx.Done():
	}
	wg.Wait()
	return err
}

// failStaleRequests logs FailStaleAI's, FailStaleOpenProject's and FailStaleTaiga's outcomes; the worker runs it at
// start and with the stale-scan sweep.
func failStaleRequests(ctx context.Context, svc *scan.Service) {
	if n, err := svc.FailStaleAI(ctx); err != nil && ctx.Err() == nil {
		slog.Error("fail stale AI requests", "err", err)
	} else if n > 0 {
		slog.Warn("AI requests a dead worker left pending marked failed", "n", n)
	}
	if n, err := svc.FailStaleOpenProject(ctx); err != nil && ctx.Err() == nil {
		slog.Error("fail stale OpenProject sends", "err", err)
	} else if n > 0 {
		slog.Warn("OpenProject sends a dead worker left pending marked failed", "n", n)
	}
	if n, err := svc.FailStaleTaiga(ctx); err != nil && ctx.Err() == nil {
		slog.Error("fail stale Taiga sends", "err", err)
	} else if n > 0 {
		slog.Warn("Taiga sends a dead worker left pending marked failed", "n", n)
	}
}

// kubeClient is the BERITE_SANDBOX=kubernetes runner for role (worker or dbupdate), from the chart's env.
func kubeClient(role, blobs, vulndb, root string) (*kube.Client, error) {
	if c := os.Getenv("BERITE_SANDBOX_CLIENT"); c != "" && c != role {
		return nil, fmt.Errorf("BERITE_SANDBOX_CLIENT is %q on the %s role", c, role)
	}
	return kube.New(kube.Config{Namespace: os.Getenv("BERITE_SANDBOX_NAMESPACE"), Node: os.Getenv("BERITE_NODE_NAME"), Client: role,
		BlobDir: blobs, VulnDB: vulndb, ScanRoot: root, ScanRootClaim: os.Getenv("BERITE_SCAN_ROOT_CLAIM"),
		UserNS: os.Getenv("BERITE_SANDBOX_USERNS") == "true"})
}

// sandboxChecks stops the worker unless Berite's admission policies and the sandbox network policy are in force
// (images: the sandbox images, the git image first; the policy allows it and it has nc).
func sandboxChecks(ctx context.Context, kc *kube.Client, images []string) error {
	if err := kc.CheckPolicy(ctx, images); err != nil {
		return err
	}
	v6, err := kc.Canary(ctx, images[0], "/etc/resolv.conf")
	if err != nil {
		return err
	}
	if v6 {
		slog.Warn("sandboxes reach their own node over IPv6 link-local: a documented gap, keep the node's services authenticated")
	}
	slog.Info("sandbox self-checks passed: admission policies and network policy in force")
	return nil
}

// readyFile is the worker's readiness signal on Kubernetes (an emptyDir in the chart); `berite healthcheck ready`
// reads it.
var readyFile = "/run/berite/ready"

type sweeper interface {
	RemoveLeftovers(context.Context) (int, error)
}

func sweep(ctx context.Context, sb sweeper) {
	if n, err := sb.RemoveLeftovers(ctx); err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("remove leftover sandboxes", "err", err)
	} else if n > 0 {
		slog.Warn("removed leftover sandboxes", "n", n)
	}
}

// sweepFirst sweeps before each scan. When Docker answers a create after Run gave up on it, the container exists but
// Run never got its id to remove it. Scans run one at a time, so no sandbox of this worker is in use yet.
func sweepFirst(sb sweeper, run queue.Handler) queue.Handler {
	return func(ctx context.Context, payload []byte) error {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second) // a Docker that hangs must not use up the scan's time
		sweep(sctx, sb)
		cancel()
		return run(ctx, payload)
	}
}

// kubeTick is the worker's 5-minute Kubernetes upkeep: sweep leftover sandboxes, then rerun the policy self-check.
// A failed self-check drops readiness and returns the error, which stops the worker: no scan under a deleted policy.
func kubeTick(ctx context.Context, kc interface {
	sweeper
	CheckPolicy(context.Context, []string) error
}, images []string) error {
	sweep(ctx, kc)
	if err := kc.CheckPolicy(ctx, images); err != nil && ctx.Err() == nil {
		if kube.Transient(err) { // an API hiccup must not restart a worker with scans in flight
			slog.Warn("policy self-check failed, trying again at the next tick", "err", err)
			return nil
		}
		os.Remove(readyFile)
		return err
	}
	return nil
}

// markReady creates path once checks pass. It removes it first: an emptyDir outlives a container restart, so a file
// from the last run would report a worker ready whose checks haven't passed.
func markReady(path string, checks func() error) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := checks(); err != nil {
		return err
	}
	return os.WriteFile(path, nil, 0o644)
}

// ready is `berite healthcheck ready`: 0 once the worker's self-checks passed (readyFile exists).
func ready() int {
	if _, err := os.Stat(readyFile); err != nil {
		return 1
	}
	return 0
}

// dbUpdate is the dbupdate role: its Grype import runs in a Docker or Kubernetes sandbox like the worker's.
func dbUpdate(ctx context.Context) error {
	vulndb := absEnv("BERITE_VULNDB_DIR", "/var/lib/berite/vulndb")
	var sb scan.Sandbox
	switch env("BERITE_SANDBOX", "docker") {
	case "docker":
		sb = docker.New(env("BERITE_DOCKER_SOCKET", "/var/run/docker.sock"))
	case "kubernetes":
		kc, err := kubeClient("dbupdate", absEnv("BERITE_BLOB_DIR", "/var/lib/berite/blobs"), vulndb, "")
		if err != nil {
			return err
		}
		if n, err := kc.RemoveLeftovers(ctx); err != nil {
			slog.Warn("sandboxes an earlier dbupdate left not all removed", "n", n, "err", err) // the next run tries again
		} else if n > 0 {
			slog.Warn("removed sandboxes an earlier dbupdate left", "n", n)
		}
		sb = kc
	default:
		return errors.New("BERITE_SANDBOX: want docker or kubernetes (default docker)")
	}
	return scan.UpdateVulnDB(ctx, sb, vulndb, os.Getenv("BERITE_GRYPE_IMAGE"))
}

// skippedUpgrade stops migrate on an empty database (no schema_migrations yet) while PostgreSQL 18's volume
// (BERITE_PG18_VOLUME, set by compose) exists: migrating would start Berite on an empty database.
func skippedUpgrade(ctx context.Context, pool *pgxpool.Pool) error {
	vol := os.Getenv("BERITE_PG18_VOLUME")
	if vol == "" {
		return nil // outside compose there is no pg18 volume to look for
	}
	var empty bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass('schema_migrations') IS NULL").Scan(&empty); err != nil || !empty {
		return err
	}
	return pg18Left(ctx, docker.New(env("BERITE_DOCKER_SOCKET", "/var/run/docker.sock")), vol)
}

// pg18Left fails if the volume exists, or if Docker can't say: never migrate on a guess.
func pg18Left(ctx context.Context, c *docker.Client, vol string) error {
	ok, err := c.VolumeExists(ctx, vol)
	if err != nil {
		return fmt.Errorf("not migrating: can't tell whether volume %s (PostgreSQL 18's data) exists: %w", vol, err)
	}
	if ok {
		return fmt.Errorf("not migrating: this PostgreSQL 19 database is empty and PostgreSQL 18's data is still in volume %s; "+
			"follow 'Upgrade to PostgreSQL 19' in the docs (Run, then Upgrading)", vol) // single quotes: slog escapes double ones
	}
	return nil
}

func serve(ctx context.Context, pool *pgxpool.Pool, svc *scan.Service) error {
	addr := env("BERITE_HTTP_ADDR", "127.0.0.1:8080")
	static, err := web.Static(env("BERITE_WEB_DIR", "./web/landing"))
	if err != nil {
		return fmt.Errorf("BERITE_WEB_DIR: %w", err)
	}
	switch site := os.Getenv("BERITE_SITE"); site {
	case "", "on":
	case "off":
		static = web.AppOnly(static)
	default:
		return fmt.Errorf("BERITE_SITE=%q: want on or off", site)
	}
	metricsToken := strings.TrimSpace(os.Getenv("BERITE_METRICS_TOKEN")) // no request can send a line break a Secret ends with
	for _, name := range []string{"BERITE_API_TOKEN", "BERITE_GITHUB_WEBHOOK_SECRET", "BERITE_GITLAB_WEBHOOK_SECRET", "BERITE_GITEA_WEBHOOK_SECRET", "BERITE_CHAT_COMMAND_TOKEN"} {
		if metricsToken != "" && metricsToken == strings.TrimSpace(os.Getenv(name)) {
			return fmt.Errorf("BERITE_METRICS_TOKEN must not be %s: it may only read /metrics (generate: openssl rand -hex 32)", name)
		}
	}
	accounts := auth.New(pool, cmp.Or(svc.PublicURL, auth.DefaultAddress))
	// no BERITE_API_TOKEN: there is no shared token, and only people and their own tokens get in
	accounts.SharedToken, accounts.MetricsToken = strings.TrimSpace(os.Getenv("BERITE_API_TOKEN")), metricsToken
	own, err := url.Parse(accounts.Address)
	if err != nil {
		return fmt.Errorf("BERITE_PUBLIC_URL: %w", err)
	}
	// the api's own address always works: a list that forgets it would open the page and refuse every request behind it
	hosts := append(strings.Split(env("BERITE_ALLOWED_HOSTS", "localhost,127.0.0.1,::1,berite.localhost"), ","), own.Hostname())
	mcpMode, err := mcp.Mode(os.Getenv("BERITE_MCP"))
	if err != nil {
		return err
	}
	// ai: whether AI assist is on and its model, never the endpoint or the key
	// mcp: never the mode; whether it is on, anybody can tell from /mcp (404 or 401)
	aiModel := (*string)(nil)
	if svc.AI.Enabled() {
		aiModel = &svc.AI.Model
	}
	meta := map[string]any{"name": "berite", "version": version, "license": "AGPL-3.0", "source": svc.Tool.InformationURI,
		"ai": map[string]any{"enabled": svc.AI.Enabled(), "model": aiModel}, "mcp": map[string]bool{"enabled": mcpMode != "off"}}

	if err := chatRolesSet(); err != nil {
		return err
	}
	tools, err := mcp.New(svc, mcpMode, version, toolRoles)
	if err != nil {
		return err
	}
	mcpDo := web.RequireOrigin(hosts, tools.ServeHTTP) // MCP's rule against DNS rebinding
	if mcpMode == "off" {
		mcpDo = nil
	}
	mux, err := accounts.Mux(hosts, routes(svc, accounts, site{static, meta}, mcpDo))
	if err != nil {
		return err
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           web.Headers(sameOrigin(apiNotFound(mux))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	slog.Info("http listening", "addr", ln.Addr().String(), "version", version, "mcp", mcpMode)
	stopped, logged := make(chan struct{}), make(chan struct{})
	actx, stopLog := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		accounts.Run(actx)
		close(logged)
	}()
	defer func() { // after the last request
		stopLog()
		<-logged
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
		close(stopped)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped // Serve returns as soon as Shutdown starts: wait for the requests it lets finish
	return nil
}

// sameOrigin refuses every change that a page of another address asks for, also of another port on this computer:
// SameSite cookies don't stop those. Scripts, webhooks and coding agents send neither header it looks at and pass.
func sameOrigin(h http.Handler) http.Handler {
	p := http.NewCrossOriginProtection()
	p.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		web.JSON(w, http.StatusForbidden, map[string]string{"error": "this request came from another address"})
	}))
	return p.Handler(h)
}

// apiNotFound answers JSON 404 for a /v1/ path no API route has, where the mux would answer with the landing
// site's HTML 404 or a 405 that only "GET /" allows; a known path with a wrong method keeps the mux's 405.
func apiNotFound(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			if _, pat := mux.Handler(r); pat == "GET /" || pat == "" && !apiPath(mux, r) {
				web.JSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// apiPath reports whether a route other than "GET /" takes r's path with some method.
func apiPath(mux *http.ServeMux, r *http.Request) bool {
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		p := *r
		p.Method = m
		if _, pat := mux.Handler(&p); pat != "" && pat != "GET /" {
			return true
		}
	}
	return false
}

// images is BERITE_*_IMAGE by scanner name ("" = the scanner's default image).
func images() map[string]string {
	return map[string]string{"gitleaks": os.Getenv("BERITE_GITLEAKS_IMAGE"), "betterleaks": os.Getenv("BERITE_BETTERLEAKS_IMAGE"),
		"syft": os.Getenv("BERITE_SYFT_IMAGE"), "grype": os.Getenv("BERITE_GRYPE_IMAGE"), "osv-scanner": os.Getenv("BERITE_OSV_IMAGE"),
		"trivy": os.Getenv("BERITE_TRIVY_IMAGE"), "grant": os.Getenv("BERITE_GRANT_IMAGE"),
		"zap": os.Getenv("BERITE_ZAP_IMAGE"), "nuclei": os.Getenv("BERITE_NUCLEI_IMAGE"), "git": os.Getenv("BERITE_GIT_IMAGE"),
		"artemis": os.Getenv("BERITE_ARTEMIS_IMAGE"), "artemis-inject": os.Getenv("BERITE_ARTEMIS_IMAGE"), // one image, two runs
		"nuclei-active": os.Getenv("BERITE_NUCLEI_IMAGE"), "bandit": os.Getenv("BERITE_BANDIT_IMAGE"),
		"gosec": os.Getenv("BERITE_GOSEC_IMAGE"), "opengrep": os.Getenv("BERITE_OPENGREP_IMAGE"),
		"govulncheck": os.Getenv("BERITE_GOVULNCHECK_IMAGE"), "prowler": os.Getenv("BERITE_PROWLER_IMAGE"), "kubescape": os.Getenv("BERITE_KUBESCAPE_IMAGE"),
		"fetch": os.Getenv("BERITE_FETCH_IMAGE")}
}

// dockerGuard is the docker-guard role: the only process with the Docker socket (BERITE_DOCKER_SOCKET here is
// the real one). It reads the worker's image, network and dir settings, so give it the same values.
func dockerGuard(ctx context.Context) error {
	vulndb := absEnv("BERITE_VULNDB_DIR", "/var/lib/berite/vulndb")
	up := docker.Transport(env("BERITE_DOCKER_SOCKET", "/var/run/docker.sock"))
	// Blobs (clones included) and vulndb reach sandboxes only as subpaths of the guard's own named volumes.
	vols, err := dockerguard.OwnVolumes(ctx, up, absEnv("BERITE_BLOB_DIR", "/var/lib/berite/blobs"), vulndb)
	if err != nil {
		return fmt.Errorf("docker-guard: %w", err)
	}
	modcache, err := goModCache(os.Getenv("BERITE_GO_MODCACHE"))
	if err != nil {
		return err
	}
	return serveGuards(ctx, newGuard(up, vols, modcache), vulndb)
}

// newGuard is dockerGuard's guard per socket, from the settings. vols: the blobs' volume, then the vulnerability data's.
func newGuard(up http.RoundTripper, vols []dockerguard.Vol, modcache string) func(own string, exact ...string) *dockerguard.Guard {
	fetch := dockerguard.Only{Image: scan.FetchImage(images()), Network: env("BERITE_FETCH_NETWORK", "berite_fetch")}
	return func(own string, exact ...string) *dockerguard.Guard {
		return dockerguard.New(up, scan.SandboxImages(images()),
			[]string{env("BERITE_DAST_NETWORK", "berite_dast"), env("BERITE_GIT_NETWORK", "berite_git"), env("BERITE_CLOUD_NETWORK", "berite_cloud"), fetch.Network},
			fetch,
			append([]string{os.Getenv("BERITE_SCAN_ROOT"), os.Getenv("BERITE_OPENGREP_RULES"), modcache, "/dev/null"},
				fileRoots(os.Getenv("BERITE_GCP_CREDENTIALS_FILE"), os.Getenv("BERITE_AZURE_CA_FILE"), os.Getenv("BERITE_OCI_KEY_FILE"),
					os.Getenv("BERITE_OCI_CA_FILE"), os.Getenv("BERITE_K8S_TOKEN_FILE"), os.Getenv("BERITE_K8S_CA_FILE"), os.Getenv("BERITE_GIT_CA_FILE"), os.Getenv("BERITE_SCAN_REGISTRY_CA_FILE"))...),
			vols[0], vols[1], exact, own)
	}
}

// serveGuards serves the worker's guard on BERITE_GUARD_SOCKET and dbupdate's on BERITE_GUARD_DBUPDATE_SOCKET until
// ctx ends or one fails. Only dbupdate's may mount <vulndb>/grype.new writable, for its Grype import (vulndb.go): a
// worker that could write it could hide vulnerabilities. Compose mounts each socket's folder into one client only.
// Each guard labels its containers with its own value, so neither socket controls the other's sandboxes.
func serveGuards(ctx context.Context, guard func(own string, exact ...string) *dockerguard.Guard, vulndb string) error {
	ws, ds := env("BERITE_GUARD_SOCKET", "/run/docker-guard/docker.sock"), env("BERITE_GUARD_DBUPDATE_SOCKET", "/run/docker-guard-dbupdate/docker.sock")
	wd, _ := filepath.Abs(filepath.Dir(ws))
	dd, _ := filepath.Abs(filepath.Dir(ds))
	in := func(root, p string) bool {
		rel, _ := filepath.Rel(root, p)
		return rel != ".." && !strings.HasPrefix(rel, "../")
	}
	if in(wd, dd) || in(dd, wd) { // a mount of one folder would then hold both sockets
		return errors.New("docker-guard: BERITE_GUARD_SOCKET and BERITE_GUARD_DBUPDATE_SOCKET must be in separate folders, neither inside the other")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	// The worker's keeps label value "1", so sandboxes left by an older version stay removable.
	for sock, g := range map[string]*dockerguard.Guard{ws: guard("1"), ds: guard("dbupdate", filepath.Join(vulndb, "grype.new"))} {
		go func() { errc <- dockerguard.Serve(ctx, sock, g); cancel() }()
	}
	return errors.Join(<-errc, <-errc)
}

// fileRoots are the CA and key settings the guard may bind: only regular files. A folder there would make every
// file in it readable to guard clients (dbupdate too); it is left out like a missing root, so its binds are refused.
func fileRoots(paths ...string) (out []string) {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			out = append(out, p)
		} else if p != "" {
			slog.Warn("docker-guard: bind root left out, not a regular file", "root", p)
		}
	}
	return out
}

// goModCache checks BERITE_GO_MODCACHE ("" = off): a clean absolute path and, where this process sees it (the guard),
// a Go module cache (it has cache/download). Every subpath of it becomes readable to the sandboxes, so a home dir or
// / must never pass. A path that doesn't exist here passes: the worker doesn't mount it, the guard leaves it out.
func goModCache(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	bad := errors.New("BERITE_GO_MODCACHE: want the absolute host path of a Go module cache (`go env GOMODCACHE`), or unset")
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", bad
	}
	if _, err := os.Stat(p); err != nil {
		return p, nil
	}
	if fi, err := os.Stat(filepath.Join(p, "cache", "download")); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("%w: %s has no cache/download dir", bad, p)
	}
	return p, nil
}

// rescanInterval parses BERITE_RESCAN_INTERVAL: "" = off (0), else a Go duration of at least 1m.
func rescanInterval(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(v); err == nil && d >= scan.MinRescanInterval {
		return d, nil
	}
	return 0, errors.New("BERITE_RESCAN_INTERVAL: want a Go duration of at least 1m (e.g. 24h), or empty for no scheduled rescans")
}

func healthcheck() int {
	host, port, err := net.SplitHostPort(env("BERITE_HTTP_ADDR", "127.0.0.1:8080"))
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c, u := &http.Client{Timeout: 3 * time.Second}, "http://"+net.JoinHostPort(host, port)+"/healthz"
	if sock := os.Getenv("BERITE_GUARD_SOCKET"); sock != "" {
		c.Transport, u = docker.Transport(sock), "http://docker-guard/healthz"
	}
	resp, err := c.Get(u)
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
