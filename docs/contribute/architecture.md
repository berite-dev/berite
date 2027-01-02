---
revision_date: 2027-01-02
hide:
  - toc
---

# Architecture

Berite is one Go binary, `berite`, plus PostgreSQL and a set of scanner images. The binary's first argument picks its role:

| Role | What it does |
|---|---|
| `api` | Serves the landing page, the web app at `/app/`, these docs at `/docs/` and the API at `/v1/` |
| `worker` | Takes scans from the queue, starts the scanner containers, stores findings, runs scheduled rescans |
| `all` | `api` and `worker` in one process, for development |
| `migrate` | Applies the database schema, then exits |
| `dbupdate` | Downloads the vulnerability data, then exits |
| `docker-guard` | The only part with the Docker socket. Passes the worker's and `dbupdate`'s Docker calls on, and checks every container they ask for (see [Security model](../run/security.md#the-docker-socket)) |
| `healthcheck` | Checks a running `api` or `docker-guard`, for Docker's health check |

The api never talks to the scanners. It writes scans into Postgres, the worker picks them up, starts the scanner containers through `docker-guard` and writes the findings back.

![System diagram of Berite: clients, api, PostgreSQL, worker, Docker, the scanner sandboxes and their networks, and dbupdate](../assets/diagrams/system-light.svg#only-light)
![System diagram of Berite: clients, api, PostgreSQL, worker, Docker, the scanner sandboxes and their networks, and dbupdate](../assets/diagrams/system-dark.svg#only-dark)

In words:

- Browsers and CI talk only to the api. It serves the landing page, the app at `/app/`, these docs at `/docs/` and the API at `/v1/`.
- The api writes scans and jobs to PostgreSQL. The worker takes the jobs and starts the scanners through `docker-guard`, the only service with the Docker socket, which refuses any container that isn't a locked-down Berite scanner. The api reaches Docker only through `docker-proxy`, which allows image lookups and nothing else (and, on its own socket, one PostgreSQL 18 volume lookup for `migrate`).
- Code scanners have no network. DAST scanners are on the internal `dast` network with the allow-listed targets. Clone sandboxes are on the internal `git` network and reach their Git server only through `git-proxy`. The cloud scanner is on the internal `cloud` network and reaches the provider APIs only through `cloud-proxy`. The container that downloads images from a registry is on the internal `fetch` network and reaches that registry only through `fetch-proxy`.
- These three proxies let through only the server of the running scan, and between scans nothing listens. The worker writes a small file, the list, and the proxy answers when it is open: `internal/scan/proxylist.go` is the worker's side, `deploy/git-proxy/entrypoint.sh` the proxy's, with the format. On Compose the lists are in memory (`tmpfs` volumes), on Kubernetes on the claim `berite-blobs`. [Security model](../run/security.md#one-server-per-scan) says what this protects.
- The worker's own calls to Git servers, OpenProject, Taiga and the chat go through `git-api-proxy`. It follows a list of the same format, with the servers that have a login.
- Logins an Admin saves in the browser are locked in PostgreSQL for the worker. The api locks them with the public half of `BERITE_CONNECTION_KEY` and can't open them; `internal/connect/` has the lock, the key and the routes. [Security model](../run/security.md#saved-logins) says what this protects.
- With AI assist on, the worker reaches the model's endpoint only through `ai-proxy` on the internal `ai` network, which lets through that one host and port.
- The worker writes each scan's SBOM and SARIF files to the blobs volume; the api reads them for the exports.
- `dbupdate` is the only part that downloads vulnerability data. Scanners read it from the vulndb volume, read-only. [What leaves your network](../run/outbound.md) lists every host.

## A scan, step by step

![Sequence diagram of one scan, from POST /v1/scans to the finished scan, numbered like the list below](../assets/diagrams/scan-steps-light.svg#only-light)
![Sequence diagram of one scan, from POST /v1/scans to the finished scan, numbered like the list below](../assets/diagrams/scan-steps-dark.svg#only-dark)

1. `POST /v1/scans` checks the request and adds a row to the scan table and a job to the queue. The queue is a table in Postgres; there is no separate broker.
2. A worker takes the job and copies what it needs: the tracked files of a folder, a clone of a repository, an image export, or an image downloaded from a registry. For a clone or a download, it first opens the proxy for that one server, and closes it afterwards.
3. It starts each scanner in its own container: read-only root, no capabilities, no network for code scans, a memory cap. See [Security model](../run/security.md).
4. Each scanner's report is turned into findings. A finding's identity is a keyed hash (HMAC with `BERITE_FINGERPRINT_KEY`) of what makes it unique, so the same problem matches across scanners and scans.
5. The worker marks findings new, fixed or reopened, writes the SBOM and SARIF files to `BERITE_BLOB_DIR` and sets the scan to `done`.

## The code

| Path | What |
|---|---|
| `cmd/berite/` | The binary: settings, roles, HTTP routes |
| `internal/scan/` | Scans: one file per feature (`dast.go`, `cloud.go`, `image.go`, `git.go`, `sast.go`…) |
| `internal/auth/` | Who may do what: accounts, sessions, tokens, `berite admin` and the log. The list of routes with their roles is in `cmd/berite/routes.go` |
| `internal/connect/` | Saved Git servers: the kinds and their fields, the lock around a login, the key, taking over `.env`, `/v1/connections`. Never change `testdata/lock-v1-*`: these files are locks as they are in people's databases |
| `internal/queue/` | The Postgres job queue |
| `internal/docker/` | A small Docker Engine API client |
| `internal/dockerguard/` | `docker-guard`: the filtering Docker API proxy |
| `internal/sarif/` | SARIF reading and writing |
| `internal/web/` | HTTP helpers: security headers, host and origin checks |
| `internal/db/` | Database connection and migrations |
| `migrations/` | SQL migrations, embedded in the binary |
| `deploy/<tool>/` | One Dockerfile per scanner image |
| `rules/` | Berite's own code rules for Opengrep |
| `web/app/` | The web app (Vue 3) |
| `web/landing/` | The landing page, no JavaScript |
| `tests/e2e/` | End-to-end tests (Playwright) |

The api and the worker connect to Postgres as two different roles with only the rights they need. Neither owns the tables; `migrate` does.
