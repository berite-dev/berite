---
revision_date: 2027-01-02
---

# Configuration

Berite takes all its settings from environment variables. With Docker Compose you set them in `.env` next to `compose.yaml`, then run `docker compose up -d` so the services pick up the change. With Helm, the chart sets them from your values and two Secrets: see [On Kubernetes](#on-kubernetes).

Compose passes each setting only to the services that use it. The **Service** column says which one reads it. A few settings are not passed through by `compose.yaml` yet; they are marked "not passed by Compose" and keep their default in a Compose install.

This reference lists every `BERITE_*` variable in the code that you can set. Values that hold secrets (tokens, keys, passwords) belong only in `.env`, which should stay `chmod 600`.

## Required

You set these once during the [install](install.md).

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_FINGERPRINT_KEY` | worker | none, required by Compose | The key for finding fingerprints, at least 32 bytes as hex (`openssl rand -hex 32`). Keep it stable and back it up: a new key makes every finding new. |
| `BERITE_SCAN_ROOT` | api, worker, docker-guard | none, required by Compose | Absolute path of the folder whose subfolders you can scan. Mounted read-only at the same path. Without it, folder scans are off. |
| `BERITE_VULNDB_DIR` | worker, dbupdate, docker-guard | none, required by Compose | Absolute path for the vulnerability data (3.6 GB, up to 7 GB during an update). Must belong to `SCAN_UID`. |
| `BERITE_BLOB_DIR` | api, worker, docker-guard | none, required by Compose | Absolute path for each scan's SBOM and SARIF files and for repository clones. Must belong to `SCAN_UID`. |

`.env` also holds settings that only Compose reads:

| Setting | What it does |
|---|---|
| `POSTGRES_PASSWORD` | Password of the database superuser. Only the `db-init` job uses it. |
| `POSTGRES_APP_PASSWORD` | Password of `berite_app`, the role that owns the tables. Only the `migrate` job uses it. |
| `POSTGRES_API_PASSWORD`, `POSTGRES_WORKER_PASSWORD` | Passwords of the roles `api` and `worker` connect as. They can read and write rows but not change the schema. |
| `SCAN_UID`, `SCAN_GID` | The user and group the `worker`, `dbupdate` and `docker-guard` run as: the owner of `BERITE_SCAN_ROOT`. Never root. |
| `DOCKER_GID` | The group that owns the Docker socket (`stat -c %g /var/run/docker.sock`). Only `docker-guard` and `docker-proxy` get it. |
| `DOCKER_SOCKET` | Host path of the Docker socket. Default `/var/run/docker.sock`; for rootless Docker, `$XDG_RUNTIME_DIR/docker.sock`. |
| `BERITE_REGISTRY` | Where Compose gets Berite's own images, not the registry it scans (`BERITE_SCAN_REGISTRY_URL`): `ghcr.io/berite-dev/` in `.env.example`, with the slash at the end. Empty: Compose [builds them](install.md#build-the-images-yourself). |
| `COMPOSE_PROFILES` | Turns on optional parts: `git` for [repository scans](../use/repositories/index.md), `cloud` for [cloud accounts](../use/cloud-accounts.md) and [clusters](../use/kubernetes.md) with their scanners, `ai` for [AI assist](#ai-assist), `openproject` for [Send to OpenProject](#openproject), `taiga` for [Send to Taiga](#taiga), `chat` for [chat alerts](#chat), `registry` for [images from a registry](#images-from-a-registry), `windows` for [Windows VMs](#vms), comma-separated for more than one (`git,cloud,ai`). |

## Server

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_API_TOKEN` | api | empty (off) | The shared token from before 0.18.0. Whoever sends it can do almost everything, past every role, until an Admin switches it off. A new install leaves it empty and uses [accounts and their tokens](../use/accounts.md). |
| `BERITE_ALLOWED_HOSTS` | api | `localhost,127.0.0.1,::1,berite.localhost` | `Host` header values the `/v1` routes and `/mcp` accept; others get `421`. The host of `BERITE_PUBLIC_URL` always works, or `berite.localhost` while that is empty. Add any other name, such as the one a chat server calls. |
| `BERITE_MCP` | api | `off` | The MCP endpoint `/mcp` for coding agents: `off` (answers `404`), `read` (read tools only) or `on` (read tools plus starting and cancelling scans and ignoring findings). Any other value stops the api from starting. See [Connect a coding agent](../use/mcp.md). |
| `BERITE_METRICS_TOKEN` | api | empty (off) | The bearer token for `/metrics`, where Prometheus reads totals. Make it with `openssl rand -hex 32`. Empty: `/metrics` answers `404`. The api refuses to start when it is the same as `BERITE_API_TOKEN`, a webhook secret or `BERITE_CHAT_COMMAND_TOKEN`. See [Monitoring with Prometheus](monitoring.md). |
| `BERITE_SOURCE_URL` | api | `https://github.com/berite-dev/berite` | The source-code link `/v1/meta` returns, as the AGPL asks. Change it if you run a modified version. |
| `BERITE_HTTP_ADDR` | api | `0.0.0.0:8080` in the image, `127.0.0.1:8080` outside it | Address the HTTP server listens on. Compose publishes it on `127.0.0.1:8080` only. Not passed by Compose. |
| `BERITE_WEB_DIR` | api | `/web` in the image, `./web/landing` outside it | Folder of static files served at `/`. Not passed by Compose. |
| `BERITE_SITE` | api | `on` | `off` serves the app only: `/` goes to `/app/`, `/docs/` pages to the same pages on docs.berite.dev, and the landing page, blog and other site pages answer `404`. The Helm chart sets `off`. Not passed by Compose. |
| `BERITE_DOCKER_SOCKET` | api, worker, dbupdate, docker-guard, migrate | `/var/run/docker.sock` | Docker Engine API socket. Compose gives the real socket only to `docker-guard`. It points the worker and `dbupdate` each at their own guard socket, and the api at the `docker-proxy` socket, so the api can only look up images. `migrate` gets a second `docker-proxy` socket that only answers whether the PostgreSQL 18 volume exists. |
| `BERITE_GUARD_SOCKET` | docker-guard | `/run/docker-guard/docker.sock` | Where `docker-guard` serves its filtered Docker API to the worker. Compose sets it. |
| `BERITE_GUARD_DBUPDATE_SOCKET` | docker-guard | `/run/docker-guard-dbupdate/docker.sock` | Where `docker-guard` serves `dbupdate`, the only client that may write the vulnerability data. Must be in another folder than `BERITE_GUARD_SOCKET`, neither folder inside the other. Compose sets it. |
| `BERITE_PG18_VOLUME` | migrate, docker-proxy | `<project>_pg18` in Compose | The PostgreSQL 18 volume `migrate` looks for on an empty database: if it exists, `migrate` stops instead of starting Berite on an empty database. Empty: `migrate` doesn't check. Compose sets it. |

## Scans

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_SCAN_TIMEOUT` | worker | `15m` | Longest a scan may run (a Go duration such as `30m`). A longer scan fails with `timeout`. A large repository can need more: one with 12,000 Python files took about 21 minutes. |
| `BERITE_VULNDB_MAX_AGE` | worker | `48h` | Scans fail with `vulndb_stale` when the last vulnerability data update is older than this. |
| `BERITE_RESCAN_INTERVAL` | api, worker | empty (off) | Rescan every asset whose last finished scan is older than this, for example `24h`. At least `1m`. See [Scheduled rescans](../use/rescans.md). |
| `BERITE_SAST_MIN_SEVERITY` | worker | `medium` | Lowest severity a code finding from Bandit, gosec or Opengrep needs to be stored: `low`, `medium` or `high`. Lower results are only counted. Doesn't apply to SARIF imports, nor to Opengrep's IaC findings (stored at every severity, like Trivy's). |
| `BERITE_LICENSE_DENY` | worker | `BUSL-1.1,SSPL-1.0,Elastic-2.0,Commons-Clause` | Licences that make a medium finding, comma-separated SPDX ids. Empty means the default; a single `,` denies nothing. |
| `BERITE_GO_MODCACHE` | worker, docker-guard | empty (off) | Absolute host path of a Go module cache, the folder `go env GOMODCACHE` prints (for example `/home/you/go/pkg/mod`). The Go code check, the Go reachability check and the licence check then read it read-only, offline, so Go modules whose dependencies are in it are fully checked and their licences are read. Berite never downloads into it: run `go mod download` in a project on the host to fill it. Every scan, including repository and pull request scans, can read every module in it, and a scanned project's `go.mod` can reference any of them, so code-check gaps can quote their constants. Use a cache that holds only the modules of the projects Berite scans, for example `/srv/berite/gomod` filled with `GOMODCACHE=/srv/berite/gomod go mod download` in each project; `docker-guard` refuses a folder without `cache/download`, and Compose refuses to start when the path doesn't exist. |
| `BERITE_IMAGE_MAX_BYTES` | worker | `8589934592` (8 GiB) | Largest container image an image scan takes, checked on the export and on the unpacked layers, and for an [image from a registry](#images-from-a-registry) also on the compressed layers before the download. Bigger fails with `image_too_large`. Not passed by Compose. |
| `BERITE_IMAGE_MAX_FILES` | worker | `500000` | Most files an image's layers may hold together. More fails with `image_too_large`. Not passed by Compose. |

## Web apps (DAST)

Off by default. Read [Web apps](../use/web-apps.md) before you turn it on.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_DAST_TARGETS` | api, worker | empty (off) | Origins (`scheme://host[:port]`) a web app scan may target, comma-separated. Set the same value for both services. |
| `BERITE_DAST_NUCLEI` | api, worker | `detect` | `detect`, or `active` to also send exploit payloads for known vulnerabilities, which can change or delete data: test copies only. Set the same value for both services. See [Web apps](../use/web-apps.md#nucleis-active-checks). |
| `BERITE_DAST_ARTEMIS` | api, worker | `off` | Which Artemis runs a web app scan gets: `off`, `detect` (exposed files, version control folders, directory listings) or `inject` (also SQL injection, path traversal and command injection probes). Set the same value for both services; it also needs `artemis` in `COMPOSE_PROFILES`. See [Web apps](../use/web-apps.md#artemis). |
| `BERITE_DAST_NETWORK` | worker, docker-guard | `berite_dast` | The internal Docker network the web app scanners and their targets join. Compose creates it. |
| `BERITE_DAST_RATE` | worker | `50` | Requests per second of each Nuclei and Artemis run. |
| `BERITE_DAST_MAX_REQUESTS` | worker | `30000` | Requests per Nuclei and Artemis run: each gets this many divided by `BERITE_DAST_RATE` seconds. Over it, the scan fails with `request_cap`. |

## VMs

Linux VMs need no setting: add them in the app. See [VMs](../use/vms.md).

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_VM_WINDOWS` | api, dbupdate | `off` | `on` also takes the reports of Windows VMs, and has `dbupdate` download the data for them. Set the same value for both services; it also needs `windows` in `COMPOSE_PROFILES`. See [Windows](../use/vms.md#windows). |

## Repositories and pull requests

Dormant until you set them. Read [Repositories and pull requests](../use/repositories/index.md) first.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_GITHUB_TOKEN` | worker | empty | Fine-grained GitHub token for private clones and pull request feedback. Empty: public repositories only, no feedback. |
| `BERITE_GITLAB_TOKEN` | worker | empty | GitLab project or group access token, for private clones and merge request feedback. |
| `BERITE_GITLAB_URL` | api, worker, git-api-proxy | `https://gitlab.com` | Your GitLab, `https://host[:port]` with no path. |
| `BERITE_GITHUB_WEBHOOK_SECRET` | api | empty (webhook off) | Secret of the GitHub webhook. Empty: `/v1/hooks/github` answers `404`. |
| `BERITE_GITLAB_WEBHOOK_SECRET` | api | empty (webhook off) | Secret token of the GitLab webhook. Empty: `/v1/hooks/gitlab` answers `404`. |
| `BERITE_GITEA_URL` | api, worker, git-api-proxy | empty (Gitea off) | Your Gitea or Forgejo, `https://host[:port]` with no path, on a host other than github.com and your GitLab's. Set alone, public repositories clone. A certificate from your own CA, or a self-signed one, also needs `BERITE_GIT_CA_FILE`. |
| `BERITE_GITEA_TOKEN` | worker | empty | Access token of Berite's Gitea or Forgejo user, for private clones and pull request feedback. Needs `BERITE_GITEA_URL`. |
| `BERITE_GITEA_WEBHOOK_SECRET` | api | empty (webhook off) | Secret of the Gitea or Forgejo webhook. Empty: `/v1/hooks/gitea` answers `404`. Needs `BERITE_GITEA_URL`. |
| `BERITE_GIT_CA_FILE` | worker, docker-guard | empty | Absolute path, on the server, of a PEM file with the CA certificate that signed your GitLab's, Gitea's or Forgejo's HTTPS certificate, for example `/etc/berite/git-ca.pem`. Covers both: put both CAs in the file if they differ. Needs `BERITE_GITLAB_URL` or `BERITE_GITEA_URL`. Trusted only for the hosts in those two settings, next to the public CAs; github.com, the vulnerability data update and cloud scans never trust it. For gitlab.com, leave `BERITE_GITLAB_URL` empty, or gitlab.com trusts the CA too. Certificates only: a file that also holds a private key is refused. The path must be plain, without `..` or `.`. Compose mounts it read-only at the same path, and a path that doesn't exist stops `docker compose up`. See [A private certificate authority](../use/repositories/index.md#a-private-certificate-authority). |
| `BERITE_PUBLIC_URL` | api, worker | empty | The URL your team opens Berite at, without `/app/`. Empty means `http://berite.localhost:8080`. The [links to choose a password](../use/accounts.md#add-somebody) start with it, and its host is always allowed. Pull request statuses and comments, and [chat alerts and replies](../use/chatops/index.md), link to `<url>/app/#/scans/<id>`, and [OpenProject work packages](../use/openproject.md), [Taiga issues](../use/taiga.md) and the [findings table](../api/findings.md#findings-as-a-table-csv) to `<url>/app/#/findings?f=<id>&status=all`. |
| `BERITE_REPO_MAX_BYTES` | worker | `2147483648` (2 GiB) | Largest repository tree a scan checks out, and the most a folder scan copies of the files Git tracks. Bigger fails with `repo_too_large`. |
| `BERITE_REPO_MAX_FILES` | worker | `300000` | Most files a scanned repository may have. More fails with `repo_too_large`. |
| `BERITE_GIT_NETWORK` | worker, docker-guard | `berite_git` | The internal Docker network clone containers join. Compose creates it. |
| `BERITE_GIT_PROXY` | worker | `http://git-proxy:3128` in Compose | The allow-list proxy clones go through. Compose sets it. |
| `BERITE_PROXY_DIR` | worker | `/run/proxy` in Compose | Where the worker tells the allow-list proxies of clones, cloud scans and registry downloads which server the running scan may reach. Compose and the chart set it. |
| `BERITE_CLONE_DIR` | worker | `$BERITE_BLOB_DIR/clones` in Compose | Where clones live while a scan runs. Must be inside `BERITE_BLOB_DIR` (`docker-guard` refuses clones anywhere else) and not inside `BERITE_SCAN_ROOT`. |

## Cloud accounts

Off until you set credentials. Read [Cloud accounts](../use/cloud-accounts.md) first.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_AWS_ACCESS_KEY_ID`, `BERITE_AWS_SECRET_ACCESS_KEY` | worker | empty (off) | Keys of a read-only IAM user. Set both or neither; half set, the worker refuses to start. |
| `BERITE_AWS_SESSION_TOKEN` | worker | empty | For temporary keys. When they expire, scans fail with `cloud_auth`. |
| `BERITE_AWS_ROLE_ARN` | worker | empty | A role (`arn:aws:iam::<account>:role/<name>`) the scanner assumes with the keys above. |
| `BERITE_AWS_ENDPOINT_URL` | worker | empty (real AWS) | An AWS-compatible API on the cloud network, for tests against an emulator, for example `http://floci:4566`. |
| `BERITE_AZURE_TENANT_ID`, `BERITE_AZURE_CLIENT_ID`, `BERITE_AZURE_CLIENT_SECRET` | worker | empty (off) | A read-only service principal. Set all three or none. |
| `BERITE_AZURE_ENDPOINT_URL` | worker | empty (real Azure) | An Azure-compatible API on the cloud network, for tests against an emulator, for example `https://floci-az:4577`. HTTPS only: the Azure libraries send tokens over TLS only. Needs the three Azure settings above. |
| `BERITE_AZURE_CA_FILE` | worker, docker-guard | empty | Absolute path of the PEM file of that emulator's CA, for example `/etc/berite/floci-az-ca.pem`. Only with `BERITE_AZURE_ENDPOINT_URL`. Azure scans then trust this CA instead of the public ones; no other scan does. |
| `BERITE_GCP_CREDENTIALS_FILE` | worker, docker-guard | empty (off) | Absolute path of a service account key (JSON, `"type": "service_account"`), mode `0400`, owned by `SCAN_UID`. Its `token_uri` must be Google's token endpoint, as in a key Google issues (`https://oauth2.googleapis.com/token`). |
| `BERITE_GCP_ENDPOINT_URL` | worker | empty (real Google Cloud) | A GCP-compatible API on the cloud network, for tests against an emulator, for example `http://floci-gcp:4588`. The key file's `token_uri` must then be under it (`http://floci-gcp:4588/token`). Needs `BERITE_GCP_CREDENTIALS_FILE`. |
| `BERITE_OCI_TENANCY_ID`, `BERITE_OCI_USER_ID`, `BERITE_OCI_REGION` | worker | empty (off) | The tenancy's OCID (`ocid1.tenancy.…`), the OCID of a read-only API key user (`ocid1.user.…`) and the tenancy's home region, for example `us-ashburn-1`. Set these three and `BERITE_OCI_KEY_FILE`, or none. Scans still cover every region the tenancy is subscribed to. |
| `BERITE_OCI_KEY_FILE` | worker, docker-guard | empty (off) | Absolute path of that user's API private key: PEM, RSA, not encrypted, mode `0400`, owned by `SCAN_UID`. Berite works out the fingerprint from it. |
| `BERITE_OCI_ENDPOINT_URL` | worker | empty (real OCI) | An OCI-compatible API on the cloud network, for tests against an emulator, for example `https://floci-oci:4599`. HTTPS only: signed requests never go over plain HTTP. Needs the four OCI settings above. |
| `BERITE_OCI_CA_FILE` | worker, docker-guard | empty | Absolute path of the PEM file of that emulator's CA, for example `/etc/berite/floci-oci-ca.pem`. Only with `BERITE_OCI_ENDPOINT_URL`. OCI scans then trust this CA instead of the public ones; no other scan does. |
| `BERITE_K8S_URL`, `BERITE_K8S_CLUSTER` | worker | empty (off) | The API server of the [Kubernetes cluster](../use/kubernetes.md) to scan, for example `https://10.0.0.5:6443`, and the name its findings are kept under. Set these two and the two files below, or none. |
| `BERITE_K8S_TOKEN_FILE`, `BERITE_K8S_CA_FILE` | worker, docker-guard | empty (off) | Absolute paths of a read-only service account token (mode `0400`, owned by `SCAN_UID`) and of the cluster's CA certificate (PEM). |
| `BERITE_CLOUD_MIN_INTERVAL` | api | `1h` | No new cloud scan of a provider within this long after its last one finished; `0` turns it off. Cluster scans don't wait. Not passed by Compose. |
| `BERITE_CLOUD_NETWORK` | worker, docker-guard | `berite_cloud` | The internal Docker network the cloud scanner joins. Compose creates it. |
| `BERITE_CLOUD_PROXY` | worker | `http://cloud-proxy:3128` in Compose | The allow-list proxy the cloud scanner goes through. A provider with an endpoint setting doesn't use it. |

An endpoint setting is only a scheme, a host and a port from 1 to 65535 (or none): no path, query, user or fragment. It is for an emulator container on `BERITE_CLOUD_NETWORK`: that provider's scans reach it directly, never through `cloud-proxy`. Nothing outside that network can be reached, so a real cloud endpoint or a store on your LAN fails the scan with `cloud_unreachable`. Every container attached to that network can be reached by those scans. The worker refuses to start when an endpoint setting has the wrong form or lacks its credentials, when `BERITE_AZURE_CA_FILE` or `BERITE_OCI_CA_FILE` is set without its endpoint setting or holds no PEM certificate, when the GCP key file is not a service account key or its `token_uri` is neither Google's (`https://oauth2.googleapis.com/token`) nor, with `BERITE_GCP_ENDPOINT_URL`, under that endpoint, or when only some OCI settings are set, an OCID or the region has the wrong form, or the OCI key file is not an unencrypted PEM RSA private key. The messages are in [Troubleshooting](troubleshooting.md#the-worker-or-api-doesnt-start).

## Images from a registry

Off until you set `BERITE_SCAN_REGISTRY_URL` (`BERITE_REGISTRY` is where Compose gets Berite's own images). Then Berite scans the images you list from your Harbor, Gitea or Forgejo registry, or from [AWS, Azure or Oracle](../use/registries.md#aws-azure-and-oracle). Read [Images from a container registry](../use/registries.md) first: it needs a login that can only read, and each line must name the tag you deploy. Docker Compose only.

A download container fetches each image. It reaches the registry only through `fetch-proxy`, which lets through the host and port of `BERITE_SCAN_REGISTRY_URL` and `BERITE_SCAN_REGISTRY_STORAGE_URL`, for AWS ECR also [two more AWS hosts](outbound.md#every-destination), and nothing else. Turn it on with `registry` in your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,registry` (a second line replaces the first).

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_SCAN_REGISTRY_URL` | api, worker | empty (off) | The registry's address, `https://host[:port]` with no path, for example `https://harbor.example.com`. For Forgejo, the address in its `ROOT_URL`. For AWS ECR, `https://<account ID>.dkr.ecr.<region>.amazonaws.com`. `http://`, a path, a user name or password, a query and a fragment are refused. |
| `BERITE_SCAN_REGISTRY_IMAGES` | api, worker | empty | The images to watch: at most 100 lines `<project>/<image>:<tag>` (Gitea and Forgejo: `<owner>/<image>:<tag>`, in lower case), comma-separated, without the registry's address, for example `tools/app:stable,tools/api:v2.*`. With `*` or `?` in the tag, Berite takes the matching tag that was pushed last. This works only on Harbor, Gitea and Forgejo. A line without a tag is refused. Needs `BERITE_SCAN_REGISTRY_URL`. |
| `BERITE_SCAN_REGISTRY_USER`, `BERITE_SCAN_REGISTRY_PASSWORD` | worker | empty | The login. Harbor: the name and secret of the robot account. The name has a `$`, so put it in single quotes: `'robot$tools+berite'`. Gitea and Forgejo: a user's name and its token with only `read:package`. AWS ECR: the ID (`AKIA…`) and the secret of an IAM user's access key. Set both or neither; half set, the worker refuses to start. Only the worker gets them, and passes them to the download container in a file that exists only while it runs. They are never logged, stored or returned by the API. |
| `BERITE_SCAN_REGISTRY_CA_FILE` | worker, docker-guard | empty | Absolute path, on the server, of a PEM file with the CA certificate that signed the registry's HTTPS certificate, for example `/etc/berite/registry-ca.pem`. Trusted only for downloads from the registry and its storage, next to the public CAs. Leave it empty for AWS ECR. Needs `BERITE_SCAN_REGISTRY_URL`. Certificates only: a file that also holds a private key is refused. Compose mounts it read-only at the same path. |
| `BERITE_SCAN_REGISTRY_STORAGE_URL` | api, worker | empty | Only if the registry sends downloads on to another host, such as its S3 storage: that host's `https://host[:port]`. Leave it empty for AWS ECR. See [If the registry stores images in S3](../use/registries.md#if-the-registry-stores-images-in-s3). |
| `BERITE_FETCH_NETWORK` | worker, docker-guard | `berite_fetch` | The internal Docker network the download container joins. Compose creates it. |
| `BERITE_FETCH_PROXY` | worker | `http://fetch-proxy:3128` in Compose | The allow-list proxy downloads go through. Compose sets it. |

**What leaves your machine:** requests for the listed images, with the login, to your registry. For AWS ECR, a request signed with the access key goes to AWS's API first, and the registry gets the password from its answer. The key's secret is never sent. The hosts are listed in [What leaves your network](outbound.md).

## AI assist

Off until you set `BERITE_AI_BASE_URL` and `BERITE_AI_MODEL`. Then the **Explain**, **Suggest a fix** and **Triage hint** buttons of a finding ask a model you choose, through any OpenAI-compatible API: a local Ollama, a model server on your network or a hosted one ([which servers work](../use/ai-assist.md#which-servers-work), with an Ollama example). The answers are suggestions only: they never change a finding.

The worker reaches the model only through `ai-proxy`, which lets through the host and port of `BERITE_AI_BASE_URL` and nothing else. Turn it on with `ai` in your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,ai` (a second line replaces the first).

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_AI_BASE_URL` | api, worker, ai-proxy | empty (off) | Base URL of an OpenAI-compatible API, ending in `/v1`, for example `http://<ollama-host>:11434/v1`. Its host must be a name or an IPv4 address. |
| `BERITE_AI_MODEL` | api, worker | empty | The model the endpoint serves, for example `gemma4:e4b`. Required with `BERITE_AI_BASE_URL`. |
| `BERITE_AI_API_KEY` | worker | empty | Sent as a bearer token, for endpoints that need one. Only the worker gets it; it is never logged or returned by the API. |
| `BERITE_AI_MONTHLY_TOKENS` | api, worker | `1000000` | Most prompt and completion tokens per calendar month (UTC). Once reached, the buttons refuse until the 1st. |
| `BERITE_AI_TIMEOUT` | api, worker | `180s` | Longest wait for one answer, a Go duration. Local models on a CPU are slow. Keep it under `1h`: `ai-proxy` closes a connection that is silent for longer. |
| `BERITE_AI_PROXY` | worker | `http://ai-proxy:3128` | The proxy the worker's AI calls go through. Not passed by Compose. |
| `BERITE_AI_PR_NOTES` | worker | `off` | `on`: each of the top 5 new findings in a pull or merge request comment gets a triage hint ([AI hints in the comment](../use/repositories/index.md#ai-hints-in-the-comment)). It sends the new findings of every pull request without a click, so it has its own switch. Needs AI assist on: with `on` and no `BERITE_AI_BASE_URL`, the worker doesn't start. |

**What leaves your machine:** for each button you press, one request to that endpoint with the finding's facts (kind, title, severity, rule, CWE, file and line, package and versions) and up to 20 lines of code above and below it, with secrets masked. Never whole files, other findings, settings or tokens. Over `http://` the request and the key travel unencrypted, so use `https://` for any endpoint that isn't on this machine or your own network. The endpoint is listed in [What leaves your network](outbound.md).

## OpenProject

Off until you set `BERITE_OPENPROJECT_URL`. Then **Send to OpenProject** on a finding creates one work package in an OpenProject project you pick. Read [Send to OpenProject](../use/openproject.md) first: it needs a dedicated OpenProject user with the Member role in those projects, and that user's API token.

The worker reaches OpenProject only through `git-api-proxy`, which lets through the host and port of `BERITE_OPENPROJECT_URL` and nothing else. Turn it on with `openproject` in your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,openproject`; `git` starts it too.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_OPENPROJECT_URL` | api, worker, git-api-proxy | empty (off) | Your OpenProject, `https://host[:port]` with no path, for example `https://openproject.example.org`. `http://`, a path (OpenProject under a sub-path), a user name or password, a query and a fragment are refused. |
| `BERITE_OPENPROJECT_TOKEN` | worker | empty | The API token of Berite's OpenProject user. Needs `BERITE_OPENPROJECT_URL`. Only the worker gets it; it is never logged, stored or returned by the API. |
| `BERITE_OPENPROJECT_CA_FILE` | worker | empty | Absolute path, on the server, of a PEM file with the CA certificate that signed your OpenProject's HTTPS certificate, for example `/etc/berite/openproject-ca.pem`. Trusted only for OpenProject's host, next to the public CAs. Needs `BERITE_OPENPROJECT_URL`; refused for `openproject.com` hosts, whose certificates are public. Certificates only: a file that also holds a private key is refused. Compose mounts it read-only at the same path. |

Send to OpenProject gives the worker a third database connection: a worker `DATABASE_URL` of your own needs `pool_max_conns=4` or more, or the worker doesn't start. The one Compose builds has it.

**What leaves your machine:** for each click, one work package with the finding's severity, kind, title, rule ids, location, fixed-in versions, vulnerability ids, CWE, asset and a link to it in Berite (from `BERITE_PUBLIC_URL`). Never code, evidence, descriptions or secrets. The full list is in [What's sent](../use/openproject.md#whats-sent). The host is listed in [What leaves your network](outbound.md).

## Taiga

Off until you set `BERITE_TAIGA_URL`. Then **Send to Taiga** on a finding creates one issue in a Taiga project you pick. Read [Send to Taiga](../use/taiga.md) first: it needs a dedicated Taiga user with a `Berite` role in those projects, and an application token of that user. OpenProject and Taiga may both be on.

The worker reaches Taiga only through `git-api-proxy`, which lets through the host and port of `BERITE_TAIGA_URL` and nothing else. Turn it on with `taiga` in your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,taiga`; `git` or `openproject` starts it too.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_TAIGA_URL` | api, worker, git-api-proxy | empty (off) | Your Taiga, `https://host[:port]` with no path, for example `https://taiga.example.org`. `http://`, a path (Taiga under a sub-path, `TAIGA_SUBPATH`), a user name or password, a query and a fragment are refused. |
| `BERITE_TAIGA_TOKEN` | worker | empty | The application token of Berite's Taiga user. Needs `BERITE_TAIGA_URL`. Only the worker gets it; it is never logged, stored or returned by the API. |
| `BERITE_TAIGA_CA_FILE` | worker | empty | Absolute path, on the server, of a PEM file with the CA certificate that signed your Taiga's HTTPS certificate, for example `/etc/berite/taiga-ca.pem`. Trusted only for Taiga's host, next to the public CAs. Needs `BERITE_TAIGA_URL`; refused for `taiga.io` hosts, whose certificates are public. Certificates only: a file that also holds a private key is refused. Compose mounts it read-only at the same path. |

Send to Taiga uses the same worker connection as Send to OpenProject: a worker `DATABASE_URL` of your own needs `pool_max_conns=4` or more.

**What leaves your machine:** for each click, one issue with the finding's severity, kind, title, rule ids, location, fixed-in versions, vulnerability ids, CWE, asset and a link to it in Berite (from `BERITE_PUBLIC_URL`), plus the tag `berite-<finding id>`. Never code, evidence, descriptions or secrets. The full list is in [What's sent](../use/taiga.md#whats-sent). The host is listed in [What leaves your network](outbound.md).

## Chat

Off until you set `BERITE_CHAT`. Then Berite posts an alert to one Mattermost or Zulip channel, or one Matrix room, when a scan finds new critical or high findings, and answers `status` and `scan` commands from the channels or rooms you list. Read [Chat alerts and commands](../use/chatops/index.md) first: it needs a webhook and a slash command (Mattermost), two bots (Zulip) or a bot account and an unencrypted room (Matrix), and, for Zulip, a reverse proxy rule.

The worker reaches the chat server only through `git-api-proxy`, which lets through the host and port of `BERITE_CHAT_URL` and nothing else. Turn it on with `chat` in your existing `COMPOSE_PROFILES` line, for example `COMPOSE_PROFILES=git,chat`; `git` and `openproject` start it too. Mattermost and Zulip commands come in through your reverse proxy at `/v1/hooks/mattermost` or `/v1/hooks/zulip`, so the api needs no way out. On Matrix nothing comes in: the worker reads the listed rooms from the homeserver, through `git-api-proxy` too.

| Setting | Service | Default | What it does |
|---|---|---|---|
| `BERITE_CHAT` | api, worker | empty (off) | `mattermost`, `zulip` or `matrix`: one chat server per install. Every other `BERITE_CHAT_*` setting needs it. |
| `BERITE_CHAT_URL` | api, worker, git-api-proxy | empty | The chat server, `https://host[:port]` with no path, for example `https://chat.example.org`. On Matrix, the homeserver's address for clients, for example `https://matrix.example.org`, not the server name in user ids. Required with `BERITE_CHAT`. `http://`, a path, a user name or password, a query and a fragment are refused. |
| `BERITE_CHAT_ALERT_TOKEN` | worker | empty (no alerts) | Mattermost: the 26 lower-case letters and digits at the end of the incoming webhook's URL. Zulip: the API key of the incoming webhook bot, 32 letters and digits. Matrix: the bot's access token, 16 to 1024 letters, digits and `. _ ~ + / = -`; it sends the alerts and reads the commands. Only the worker gets it; it is never logged, stored or returned by the API. |
| `BERITE_CHAT_ALERT_BOT` | worker | empty | Zulip only, required with the alert token: the incoming webhook bot's email, for example `berite-alerts-bot@chat.example.org`. |
| `BERITE_CHAT_ALERT_CHANNEL` | worker | empty | Zulip, required with the alert token: the name of the channel alerts go to, at most 60 characters. The topic is always `Berite alerts`. Matrix: the alert room's id, which starts with `!`; empty for no alerts. A Mattermost webhook posts only to its own channel, so Mattermost refuses this setting. |
| `BERITE_CHAT_CA_FILE` | worker | empty | Absolute path, on the server, of a PEM file with the CA certificate that signed the chat server's HTTPS certificate, for example `/etc/berite/chat-ca.pem`. Trusted only for the chat server, next to the public CAs. Certificates only: a file that also holds a private key is refused. Compose mounts it read-only at the same path. |
| `BERITE_CHAT_COMMAND_TOKEN` | api | empty (no commands) | Mattermost: the slash command's token, 26 lower-case letters and digits. Zulip: the outgoing webhook bot's token (the `token=` line of its zuliprc, not its API key), 32 letters and digits. Only the api gets it. Matrix refuses it: the worker reads commands with `BERITE_CHAT_ALERT_TOKEN`. |
| `BERITE_CHAT_SIGNING_KEY` | api | empty | Mattermost only, required with the command token: `AsymmetricSigningPublicKey` from `<BERITE_CHAT_URL>/api/v4/config/client?format=old`. Berite checks with it that each command comes from the user and channel it names. It is a public key, not a secret. |
| `BERITE_CHAT_CHANNELS` | api, worker | empty | Required with the command token: the ids of the channels commands may come from, comma-separated. Mattermost channel ids (26 lower-case letters and digits), Zulip channel ids (numbers) or Matrix room ids (starting with `!`). On Matrix, with the token, they turn commands on; list at most 100 rooms, since a sync with news from more is refused. Anyone in these channels or rooms may ask for any repository scan's status. |
| `BERITE_CHAT_USERS` | api, worker | empty (nobody may scan) | The ids of the users who may start scans, comma-separated: Mattermost user ids, Zulip user ids, or Matrix user ids such as `@alice:example.org`, in lower case and on the bot's own server. Never names, which users can change. |

`BERITE_PUBLIC_URL` gives the alerts and replies their link to the scan; the api reads it too. For Mattermost and Zulip, add the host name the chat server calls to `BERITE_ALLOWED_HOSTS`.

Alerts run on the worker's third database connection, which OpenProject also uses: a worker `DATABASE_URL` of your own needs `pool_max_conns=4` or more.

**What leaves your machine:** for each scan with new critical or high findings, one message with the scan id, what was scanned, and the severity, title and location of at most 5 of them, plus a link to Berite. Command replies carry a repository scan's state and counts. On Matrix the worker also asks the homeserver for the listed rooms' new messages. Never code, evidence, descriptions or secrets. The full list is in [What's sent](../use/chatops/index.md#whats-sent). The host is listed in [What leaves your network](outbound.md).

## Scanner images

The worker starts these images for each scan, and `docker-guard` starts no others. Compose downloads or builds them and sets each variable for both, so you only change them when you build your own image. With `BERITE_REGISTRY` set, each default below starts with it. Each must match the image of the Compose service with the same scanner name. The worker never pulls these images: a missing one fails the scan with `sandbox_error`.

| Setting | Compose default |
|---|---|
| `BERITE_GITLEAKS_IMAGE` | `berite-gitleaks:8.30.1-b1` |
| `BERITE_BETTERLEAKS_IMAGE` | `berite-betterleaks:2.0.3-b1` |
| `BERITE_SYFT_IMAGE` | `berite-syft:1.58.0-b1` |
| `BERITE_GRYPE_IMAGE` | `berite-grype:0.124.0-b1` (also used by `dbupdate`) |
| `BERITE_OSV_IMAGE` | `berite-osv-scanner:2.8.1-b1` |
| `BERITE_TRIVY_IMAGE` | `berite-trivy:0.77.0-b1` |
| `BERITE_GRANT_IMAGE` | `berite-grant:0.8.1-b1` |
| `BERITE_BANDIT_IMAGE` | `berite-bandit:1.9.4-b2` |
| `BERITE_GOSEC_IMAGE` | `berite-gosec:2.31.0-b1` |
| `BERITE_OPENGREP_IMAGE` | `berite-opengrep:2.2.0-b1` |
| `BERITE_GOVULNCHECK_IMAGE` | `berite-govulncheck:1.11.0` |
| `BERITE_ZAP_IMAGE` | `berite-zap:2.17.1-b2` |
| `BERITE_NUCLEI_IMAGE` | `berite-nuclei:3.11.1-b2` |
| `BERITE_ARTEMIS_IMAGE` | `berite-artemis:4.0.0-b7` (only with `artemis` in `COMPOSE_PROFILES`) |
| `BERITE_VULS_IMAGE` | `berite-vuls:0.43.0-b1` (only with `windows` in `COMPOSE_PROFILES`; also used by `dbupdate`) |
| `BERITE_GIT_IMAGE` | `berite-git:2.56.1` |
| `BERITE_PROWLER_IMAGE` | `berite-prowler:5.55.0-b1` (only with `cloud` in `COMPOSE_PROFILES`) |
| `BERITE_KUBESCAPE_IMAGE` | `berite-kubescape:4.0.23-b1` (only with `cloud` in `COMPOSE_PROFILES`) |
| `BERITE_FETCH_IMAGE` | `berite-fetch:0.22.1-b5`, which downloads [images from a registry](#images-from-a-registry) (only with `registry` in `COMPOSE_PROFILES`) |

`BERITE_OPENGREP_RULES` (worker, not passed by Compose) mounts a folder of code rules over the image's own, for rule development; see [Adding a code rule](../contribute/rules.md).

## Database

`DATABASE_URL` is the PostgreSQL connection string. Compose builds one per service from the passwords above, so you don't set it yourself in a Compose install.

Compose also sets `BERITE_PROXY_ROLE` on the proxy containers itself, gives `ai-proxy` only `BERITE_AI_BASE_URL`, and `git-api-proxy` only the Git host URLs, `BERITE_OPENPROJECT_URL`, `BERITE_TAIGA_URL` and `BERITE_CHAT_URL`. Leave them alone.

## On Kubernetes

The Helm chart sets each service's environment from three places: your values files, Secret `berite-env` and Secret `berite-files`. [Change settings](helm/settings.md) shows how to change each one.

### Values

Every value is checked by the chart's `values.schema.json`; the defaults are in `deploy/helm/berite/values.yaml`.

| Value | Sets |
|---|---|
| `api.allowedHosts` | `BERITE_ALLOWED_HOSTS` |
| `api.mcp` | `BERITE_MCP` |
| `api.sourceURL` | `BERITE_SOURCE_URL` |
| `api.ingressFrom` | Who may reach the api on port 8080, as NetworkPolicy `from` entries. Empty: any pod. If you set it and use [Prometheus](monitoring.md), Prometheus' namespace must be on the list. |
| `worker.scanTimeout` | `BERITE_SCAN_TIMEOUT` |
| `worker.rescanInterval` | `BERITE_RESCAN_INTERVAL` (api and worker) |
| `worker.sastMinSeverity` | `BERITE_SAST_MIN_SEVERITY` |
| `worker.licenseDeny` | `BERITE_LICENSE_DENY` |
| `worker.vulndbMaxAge` | `BERITE_VULNDB_MAX_AGE` |
| `worker.repoMaxBytes`, `worker.repoMaxFiles` | `BERITE_REPO_MAX_BYTES`, `BERITE_REPO_MAX_FILES` |
| `worker.publicURL` | `BERITE_PUBLIC_URL` |
| `scanRoot.existingClaim` | `BERITE_SCAN_ROOT`: the claim, mounted read-only. Empty: folder scans are off. |
| `git.enabled` | Lets the worker use `git-api-proxy`, for comments on pull requests and the [token check](outbound.md#the-token-check). Clones work without it. |
| `git.gitlabURL`, `git.giteaURL` | `BERITE_GITLAB_URL`, `BERITE_GITEA_URL` |
| `openproject.enabled` | Lets the worker use `git-api-proxy` and gives it `BERITE_OPENPROJECT_TOKEN`. |
| `openproject.url` | `BERITE_OPENPROJECT_URL` |
| `taiga.enabled` | Lets the worker use `git-api-proxy` and gives it `BERITE_TAIGA_TOKEN`. |
| `taiga.url` | `BERITE_TAIGA_URL` |
| `chat.server`, `chat.url` | `BERITE_CHAT`, `BERITE_CHAT_URL`. A URL lets the worker use `git-api-proxy`. |
| `chat.alertBot`, `chat.alertChannel`, `chat.signingKey`, `chat.channels`, `chat.users` | `BERITE_CHAT_ALERT_BOT`, `BERITE_CHAT_ALERT_CHANNEL`, `BERITE_CHAT_SIGNING_KEY`, `BERITE_CHAT_CHANNELS`, `BERITE_CHAT_USERS` |
| `cloud.enabled`, `cloud.providers` | Nothing any more: the keys in `berite-env` and `berite-files` are enough. They remain so that older values files still work. |
| `cloud.awsEndpointURL`, `cloud.azureEndpointURL`, `cloud.gcpEndpointURL`, `cloud.ociEndpointURL` | `BERITE_AWS_ENDPOINT_URL`, `BERITE_AZURE_ENDPOINT_URL`, `BERITE_GCP_ENDPOINT_URL`, `BERITE_OCI_ENDPOINT_URL` |
| `cloud.ociRegion` | `BERITE_OCI_REGION` |
| `cloud.k8sURL`, `cloud.k8sCluster` | `BERITE_K8S_URL`, `BERITE_K8S_CLUSTER` |
| `cloud.emulators` | The pods an emulator runs in, which cloud scans may reach. |
| `ai.enabled` | Lets `ai-proxy` through to the host in `ai.baseURL`. |
| `ai.baseURL`, `ai.model`, `ai.monthlyTokens`, `ai.timeout`, `ai.prNotes` | `BERITE_AI_BASE_URL`, `BERITE_AI_MODEL`, `BERITE_AI_MONTHLY_TOKENS`, `BERITE_AI_TIMEOUT`, `BERITE_AI_PR_NOTES` |
| `dast.targets` | `BERITE_DAST_TARGETS`, and the pods web app scans may reach. |
| `dast.nuclei`, `dast.artemis`, `dast.rate`, `dast.maxRequests` | `BERITE_DAST_NUCLEI`, `BERITE_DAST_ARTEMIS`, `BERITE_DAST_RATE`, `BERITE_DAST_MAX_REQUESTS` |
| `vm.windows` | `BERITE_VM_WINDOWS` |
| `files.*` | The `BERITE_*_FILE` settings, from Secret `berite-files`: see [Add a file](helm/settings.md#add-a-file). |
| `images.*` | The `BERITE_*_IMAGE` settings, as `repository@digest`. |
| `sandbox.userNamespaces` | `BERITE_SANDBOX_USERNS`: every scanner pod runs in its own user namespace (`hostUsers: false`). Needs containerd 2.0 or later, Linux 6.3 or later and idmap mounts. |
| `dbupdate.schedule` | When the daily vulnerability data update runs. |

The rest are for the chart itself: `storage` and `postgres` size the claims, `externalDatabase` points Berite at your own PostgreSQL, `quota` sizes the ResourceQuota, `sandbox.maxDeadlineSeconds` caps how long a scanner pod may run, and `podSecurity`, `kubeAPI` and `clusterDNS` describe the cluster.

### Secret `berite-env`

The chart reads these keys from `berite-env`, and passes each one only to the pods that need it:

- `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, `POSTGRES_API_PASSWORD`, `POSTGRES_WORKER_PASSWORD`;
- `BERITE_FINGERPRINT_KEY`;
- `BERITE_API_TOKEN`, only while old scripts need the [shared token](../use/accounts.md#the-shared-token);
- `BERITE_METRICS_TOKEN`;
- `BERITE_GITHUB_TOKEN`, `BERITE_GITLAB_TOKEN`, `BERITE_GITEA_TOKEN` and the three `*_WEBHOOK_SECRET` keys;
- `BERITE_AWS_ACCESS_KEY_ID`, `BERITE_AWS_SECRET_ACCESS_KEY`, `BERITE_AWS_SESSION_TOKEN`, `BERITE_AWS_ROLE_ARN`, `BERITE_AZURE_TENANT_ID`, `BERITE_AZURE_CLIENT_ID`, `BERITE_AZURE_CLIENT_SECRET`, `BERITE_OCI_TENANCY_ID`, `BERITE_OCI_USER_ID`;
- `BERITE_AI_API_KEY`, `BERITE_OPENPROJECT_TOKEN`, `BERITE_TAIGA_TOKEN`, `BERITE_CHAT_ALERT_TOKEN` and `BERITE_CHAT_COMMAND_TOKEN`.

The first five are required; with your own PostgreSQL, `POSTGRES_PASSWORD` isn't used. Other keys in the Secret are ignored.

### Set by the chart

The chart sets these itself; leave them alone. `BERITE_SANDBOX` set to `kubernetes` makes the worker and `dbupdate` start scanners as pods, with `BERITE_SANDBOX_CLIENT`, `BERITE_SANDBOX_NAMESPACE`, `BERITE_NODE_NAME` and `BERITE_SCAN_ROOT_CLAIM` to say who and where. The worker sets `BERITE_STDOUT` and `BERITE_STDERR` in each scanner pod. `BERITE_SITE=off` makes the api serve the app only. The data folders, the proxies and the networks (`git`, `cloud` and `dast`, which are NetworkPolicies here) are fixed.

Not available on Kubernetes: `BERITE_GO_MODCACHE` and `BERITE_OPENGREP_RULES` (the worker refuses to start with them), the image scan settings, the settings for [images from a registry](#images-from-a-registry), and `BERITE_CLOUD_MIN_INTERVAL`, which keeps its default.
