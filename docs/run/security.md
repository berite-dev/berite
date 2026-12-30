---
revision_date: 2026-12-30
---

# Security model

Berite runs other people's software (the scanners) against your code, and some of that code may be hostile. The design assumes a scanner can be tricked by what it reads, and limits what a tricked scanner can do.

## The scanner sandbox

The worker starts every scanner as its own container with these settings, set in code for every scan:

- **No network** for code, dependency, secret, license and image scans. The web app, repository-clone and cloud scanners are the exceptions, and so is the container that downloads images from a registry; each joins its own internal network, described below.
- **Read-only root file system**, with a small `tmpfs` at `/tmp` for the scanners that need scratch space. The secret scanners get none.
- **No Linux capabilities** (`cap_drop: ALL`) and **no privilege escalation** (`no-new-privileges`).
- **Not root**: the scanner runs as `SCAN_UID`, the owner of the scan root. Artemis runs as its image's own non-root user (uid 65532), which its PostgreSQL needs.
- **Limits**: 1 GiB of memory and no swap (4 GiB for the cloud scanner and Artemis), 2 CPUs and 256 processes (1024 for the cloud scanner and Artemis). A scanner that runs out of memory fails the scan with `scanner_oom`, except Gitleaks, Betterleaks, Syft (not in an image scan), OSV-Scanner, govulncheck, Opengrep and Trivy's crypto check of an image. These leave a coverage gap instead: for [secrets](../use/coverage-gaps.md#secrets-not-fully-checked), [dependencies](../use/coverage-gaps.md#vulnerabilities-not-checked), [reachability](../use/coverage-gaps.md#reachability-not-checked), [code](../use/coverage-gaps.md#code-not-checked) or [crypto](../use/crypto.md#when-the-check-cant-run) (see [Troubleshooting](troubleshooting.md)). So does gosec when only a process inside it is killed.
- **Read-only input**: the folder, image export or SBOM it scans, and the vulnerability data, are mounted read-only.
- **Pinned images only**: the worker starts only the images named in its settings, which Compose downloads from `ghcr.io/berite-dev` or builds, both from the same pinned sources. An image you ask Berite to scan is never started and never loaded into Docker. The worker itself never connects to a registry: if you [set one up](../use/registries.md), a separate download container fetches the image as a file, and its proxy lets it reach only the hosts listed for that registry under [What leaves your network](outbound.md).

`docker-guard` checks these settings on every container before Docker creates it; see [The Docker socket](#the-docker-socket).

Betterleaks can check whether a key it found still works by sending the key to its provider. Berite turns that off, and its sandbox has no network anyway, so no secret leaves your machine (see [Secrets](../use/checks.md#secrets)).

### The scanners that get a network

| Scanner | Network | What it can reach |
|---|---|---|
| Web app scanners (ZAP, Nuclei, Artemis) | `berite_dast`: internal, and its gateway has no address | Only containers on that network. Before each scan, the worker checks that every other container there is an allow-listed target and refuses to scan if not. The host and its ports are unreachable. Artemis sends every request through a proxy in its own sandbox that refuses any origin but the target's, and its database and queue listen only inside that sandbox. |
| Repository clone (git) | `berite_git`: internal, gateway without an address | Only `git-proxy`, which lets through `github.com`, your GitLab host and your Gitea host. git reads your provider token from a read-only file in this sandbox. On GitHub, the proxy refuses `api.github.com`, so the token can't reach the API from there. On GitLab and Gitea, the API is on the clone host, so it can. With `BERITE_GIT_CA_FILE`, git trusts that CA for your GitLab and Gitea hosts only; for github.com it keeps the public CAs alone. Give the token only the scopes in [Tokens](../use/repositories/index.md#tokens): read-only for cloning, plus the check scopes only if you want pull and merge request checks. |
| Cloud and cluster scanners (Prowler, Kubescape) | `berite_cloud`: internal, gateway without an address | Only `cloud-proxy`, which lets through the cloud provider's API hosts for the providers you configured, and exactly the host and port of `BERITE_K8S_URL`. No cloud metadata endpoint. Some of those hosts serve every customer of the provider: S3 on AWS, and Object Storage, vault management and identity domains on OCI. A tricked cloud scanner could still send data to someone else's bucket there. |
| Image download (container registry) | `berite_fetch`: internal, gateway without an address | Only `fetch-proxy`, which lets through exactly the host and port of `BERITE_SCAN_REGISTRY_URL`, and of `BERITE_SCAN_REGISTRY_STORAGE_URL` if set. For AWS ECR, these are also the region's ECR API and the one S3 bucket with its images. The container reads the registry's login from a read-only file, so [create one that can only read](../use/registries.md#1-create-a-login-that-can-only-read). It writes the image to a file and never unpacks or starts it. The scanners that read the file have no network. |

The worker checks that each of these networks exists and is `internal` before it uses it. If not, the scan fails (`dast_network`, `git_network`, `cloud_network`, or `registry_not_configured` for downloads).

## The Docker socket

Whoever controls the Docker socket controls the machine. In Berite, only one small service holds it: `docker-guard`. It has no network, a read-only root file system and no capabilities, and it runs as `SCAN_UID`.

- The `worker` and `dbupdate` reach Docker only through the guard, each on its own socket. It passes only the calls they need: create, start, wait for, read the logs of and remove a scanner container, and look up or export an image. Start, logs and remove work only on containers created through the same socket.
- The `api` reaches Docker only through `docker-proxy`. For image scans it asks whether an image exists: the proxy passes `GET /images/{name}/json` and answers `403` to everything else.
- The `migrate` job gets its own `docker-proxy` socket. On an empty database it asks whether the project's PostgreSQL 18 volume exists: the proxy passes exactly `GET /volumes/<project>_pg18` and answers `403` to everything else.

The guard checks every container before Docker creates it. It refuses a container that:

- uses an image that isn't one of Berite's scanner images;
- runs as root, or asks for more rights: capabilities, privileged mode, host namespaces, devices, a writable root file system or privilege escalation;
- joins any network except none or one of Berite's four internal scan networks. Only the download image may join `berite_fetch`, and it may join nothing else;
- mounts anything outside the scan root, the vulnerability data and the scan results, or mounts the scan root writable;
- mounts the vulnerability data writable. Only `dbupdate`'s socket allows one folder, where it imports a new database, and the worker never sees that socket;
- has no memory, process or CPU limit, or one above the caps (4 GiB, 1024 processes, 2 CPUs).

It refuses every other Docker call too, such as exec, attach, pulling or building an image, and listing your containers. A refused call gets `403` and a line in the guard's log; see [Troubleshooting](troubleshooting.md#a-scan-fails-with-docker-guard).

The guard itself still holds the socket, so an attacker who found a flaw in it would control Docker. That's why we still recommend [rootless Docker](prerequisites.md#rootless-docker). There, a scanner's user maps to an unprivileged user on the host. A container that got past a flaw in the guard and mounted `/` would see your files only as `nobody`, and couldn't open the Docker socket.

## On Kubernetes

The Helm chart keeps the same sandbox rules, with Kubernetes' own tools instead of Docker's. There is no Docker socket anywhere.

- **Each scanner runs in its own pod**, created by the worker (or `dbupdate`) and deleted when it ends. It has the same limits as on Docker: not root, read-only root file system, no capabilities, no privilege escalation, memory and CPU limits, read-only input. Process limits are per node (`podPidsLimit`), not per pod.
- **RBAC instead of the socket.** The worker and `dbupdate` may create, read and delete pods and create and delete Secrets in Berite's namespace, and nothing cluster-wide. Their ServiceAccount tokens last one hour. Scanner pods run as a ServiceAccount without a token.
- **Pod Security `restricted`** on the namespace refuses root, host namespaces and privileged pods. The chart refuses to install without it.
- **Two admission policies instead of `docker-guard`.** `berite-sandbox-pods.<namespace>` and `berite-sandbox-secrets.<namespace>` check every pod and Secret the worker and `dbupdate` create or delete, whatever it carries. A pod must be a scanner pod by name and labels, run one pinned Berite scanner image with its own entrypoint, stay on the worker's node, get no DNS and no network except through its `net` label, stay within the limits (4 GiB, 2 CPUs, a deadline), and mount only its own Secret, memory and Berite's data claims: the scan root and the vulnerability data read-only. `dbupdate` may start the Grype image only.
- **NetworkPolicies instead of Docker networks.** `berite-default-deny` blocks all traffic in the namespace, and one policy per part allows what it needs. A scanner pod without a network gets nothing. A clone pod may reach only `git-proxy`, a cloud scan only `cloud-proxy` and its emulators, a web app scan only its targets' pods. Only `dbupdate` (port 443) and the proxies may reach outside the cluster, never the link-local `169.254.0.0/16` range.
- **A ResourceQuota** bounds how many pods and Secrets the namespace may hold, and their CPU and memory.
- **The worker checks the cluster** at every start: it asks for scanner pods that break the rules, which must be refused, and starts a pod without a network that must get no answer from cluster DNS. Until both checks pass, it takes no scans: see [The worker isn't Ready](helm/troubleshooting.md#the-worker-isnt-ready).

NetworkPolicy can't block a pod from its own node, so a scanner pod can reach the node's services. [Known gaps](helm/index.md#known-gaps) lists this and the other accepted limits, and how to close IPv6 to the node.

## The rest of the install

- **The database** has no published port. The `api` and `worker` connect as roles that can read and write rows but not change the schema; only the `migrate` job can.
- **The API** needs the bearer token on every `/v1` route except the webhooks, which check their own signature instead. It rejects unknown `Host` headers (`421`), so a web page you visit can't reach it through DNS rebinding. It answers to JSON bodies only, so another site's form can't post to it.
- **The metrics token** (`BERITE_METRICS_TOKEN`, off by default) opens only `/metrics` and reads only totals there, no findings and no names; see [Monitoring with Prometheus](monitoring.md).
- Secrets in findings are redacted. Secret findings never store the secret, and code snippets of credential rules have every string literal masked.
- Tokens and cloud keys stay in the worker. They are never written to the database, logs, API answers or findings. Git gets the token through a short-lived file that only exists while it runs.
- **AI assist** (off by default) reaches its model only through `ai-proxy`, which lets through the host and port of `BERITE_AI_BASE_URL` and refuses everything else: plain HTTP for an `http://` URL, a tunnel for `https://`. The proxy never gets `BERITE_AI_API_KEY`, and the worker masks secrets before it sends a finding's code, including the secrets Berite found elsewhere in the same folder; see [AI assist](configuration.md#ai-assist).
- **Send to OpenProject** (off by default) reaches OpenProject only through `git-api-proxy`, which lets through the host and port of `BERITE_OPENPROJECT_URL` over HTTPS and nothing else, and never follows a redirect. OpenProject's tokens have no scopes, so give Berite a user of its own that is only a Member of the projects it sends to; see [Send to OpenProject](../use/openproject.md#1-a-user-for-berite-in-openproject). Scanned text can't mention or notify anyone there, and no code, evidence or secret is sent.
- **Chat alerts and commands** (off by default) reach your Mattermost, Zulip or Matrix homeserver only through `git-api-proxy`, for the host and port of `BERITE_CHAT_URL` over HTTPS. The alert key stays in the worker and the command token in the api. Scanned text goes out as inline code, so it can't mention anyone, link or make the chat server fetch. A command can only read repository scans' state or scan a registered repository's default branch. Zulip doesn't sign its requests, so your reverse proxy must let only the Zulip server reach `/v1/hooks/zulip`; see [Chat alerts and commands](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook). On Matrix, one access token in the worker sends alerts and reads commands, and it is the whole bot account: give it a non-admin bot that is only in Berite's rooms. Use only unencrypted rooms on a homeserver with federation off, or rooms closed to other servers, and keep URL previews off; see [Matrix](../use/chatops/matrix.md).
- **Send to Taiga** (off by default) reaches Taiga only through `git-api-proxy`, which lets through the host and port of `BERITE_TAIGA_URL` over HTTPS and nothing else, and never follows a redirect. Scanned text can't mention or notify anyone there, or show as an image or a link, and no code, evidence or secret is sent. Taiga's application tokens have no scopes and **never expire**: one keeps working after its user's password changes and after the user is deactivated, until the token itself is deleted. So give Berite a Taiga user of its own with only the `Berite` role (view project, view issues, add issues) and no projects of its own; see [Send to Taiga](../use/taiga.md#1-a-user-for-berite-in-taiga). If the token leaks:
    1. In Taiga's Django admin, under **Application tokens**, delete **every** token of Berite's Taiga user, not only Berite's: a leaked token can mint tokens for other Applications.
    2. Under **Users**, check that user's e-mail address. If it isn't yours, treat the account as taken over: untick **Active** (that ends its logins and sessions), create a new Taiga user for Berite with the `Berite` role and max 0 projects, and make a new token.
    3. Otherwise set a new password, make a new token and put it in `BERITE_TAIGA_TOKEN`.
- **Finding fingerprints are keyed** with `BERITE_FINGERPRINT_KEY`, so a database dump doesn't let anyone confirm a guessed secret offline. Without the key, the fingerprints of secret, code and IaC findings, which hash scanned content, are left out of the API, MCP and SARIF exports. Setting the key also keys the fingerprints in stored SARIF exports in `BERITE_BLOB_DIR` at the next worker start. Without the key, the worker blanks those fingerprints in SARIF exports stored by older versions, once, at its next start.
- **Certificates:** Berite trusts the public certificate authorities. Each CA file setting adds a CA for a few hosts only. `BERITE_GIT_CA_FILE` is for your GitLab and Gitea hosts: their clones and pull request feedback trust it next to the public CAs. `BERITE_AZURE_CA_FILE` and `BERITE_OCI_CA_FILE` are for that cloud emulator only, instead of the public CAs. `BERITE_OPENPROJECT_CA_FILE` is for your OpenProject's host only, next to the public CAs, and `BERITE_TAIGA_CA_FILE` for your Taiga's host only. `BERITE_SCAN_REGISTRY_CA_FILE` is for downloads from your registry and its storage only, next to the public CAs. Whoever holds the private key of a CA you add can pose as those hosts to Berite, so add only the CA that signed their certificates.

## Your part

- Keep `.env` at `chmod 600` and out of version control.
- Keep `BERITE_SCAN_ROOT` writable only by people you trust. It is mounted into containers at the same path, and a folder swapped for a symlink at the wrong moment could point a scan elsewhere.
- Prefer rootless Docker or Podman.
- Scan only web apps you own or have written permission to test.
- With `BERITE_DAST_NUCLEI=active`, Nuclei sends exploit payloads for known vulnerabilities, also with POST, PUT and DELETE requests, that can change or delete data: use it only on a disposable test copy of an app you own.
- With `BERITE_DAST_ARTEMIS=inject`, Artemis sends SQL, path traversal and shell command payloads that can change or delete data: use it only on a disposable test copy of an app you own.
- With [images from a registry](../use/registries.md), whoever can push to a listed repository can close its findings by pushing a clean image under the same tag. Give push rights only to people and build jobs you trust.
- Give repository and cloud tokens the least access that works; see [Repositories](../use/repositories/index.md#tokens) and [Cloud accounts](../use/cloud-accounts.md).

## Check the images

Each release signs every image it publishes to `ghcr.io/berite-dev`, with the identity of Berite's own release workflow on GitHub. The check shows that an image comes from that workflow and that nobody changed it since. Images of 0.17.0 and older have no signature.

!!! warning "Not verified yet"
    There is no signed release yet. The commands below were tested with small images in a local registry, signed with a test key.

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3, and no account. It reads the signatures from `ghcr.io` and `pkg-containers.githubusercontent.com`, and Sigstore's public keys from `tuf-repo-cdn.sigstore.dev`. To check one image:

```sh
cosign verify \
  --certificate-identity https://github.com/berite-dev/berite/.github/workflows/images.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/berite-dev/berite:<version>
```

To check all images of a release, list them first. With Compose, run this in Berite's folder, between `docker compose pull` and `docker compose up`. It lists the images you downloaded:

```sh
images=$(docker image inspect --format '{{index .RepoDigests 0}}' $(docker compose config --images | sort -u))
```

With Helm, take them from the release's `berite-images.yaml`, before you install or upgrade:

```sh
images=$(awk '$1 == "repository:" {r = $2} $1 == "digest:" {print r "@" $2}' berite-images.yaml)
```

Then check each one:

```sh
echo "$images" | while read -r image; do
  cosign verify \
    --certificate-identity https://github.com/berite-dev/berite/.github/workflows/images.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    "$image" >/dev/null 2>&1 && echo "ok    $image" || echo "WRONG $image"
done
```

Don't start an image marked `WRONG` before you know why: run the command for one image on it. An image that was changed, or never signed, prints:

```
Error: no signatures found
error during command execution: no signatures found
```

If somebody else signed it, the error starts with `no matching attestations` and names who did. A valid signature doesn't tell you the version: an older signed image under a newer tag passes too.

## Reverse proxy

Berite listens on `127.0.0.1:8080` only. To use it from other machines, put a reverse proxy with TLS in front of it (Caddy, nginx, Traefik) and:

1. Add the public host name to `BERITE_ALLOWED_HOSTS`, for example `localhost,127.0.0.1,::1,berite.example.org`. Otherwise the API answers `421`. The port doesn't matter.
2. If you changed the port as in [Port 8080 is in use](troubleshooting.md#port-8080-is-in-use), point the proxy at the new port.
3. Let request bodies of up to 20 MiB through on `/v1/imports`, for SARIF uploads. nginx allows 1 MiB by default: set `client_max_body_size 20m;`.
4. If GitHub webhooks come in through it, let the proxy read each request body whole before it passes it on (nginx does by default, `proxy_request_buffering on`). Berite reads only 4 unsigned GitHub bodies at a time, so without that, a client that keeps about 16 bodies trickling in gets every delivery refused with `429`.
5. If chat commands come in through it, pass `/v1/hooks/zulip` only from your Zulip server's address (required), and `/v1/hooks/mattermost` only from your Mattermost's (recommended); see [Only the chat server may reach the hook](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook).
6. If it is nginx, set `proxy_http_version 1.1;`. Before version 1.29.7, nginx talks HTTP/1.0 to Berite by default, and then a download that broke off looks like a whole file.
7. If you use [Prometheus](monitoring.md) and it doesn't come through the proxy, don't pass `/metrics` on. That route doesn't check the host name and doesn't limit wrong tokens.

There is one shared API token and no user accounts yet, so anyone who can reach the app and has the token can do everything. Put the app behind your VPN or single sign-on if more than a few people use it.

## Rotate the API token

Signing out of the app only removes the token from that browser tab. The token itself stays valid until you change it. Change it when it may have leaked, when someone who had it should lose access, or after you used it on a computer you don't trust.

1. In Berite's folder, put a new token in `.env`:

    ```sh
    sed -i "s/^BERITE_API_TOKEN=.*/BERITE_API_TOKEN=$(openssl rand -hex 32)/" .env
    ```

2. Restart the api with it:

    ```sh
    docker compose up -d api
    ```

3. Sign in again with the new token. Every request with the old token now gets `401`: an open app tab goes back to the sign-in prompt, and scripts or CI jobs that call the API need the new token.

Scans, findings and webhooks are not affected.

## Report a vulnerability

Email security@berite.dev. Please don't open a public issue. The same address is in [`/.well-known/security.txt`](/.well-known/security.txt).
