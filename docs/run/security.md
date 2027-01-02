---
revision_date: 2027-01-02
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
| Repository clone (git) | `berite_git`: internal, gateway without an address | Only `git-proxy`, which lets through only the server the repository is on. git reads your provider token from a read-only file in this sandbox. On GitHub, the proxy refuses `api.github.com`, so the token can't reach the API from there. On GitLab and Gitea, the API is on the clone host, so it can. A CA you add for a Git server counts for that server only; for github.com, git keeps the public CAs alone. Give the token only the scopes in [Tokens](../use/repositories/index.md#tokens): read-only for cloning, plus the check scopes only if you want pull and merge request checks. |
| Cloud and cluster scanners (Prowler, Kubescape) | `berite_cloud`: internal, gateway without an address | Only `cloud-proxy`, which lets through the API hosts of the one provider that is scanned or, for a cluster scan, exactly the host and port of `BERITE_K8S_URL`. No cloud metadata endpoint. Some of those hosts serve every customer of the provider: S3 on AWS, and Object Storage, vault management and identity domains on OCI. A tricked cloud scanner could still send data to someone else's bucket there. |
| Image download (container registry) | `berite_fetch`: internal, gateway without an address | Only `fetch-proxy`, which lets through exactly the host and port of `BERITE_SCAN_REGISTRY_URL`, and of `BERITE_SCAN_REGISTRY_STORAGE_URL` if set. For AWS ECR, these are also the region's ECR API and the one S3 bucket with its images. The container reads the registry's login from a read-only file, so [create one that can only read](../use/registries.md#1-create-a-login-that-can-only-read). It writes the image to a file and never unpacks or starts it. The scanners that read the file have no network. |

The worker checks that each of these networks exists and is `internal` before it uses it. If not, the scan fails (`dast_network`, `git_network`, `cloud_network`, or `registry_not_configured` for downloads).

### One server per scan

A tricked scanner can send data only to the server that its own scan is for: one Git server, one cloud provider, one cluster, or one registry with its storage. `git-proxy`, `cloud-proxy` and `fetch-proxy` have no fixed list of hosts:

1. Before the container starts, the worker writes the server of this scan into the proxy's list. It waits until the proxy has opened for that server and nothing else. In our tests this took about half a second, and never more than 1.5 seconds.
2. When the container ends, also after an error or a cancel, the worker empties the list. The proxy closes about a second later.
3. Until the next scan, nothing listens on that proxy.

If the worker dies during a scan, the proxy closes when the worker starts again. It also closes by itself, a minute after the container's time limit: 6 minutes after the start of a clone, 11.5 minutes for a download, and `BERITE_SCAN_TIMEOUT` plus a minute for a cloud or cluster scan. Until then, only the server of that scan is open.

Only the worker writes these lists. A proxy can read its own and no other, and scan containers can't see any. [Three ports](outbound.md#ports-a-scan-cant-use) are refused for every server.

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
- **NetworkPolicies instead of Docker networks.** `berite-default-deny` blocks all traffic in the namespace, and one policy per part allows what it needs. A scanner pod without a network gets nothing. A clone pod may reach only `git-proxy`, a cloud scan only `cloud-proxy` and its emulators, a web app scan only its targets' pods. The worker may always reach `git-api-proxy`, which [opens only what has a login](outbound.md#on-kubernetes). Only `dbupdate` (port 443) and the proxies may reach outside the cluster, never the link-local `169.254.0.0/16` range.
- **[One server per scan](#one-server-per-scan)** works the same. The lists are in the folder `proxy` of the claim `berite-blobs`. `git-proxy`, `git-api-proxy` and `cloud-proxy` mount only their own list, read-only, and the admission policy refuses a scanner pod that mounts one.
- **A ResourceQuota** bounds how many pods and Secrets the namespace may hold, and their CPU and memory.
- **The worker checks the cluster** at every start: it asks for scanner pods that break the rules, which must be refused, and starts a pod without a network that must get no answer from cluster DNS. Until both checks pass, it takes no scans: see [The worker isn't Ready](helm/troubleshooting.md#the-worker-isnt-ready).

NetworkPolicy can't block a pod from its own node, so a scanner pod can reach the node's services. [Known gaps](helm/index.md#known-gaps) lists this and the other accepted limits, and how to close IPv6 to the node.

## The rest of the install

- **The database** has no published port. The `api` and `worker` connect as roles that can read and write rows but not change the schema; only the `migrate` job can.
- **The API** checks who you are and [what your role may do](../use/accounts.md#what-each-role-may-do) on every `/v1` route, except for signing in, `/v1/meta` and the webhooks, which check their own secret. It rejects unknown `Host` headers (`421`), so a web page you visit can't reach it through DNS rebinding. It answers to JSON bodies only, so another site's form can't post to it.
- **The metrics token** (`BERITE_METRICS_TOKEN`, off by default) opens only `/metrics` and reads only totals there, no findings and no names; see [Monitoring with Prometheus](monitoring.md).
- Secrets in findings are redacted. Secret findings never store the secret, and code snippets of credential rules have every string literal masked.
- Tokens and cloud keys from `.env` stay in the worker. They are never written to the database, logs, API answers or findings. [Logins saved in the browser](#saved-logins) are in the database, locked. Git gets the token through a short-lived file that only exists while it runs.
- **AI assist** (off by default) reaches its model only through `ai-proxy`, which lets through the host and port of `BERITE_AI_BASE_URL` and refuses everything else: plain HTTP for an `http://` URL, a tunnel for `https://`. The proxy never gets `BERITE_AI_API_KEY`, and the worker masks secrets before it sends a finding's code, including the secrets Berite found elsewhere in the same folder; see [AI assist](configuration.md#ai-assist).
- **Send to OpenProject** (off by default) reaches OpenProject only through `git-api-proxy`, which lets through the host and port of `BERITE_OPENPROJECT_URL` over HTTPS and nothing else, and never follows a redirect. OpenProject's tokens have no scopes, so give Berite a user of its own that is only a Member of the projects it sends to; see [Send to OpenProject](../use/openproject.md#1-a-user-for-berite-in-openproject). Scanned text can't mention or notify anyone there, and no code, evidence or secret is sent.
- **Chat alerts and commands** (off by default) reach your Mattermost, Zulip or Matrix homeserver only through `git-api-proxy`, for the host and port of `BERITE_CHAT_URL` over HTTPS. The alert key stays in the worker and the command token in the api. Scanned text goes out as inline code, so it can't mention anyone, link or make the chat server fetch. A command can only read repository scans' state or scan a registered repository's default branch. Zulip doesn't sign its requests, so your reverse proxy must let only the Zulip server reach `/v1/hooks/zulip`; see [Chat alerts and commands](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook). On Matrix, one access token in the worker sends alerts and reads commands, and it is the whole bot account: give it a non-admin bot that is only in Berite's rooms. Use only unencrypted rooms on a homeserver with federation off, or rooms closed to other servers, and keep URL previews off; see [Matrix](../use/chatops/matrix.md).
- **Send to Taiga** (off by default) reaches Taiga only through `git-api-proxy`, which lets through the host and port of `BERITE_TAIGA_URL` over HTTPS and nothing else, and never follows a redirect. Scanned text can't mention or notify anyone there, or show as an image or a link, and no code, evidence or secret is sent. Taiga's application tokens have no scopes and **never expire**: one keeps working after its user's password changes and after the user is deactivated, until the token itself is deleted. So give Berite a Taiga user of its own with only the `Berite` role (view project, view issues, add issues) and no projects of its own; see [Send to Taiga](../use/taiga.md#1-a-user-for-berite-in-taiga). If the token leaks:
    1. In Taiga's Django admin, under **Application tokens**, delete **every** token of Berite's Taiga user, not only Berite's: a leaked token can mint tokens for other Applications.
    2. Under **Users**, check that user's e-mail address. If it isn't yours, treat the account as taken over: untick **Active** (that ends its logins and sessions), create a new Taiga user for Berite with the `Berite` role and max 0 projects, and make a new token.
    3. Otherwise set a new password, make a new token and put it in `BERITE_TAIGA_TOKEN`.
- **Finding fingerprints are keyed** with `BERITE_FINGERPRINT_KEY`, so a database dump doesn't let anyone confirm a guessed secret offline. Without the key, the fingerprints of secret, code and IaC findings, which hash scanned content, are left out of the API, MCP and SARIF exports. Setting the key also keys the fingerprints in stored SARIF exports in `BERITE_BLOB_DIR` at the next worker start. Without the key, the worker blanks those fingerprints in SARIF exports stored by older versions, once, at its next start.
- **Certificates:** Berite trusts the public certificate authorities. Each CA file setting adds a CA for a few hosts only. A CA saved with a Git server is for that server only, and `BERITE_GIT_CA_FILE` for the GitLab and Gitea in `.env`: clones and pull request feedback trust it next to the public CAs. `BERITE_AZURE_CA_FILE` and `BERITE_OCI_CA_FILE` are for that cloud emulator only, instead of the public CAs. `BERITE_OPENPROJECT_CA_FILE` is for your OpenProject's host only, next to the public CAs, and `BERITE_TAIGA_CA_FILE` for your Taiga's host only. `BERITE_SCAN_REGISTRY_CA_FILE` is for downloads from your registry and its storage only, next to the public CAs. Whoever holds the private key of a CA you add can pose as those hosts to Berite, so add only the CA that signed their certificates.

## Saved logins

An Admin can [save the login of a Git server](../use/repositories/index.md#connect-a-git-server) in the browser. Berite locks it before it writes it to the database.

- **Only the worker can open it,** with [`BERITE_CONNECTION_KEY`](connection-key.md). The `api`, which browsers talk to, can lock a login but not open one. So a flaw in the api, or a copy of the database, shows no saved login.
- **The address is locked in with the login.** If somebody changes the address, the certificate or the kind in the database, the worker doesn't use the login any more. The app then says **changed outside Berite**.
- **The password is needed again** to save or change a login and to make a webhook secret. A token can't do any of it, not even an Admin's.
- **New addresses are announced** in the log and in your chat: see [When an Admin adds a server](outbound.md#when-an-admin-adds-a-server).

**What stays open:**

- Somebody who controls the api sees a login while an Admin types it. He can also use a saved login at its own server: add a repository there, scan it and read the findings.
- The webhook secrets of GitHub, Gitea and Forgejo are readable in the database, because the api checks signatures with them. They open nothing else: whoever has one can start and cancel scans of that server's repositories.
- An Admin can have Berite connect to any address in your network, except for [a few](outbound.md#when-an-admin-adds-a-server).

## Signing in

- **Passwords** are stored as slow hashes (PBKDF2 with SHA-256, 600,000 rounds), tokens and sessions as hashes. A copy of the database doesn't show them.
- **The cookie** can't be read by scripts. Over HTTPS, browsers send it to this one host name only, and only encrypted.
- **Requests from other sites** are refused, so a page you visit can't press a button in Berite.
- **A stolen session** can't make a token, an account, an Admin or a link, and can't save a login or make a webhook secret: each needs the person's own password again.
- **Guessing:** after ten wrong passwords for a name, that name waits until 15 minutes after the first one.

**What stays open:**

- **Admins have no second factor.** Let a password manager make a long password, and use a second account without Admin rights for daily work.
- **Another app on the same computer can receive Berite's cookie,** whatever its port. Use an HTTPS address of its own if you don't trust everything that runs there.
- **Browsers keep a link to choose a password in their history.** It is worth nothing once it was used, or after 24 hours. So use a link soon after you get it.

## Your part

- Give each person an account and each script a token of its own, with the lowest [role](../use/accounts.md#what-each-role-may-do) that works. After an upgrade, [switch the shared token off](../use/accounts.md#the-shared-token).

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

Berite listens on `127.0.0.1:8080` only. To use it from other machines, put a reverse proxy with HTTPS in front of it (Caddy, nginx, Traefik). **Without HTTPS nobody can sign in from another machine,** because browsers don't keep the cookie. With nginx, for example:

```nginx
server {
    listen 443 ssl;
    server_name berite.example.org;
    ssl_certificate     /etc/nginx/berite.crt;
    ssl_certificate_key /etc/nginx/berite.key;
    client_max_body_size 20m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
    }
}
```

1. Set `BERITE_PUBLIC_URL=https://berite.example.org` in `.env` and run `docker compose up -d`. The API then accepts this host name, and links to choose a password start with it. Any other name goes into `BERITE_ALLOWED_HOSTS`, or the API answers `421`.
2. **Give Berite a host name of its own.** Browsers send its cookie to every HTTPS app on the same name, also on another port.
3. **Pass the `Host` header on,** as above. Signing in works without it. But if Berite sees `127.0.0.1` instead of the real name, an app on a sister name, such as `other.example.org`, can sign a visitor in to an account of its own.
4. If you changed the port as in [Port 8080 is in use](troubleshooting.md#port-8080-is-in-use), point the proxy at the new port.
5. Let request bodies of up to 20 MiB through on `/v1/imports`, for SARIF uploads. nginx allows 1 MiB by default: set `client_max_body_size 20m;`.
6. If GitHub webhooks come in through it, let the proxy read each request body whole before it passes it on (nginx does by default, `proxy_request_buffering on`). Berite reads only 4 unsigned GitHub bodies at a time, so without that, a client that keeps about 16 bodies trickling in gets every delivery refused with `429`.
7. If chat commands come in through it, pass `/v1/hooks/zulip` only from your Zulip server's address (required), and `/v1/hooks/mattermost` only from your Mattermost's (recommended); see [Only the chat server may reach the hook](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook).
8. If it is nginx, set `proxy_http_version 1.1;`. Before version 1.29.7, nginx talks HTTP/1.0 to Berite by default, and then a download that broke off looks like a whole file.
9. If you use [Prometheus](monitoring.md) and it doesn't come through the proxy, don't pass `/metrics` on. That route doesn't check the host name and doesn't limit wrong tokens.

Berite also works behind a proxy that asks for a password of its own (HTTP Basic). We tried the nginx block above in Chromium, with and without that password.

## After a break-in

Do this if somebody signed in who shouldn't, or could read `.env` or a backup.

1. Sign everybody out:

    ```console
    $ docker compose exec api /berite admin --signout
    Ended: 1 sessions, 2 tokens and 1 open links. 4 browsers count as new ones. The shared token is off.
    ```

2. Look for accounts and Git servers you don't know. An Admin the intruder made is still there, and so is a server:

    ```sh
    docker compose exec api /berite admin --list
    ```

3. Get a new password for yourself with `docker compose exec api /berite admin yourname`. Then, under **Users**, switch off the accounts you don't know, and make a new link for everybody whose password may be known. Under **Integrations**, delete the Git servers you don't know.
4. Read the **Log**. The action **New address** shows every address Berite has connected to, also those of deleted servers. Look for **Changed outside Berite** too: somebody was in the database. Save that server again with a new token.
5. Compare the log with the api's output (`docker compose logs api`), which has the same lines. Somebody with the database's superuser password can change the log, but not that output.
6. If somebody could read `.env` or was on the server, change the database passwords:

    ```sh
    new=$(openssl rand -hex 24)
    echo "ALTER ROLE berite PASSWORD '$new'" | docker compose exec -T db psql -U berite -d berite
    sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$new/" .env
    for v in POSTGRES_APP_PASSWORD POSTGRES_API_PASSWORD POSTGRES_WORKER_PASSWORD; do
      sed -i "s/^$v=.*/$v=$(openssl rand -hex 24)/" .env
    done
    docker compose up -d --wait
    ```

7. In that case, also replace every other secret in `.env`: `BERITE_METRICS_TOKEN`, which `--signout` doesn't know, the webhook secrets, and the tokens and keys for your cloud, board, chat and registry. Keep `BERITE_FINGERPRINT_KEY`: a new one makes every finding look new.
8. Replace the logins of your Git servers: make new tokens there, delete the old ones and save the new ones under **Integrations**. Make new webhook secrets there too. Then [change `BERITE_CONNECTION_KEY`](connection-key.md#change-it). The new key alone isn't enough: the old one still opens an old copy of the database.

If the worker doesn't start afterwards and names `BERITE_CONNECTION_KEY`, the intruder may have changed saved logins. Follow [If it is lost](connection-key.md#if-it-is-lost) with the key you have now, and type the logins in again. If Berite still stops, also when you open **Integrations**, [restore a backup](backups.md#restore) from before.

**What this doesn't undo:** `--signout` changes no password, role or account. What the intruder did to findings, VEX documents and repositories stays too. The log says what it was. To get the old state back, [restore a backup](backups.md#restore) from before.

On Kubernetes, the first three commands start with `kubectl -n berite exec deploy/berite-api -- /berite admin`. For new passwords, see [Change the database passwords](helm/settings.md#change-the-database-passwords).

## Report a vulnerability

Email security@berite.dev. Please don't open a public issue. The same address is in [`/.well-known/security.txt`](/.well-known/security.txt).
