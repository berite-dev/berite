---
revision_date: 2027-01-02
---

# Troubleshooting

The commands on this page are for Docker Compose. The error classes are the same on Kubernetes; [Troubleshooting with Helm](helm/troubleshooting.md) has the `kubectl` commands and the problems only Kubernetes has.

## A scan failed

A failed scan has `"status": "failed"` and a short error class in `error`. The app shows the same class as a sentence. The full error is in the worker's log only, because it can contain paths and host details the API shouldn't show:

```sh
docker compose logs worker --since 1h
```

Some failures are retried automatically; while a retry is pending, the scan is `queued` again with `error` saying why. The classes marked "no retry" fail at once, because retrying can't help.

An import, or a rescan of an imported SBOM, that waits for its retry ends `canceled` instead when a newer import finished in the meantime, because the older file would mark the newer one's findings fixed; see [Imports](../api/imports.md).

| Error | What happened | What to do |
|---|---|---|
| `vulndb_missing` | There is no vulnerability data, or it is incomplete. No retry. | Run `docker compose run --rm dbupdate`, then scan again. |
| `vulndb_stale` | The vulnerability data is older than `BERITE_VULNDB_MAX_AGE`, or was written by an older Berite version. No retry. | Run `docker compose run --rm dbupdate`. Set up the [daily update](vulnerability-data.md#update-every-day). |
| `path_rejected` | The folder is no longer a directory under the scan root, for example because it was replaced by a symlink. No retry. | Check the folder, then scan again. |
| `scanner_failed` | A scanner exited with an error. No retry. Also a folder, repository or image scan whose SBOM has one package over 4 MB, a string over 1 MB, or over 24 MiB of packages to hold (the log says `osv-scanner SBOM: …`), and a web app scan whose scanners' reports pass 20,000 or 16 MiB together. | The worker log names the scanner and its message. For the SBOM, scan smaller folders or a smaller image. |
| `scanner_incomplete` | A web app scan didn't finish all its checks, so nothing was marked fixed: the web app didn't answer more than a tenth of a scanner's requests (refused or reset connections; for ZAP and Artemis also the answers 502, 503 and 504), it got no request at all, or no Artemis check finished. When only some Artemis checks crash, the scan finishes and shows a [coverage gap](../use/coverage-gaps.md#web-app-not-fully-checked) instead. No retry. | Check that the web app is up and the worker can reach it, then scan again. The worker log says which scanner stopped. |
| `scanner_oom` | A scanner hit its memory limit (1 GiB, 2 GiB for Grype, or 4 GiB for cloud scans and Artemis). No retry. When Gitleaks or Betterleaks (folder, repository or image scan), Syft or Opengrep (folder or repository scan), OSV-Scanner, govulncheck, or Trivy's crypto check of an image runs out of memory, the scan doesn't fail: it ends `done` with a coverage gap for [secrets](../use/coverage-gaps.md#secrets-not-fully-checked), [dependencies](../use/coverage-gaps.md#vulnerabilities-not-checked), [reachability](../use/coverage-gaps.md#reachability-not-checked), [code](../use/coverage-gaps.md#code-not-checked) or [crypto](../use/crypto.md#when-the-check-cant-run), and that scanner's earlier findings stay open. If only a process inside gosec is killed, the scan also ends `done`, with a [code](../use/coverage-gaps.md#code-not-checked) gap; on Kubernetes the scan fails by default. | Scan a smaller folder or repository. For an SBOM import, split the SBOM. |
| `sandbox_error` | A scanner container could not start, or the worker stopped during the scan. For a cloud scan, `bind source path does not exist` means a credential file such as `BERITE_OCI_KEY_FILE` was moved or deleted after the worker started. The scan is tried 3 times in about a minute and a half, then fails: put the file back and scan again. A message "scanner image … is missing" means just that; one with `docker-guard:` means the guard refused it; `terminated signal received` means the worker was stopped or restarted; for an image, `no space left on device` means the disk was full while Berite unpacked it. | Check that Docker runs. For a missing image: `docker compose up -d`; the cloud scanner needs `cloud` in `COMPOSE_PROFILES` first, and Artemis `artemis`. For the guard: [A scan fails with `docker-guard: …`](#a-scan-fails-with-docker-guard). After a worker restart: scan again (with `BERITE_DAST_ARTEMIS=inject` or `BERITE_DAST_NUCLEI=active` the scan is not retried, so the payloads are not sent twice). |
| `sandbox_denied` | Kubernetes only: the cluster refused the scanner's pod (an admission policy, Pod Security, or the worker's permissions). No retry: the same pod would be refused again. | The worker log has the cluster's reason. See [A scan fails with `sandbox_denied`](helm/troubleshooting.md#a-scan-fails-with-sandbox_denied). |
| `timeout` | The scan ran past `BERITE_SCAN_TIMEOUT` (15 minutes by default). No retry for a web app scan: it would send the same requests again. | Raise the limit or scan something smaller. |
| `interrupted` | The worker stopped before the scan finished, for example during a restart. | Scan again. |
| `internal_error` | Berite hit an error it doesn't classify. A bug in Berite (the worker log has a `job panicked` line with a stack) is not retried; the worker keeps running. | The worker log has the details. Scan again; if it repeats, report it with the stack. |
| `git_unsupported` | The folder is a Git worktree or submodule checkout, or uses a Git index Berite can't read, for example one with a path name of 64 KiB or more. | Scan the main checkout, or scan with `include_untracked`. |
| `git_copy_failed` | A tracked file in the folder could not be read. | Check the files' permissions. |
| `target_rejected` | The web app is no longer on `BERITE_DAST_TARGETS`. No retry. | Add it back, restart `api` and `worker`, scan again. |
| `dast_artemis` | The scan asks for an Artemis run the worker's `BERITE_DAST_ARTEMIS` no longer allows, for example after the setting was turned down while the scan was queued. No retry. | Scan again: a new scan, and the next scheduled rescan, use the current setting. Set the same `BERITE_DAST_ARTEMIS` for `api` and `worker`. |
| `dast_nuclei` | The scan asks for Nuclei's active checks, but the worker's `BERITE_DAST_NUCLEI` is `detect`, for example after the setting was turned down while the scan was queued. No retry. | Scan again: a new scan, and the next scheduled rescan, use the current setting. Set the same `BERITE_DAST_NUCLEI` for `api` and `worker`. |
| `dast_network` | The DAST network is missing, not internal, or holds a container that is not an allow-listed target. No retry. | The worker log names the container. Remove it from the network. |
| `request_cap` | The web app scan ran past its window of `BERITE_DAST_MAX_REQUESTS` / `BERITE_DAST_RATE` seconds. This also happens when the web app stops answering while Nuclei runs. No retry. | Check that the web app is up, or raise the limit. |
| `proxy_not_ready` | The allow-list proxy of this scan (`git-proxy`, `cloud-proxy` or `fetch-proxy`) didn't open for it within 10 seconds, so nothing left your network and nothing was scanned. Berite tries twice more by itself. The proxy isn't running, or it refused the server's address: [ports 80, 3128 and 10250](outbound.md#ports-a-scan-cant-use) are never allowed, and the proxy's log says, for example, `the list has port 3128`. | Check the proxy's log, for example `docker compose logs git-proxy`. Restart it: `docker compose restart git-proxy`, or on Kubernetes `kubectl -n berite rollout restart deployment/berite-git-proxy`. If it is missing, run `docker compose up -d`; `cloud-proxy` and `fetch-proxy` also need `cloud` or `registry` in `COMPOSE_PROFILES`. |
| `git_network` | The clone network is missing or not internal. No retry. | Run `docker compose up -d` so Compose creates it. |
| `clone_failed` | The repository could not be cloned: wrong branch or commit, or a private repository without a token or with a token that lacks the repository scope (`remote: Forbidden`). `CONNECT tunnel failed, response 500` means git-proxy couldn't reach the host: check the server's address, DNS, and git-proxy's log. On github.com, and on gitlab.com with no CA of your own, a certificate error also ends here: something between Berite and that host intercepts TLS. | Check the ref. A private repository needs a login that may read it: an Admin sets it under **Integrations**. For a certificate error, find what intercepts the connection. |
| `git_cert` | The HTTPS certificate of your GitLab, Gitea or Forgejo isn't trusted: it comes from a private CA or is self-signed, and Berite doesn't have that CA. The worker log shows `the git host's certificate isn't trusted: set BERITE_GIT_CA_FILE (git exited 128: fatal: unable to access '…': SSL certificate OpenSSL verify result: unable to get local issuer certificate (20)\n)` (or another verify error, such as `self-signed certificate (18)`), and for a pull request also `PR/MR feedback not posted` with `the git host's certificate isn't trusted: set BERITE_GIT_CA_FILE (… x509: certificate signed by unknown authority)`. No retry, and no check is posted. | Give Berite the CA that signed the certificate, see [A private certificate authority](../use/repositories/index.md#a-private-certificate-authority). Then scan again. |
| `clone_timeout` | The clone took over 5 minutes, or crawled at under 1 KB/s for a minute. No retry. | Check that the Git host is reachable, or scan a smaller repository. |
| `repo_too_large` | The repository is over `BERITE_REPO_MAX_BYTES` or `BERITE_REPO_MAX_FILES` at that ref (nothing was checked out), or a folder tracks more files than `BERITE_REPO_MAX_FILES`, more than `BERITE_REPO_MAX_BYTES` of them, or over 16 MiB of path names. No retry. | Raise the limits or scan a smaller ref or folder. |
| `repo_deleted` | The repository was removed from Berite before the scan started. No retry. | Register it again. |
| `repo_rejected` | No server in `.env` has this repository's address, for example because `BERITE_GITLAB_URL` or `BERITE_GITEA_URL` changed, or the branch's name isn't allowed. No retry. | Add the repository again. |
| `connection_deleted` | The Git server of this repository was deleted in Berite, so nothing was scanned. No retry. | An Admin saves one with the same address under **Integrations**. Then scan again. |
| `connection_address` | The Git server of this repository has another address in Berite now, so nothing was scanned. No retry. | An Admin changes it back under **Integrations**, or adds one with the old address. Then scan again. |
| `connection_unusable` | Berite can't use the login of this repository's Git server: it was [changed outside Berite](#a-git-server-says-changed-outside-berite), or [its key was lost](connection-key.md#if-it-is-lost). No retry. | An Admin saves it again under **Integrations**. Then scan again. |
| `image_missing` | The image was gone from the host's Docker when the scan started. For an [image from a registry](../use/registries.md): the registry has no such image or tag, or no tag matches the pattern. On Gitea and Forgejo also: someone pushed the tag again during the download. No retry. | Pull or build it again. For a registry, correct the line in `BERITE_SCAN_REGISTRY_IMAGES` or push the image. After a push during the download, the next scan takes the new image. |
| `image_too_large` | The image is over `BERITE_IMAGE_MAX_BYTES` or `BERITE_IMAGE_MAX_FILES`. No retry. | Scan a smaller image. |
| `image_unsupported` | A layer is compressed with zstd or damaged. For an image from a registry also: it isn't a Linux container image but, for example, a Helm chart. No retry. | Rebuild the image with gzip layers. |
| `registry_auth` | The registry refused the login. It has expired, is disabled or deleted, its password is wrong, or it lacks a permission. Only AWS says which. No retry. | On Harbor, check the robot account's expiry date first. On AWS, see [Messages of AWS ECR](#messages-of-aws-ecr). For the rest and the other registries, see [When a scan fails](../use/registries.md#when-a-scan-fails). |
| `registry_unreachable` | No connection to the registry or its storage, a download over 10 minutes, or an answer a registry wouldn't give. | The scan's `registry.message` names the host. Check `BERITE_SCAN_REGISTRY_URL`, and whether the registry [stores images in S3](../use/registries.md#if-the-registry-stores-images-in-s3) or has [a proxy in front](../use/registries.md#if-a-proxy-stands-in-front-of-the-registry). For Forgejo, the URL must be the one in its `ROOT_URL`. |
| `registry_cert` | The registry's HTTPS certificate isn't trusted, or is for another name. No retry. | Set `BERITE_SCAN_REGISTRY_CA_FILE` to the CA that signed it, then run `docker compose up -d`. |
| `registry_not_configured` | The line isn't in `BERITE_SCAN_REGISTRY_IMAGES`, the login is missing or isn't an access key for AWS, `registry` is missing in `COMPOSE_PROFILES`, or Berite can't use the pattern: over 5,000 images to look through, or a registry other than Harbor, Gitea and Forgejo. No retry. | `registry.message` says which. Fix `.env`, then run `docker compose up -d`. |
| `sbom_missing` | A scheduled rescan of an [imported SBOM](../use/sbom-import.md) found no stored copy of it, for example because `BERITE_BLOB_DIR` was emptied. Nothing was checked. No retry, and no more rescans of that product. | Import the product's SBOM again. |
| `cloud_not_configured` | The worker has no credentials for that cloud provider. No retry. | Set them, see [Cloud accounts](../use/cloud-accounts.md). |
| `cloud_network` | The cloud network is missing or not internal. No retry. | Check that `cloud` is in `COMPOSE_PROFILES`, then run `docker compose up -d`. |
| `cloud_auth` | The cloud provider rejected the credentials, or they expired. No retry. | Renew them and restart the worker. For OCI, check that the public half of `BERITE_OCI_KEY_FILE` is uploaded to the user in `BERITE_OCI_USER_ID`. |
| `cloud_unreachable` | The cloud scanner could not reach the provider's sign-in or API hosts, or the endpoint in `BERITE_AWS_ENDPOINT_URL`, `BERITE_AZURE_ENDPOINT_URL`, `BERITE_GCP_ENDPOINT_URL` or `BERITE_OCI_ENDPOINT_URL`, or the TLS certificate didn't verify. No retry. Nothing is marked fixed. | Check that `cloud` is in `COMPOSE_PROFILES` and that the server has internet access. With an endpoint setting, check that the emulator runs and is on the cloud network, and that `BERITE_AZURE_CA_FILE` or `BERITE_OCI_CA_FILE` is that emulator's CA (`CERTIFICATE_VERIFY_FAILED` in the scan's error). |

Scheduled rescans skip an asset whose last scan failed in a way a rescan can't fix (for example `image_missing` or `repo_deleted`), until a scan you start by hand succeeds. An image from a registry is different: Berite tries its line again at every rescan, whatever the error was, because the next push can fix it.

A scan that stays `queued` while the worker log has `job failed` with `not retried: the job's payload is over 64 KiB` was not queued by Berite: its own jobs are a few KiB at most. Check who can write to the database. The next worker start marks the scan `interrupted`.

### A Git server says "changed outside Berite"

Somebody changed this server in the database and not in the app. Berite stopped using its login, because the address may lead to somebody else's server. The log has a line **Changed outside Berite, so not used any more**.

1. Find out who did it. If nobody in your team did, go through [After a break-in](security.md#after-a-break-in).
2. Under **Integrations**, select the server and compare its address with the real one.
3. Select **Change the login**, correct the address, type the token and your password, and select **Save and test**.

### Messages of a saved Git server

**Integrations** and **Repositories** show these for a Git server:

| It says | What to do |
|---|---|
| **login not accepted** | The token is wrong, deleted or expired, or its user is blocked. Make a new one and select **Change the login** |
| **certificate not trusted** | Add [your CA's certificate](../use/repositories/index.md#a-private-certificate-authority) |
| **not reachable** | Berite got no answer from the server's API. Check the address, and that the server runs |
| **changed outside Berite** | See [above](#a-git-server-says-changed-outside-berite) |
| **its login is gone** | The [key was lost](connection-key.md#if-it-is-lost). Select **Change the login** and type it in again |
| **changed in .env, not used** | A line in `.env` has changed, but Berite uses the login saved here. If it is a new token, change the login here. Then delete the lines the panel names from `.env` |
| "Berite can't save it here" | This login goes on working from `.env`. The reason is next to it, for example an address [Berite refuses](outbound.md#when-an-admin-adds-a-server) |
| "No answer within a minute" | The worker isn't running, or it is busy. Look at its log, then select **Test** |

When you save a login, the form can also say:

- `a login can't be saved yet: set BERITE_CONNECTION_KEY (openssl rand -hex 32) and restart Berite`

    [Make a key](connection-key.md#make-it). If you have just done that, wait until the worker runs.

- `BERITE_CONNECTION_KEY must not be BERITE_API_TOKEN: set it to <new key>,<old key> (openssl rand -hex 32) and restart Berite`

    The key needs a value of its own. Put a new one in front of it, as in [Change it](connection-key.md#change-it). The same message comes for `BERITE_METRICS_TOKEN`, a webhook secret and `BERITE_CHAT_COMMAND_TOKEN`.

### Messages of AWS ECR

For an [image from AWS ECR](../use/registries.md#aws-ecr), the scan page and `registry.message` say what is wrong. The HTTP status and the name after it come from AWS and can differ. After a change in `.env`, run `docker compose up -d`, then scan again.

- `AWS refused the access key (HTTP 400, InvalidSignatureException): its id or its secret is wrong, or it is disabled or deleted`

    Compare the key in `.env` with the one in IAM. If you don't have its secret any more, make a new key.

- `the access key may not ask for ECR's password (HTTP 400, AccessDeniedException): allow it ecr:GetAuthorizationToken on the resource *`

    Add the first statement of [the policy](../use/registries.md#aws-ecr).

- `ECR refused the download (HTTP 403): the access key needs ecr:BatchGetImage and ecr:GetDownloadUrlForLayer on this repository, or there is no such repository, or the password ended meanwhile (scan again)`

    Check that the policy names this repository, with the right region and account ID.

- `the clock of this computer is wrong by 40m0s, so AWS refused the request (HTTP 400, InvalidSignatureException): set the clock`

    Set the server's clock. AWS accepts a difference of up to 5 minutes.

- `AWS ECR needs an access key: its id (AKIA...) as the user and its secret as the password`

    Put the key's ID in `BERITE_SCAN_REGISTRY_USER` and its secret in `BERITE_SCAN_REGISTRY_PASSWORD`. A temporary key (`ASIA…`) and the user `AWS` don't work.

- `the login is an AWS access key, but the address is not <account id>.dkr.ecr.<region>.amazonaws.com: nothing was sent`

    Correct `BERITE_SCAN_REGISTRY_URL`. Addresses for China, IPv6 and FIPS aren't supported.

- `the proxy did not connect to api.ecr.eu-central-1.amazonaws.com:443 (HTTP 500)`

    Check the region in `BERITE_SCAN_REGISTRY_URL`, and that the server can reach the internet.

## A scan fails with `docker-guard: …`

The scan fails with `sandbox_error`, and the worker log has `docker api 403: docker-guard:` followed by a reason. It means [`docker-guard`](security.md#the-docker-socket) refused a container or a call the worker asked for. The guard logs each refusal too:

```sh
docker compose logs docker-guard --since 1h | grep refused
```

```
time=2026-11-16T14:39:33.989Z level=WARN msg="docker-guard: refused" method=POST path=/v1.45/containers/create why="A1: image \"alpine:latest\" is not a Berite scanner image"
```

Berite's own scans pass the guard, so a refusal usually means the guard and the worker have different settings, or another program used the guard's socket. Check the reason:

| Reason starts with | What to check |
|---|---|
| `A1: image … is not a Berite scanner image` | A `BERITE_*_IMAGE` setting changed, but only the worker restarted. Run `docker compose up -d`, which restarts both with the same images. |
| `A9: mount …: bind source is outside the scan root, vuln-data and blob dirs` | The folder isn't under `BERITE_SCAN_ROOT`, `BERITE_VULNDB_DIR` or `BERITE_BLOB_DIR`. `BERITE_CLONE_DIR` must be inside `BERITE_BLOB_DIR`. |
| `A9: mount …: bind source does not resolve` | The guard, which runs as `SCAN_UID`, can't see the folder: it was removed during the scan, or `SCAN_UID` can't open it. |
| `busy: too many container creates at once` | More than 4 container creates at once. The worker starts one at a time, so another program is using the guard's socket. |

If `docker-guard` doesn't start, neither do the `worker` and `dbupdate`. `docker compose logs docker-guard` names the reason. A message ending in `must be a named volume mounted in docker-guard` means the guard's container lacks the `blobs` or `vulndb` volume: start it with Berite's `compose.yaml`.

## The worker or api doesn't start

Both check their settings at start and stop with a message that names the setting. When only the worker stops, the app still opens. The [dashboard](../use/dashboard.md) then says "The worker isn't running, so nothing is scanned", and [Integrations](../use/integrations.md) says "Berite's worker isn't running with these settings". A message looks like this:

```
BERITE_RESCAN_INTERVAL: want a Go duration of at least 1m (e.g. 24h), or empty for no scheduled rescans
```

Read it with `docker compose logs worker` (or `api`), fix `.env`, and run `docker compose up -d` again. Common ones:

| Message starts with | Fix |
|---|---|
| `BERITE_FINGERPRINT_KEY: want >= 32 bytes as hex` | Make one with `openssl rand -hex 32`. |
| `BERITE_CONNECTION_KEY: want 32 bytes as hex (openssl rand -hex 32)` | Make one with that command. It has 64 characters. |
| `BERITE_CONNECTION_KEY: want one key, or the new one, a comma and the old one` | Leave at most two keys in the line. |
| `BERITE_CONNECTION_KEY is missing, but 1 saved connection(s) need the key named …` | Put the key back: [If it is wrong or missing](connection-key.md#if-it-is-wrong-or-missing). |
| `BERITE_CONNECTION_KEY is the key named …, but 1 saved connection(s) need the key named …` | It is another key than the one the logins were saved with. Put the right one back, or after a change, write `<new key>,<old key>`. Only if it is gone: [If it is lost](connection-key.md#if-it-is-lost). |
| `BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY: set both or neither` | Set both AWS keys, or empty both. |
| `BERITE_AZURE_TENANT_ID, BERITE_AZURE_CLIENT_ID, BERITE_AZURE_CLIENT_SECRET: set all three or none` | Set all three Azure settings, or empty all three. |
| `BERITE_AZURE_ENDPOINT_URL: want https://<host>[:port] of an Azure-compatible API` | Use `https://`, no path, and a port from 1 to 65535 or none, for example `https://floci-az:4577`. |
| `BERITE_AZURE_ENDPOINT_URL needs BERITE_AZURE_TENANT_ID, …` | Set the three Azure settings too, or empty `BERITE_AZURE_ENDPOINT_URL`. |
| `BERITE_AZURE_CA_FILE needs BERITE_AZURE_ENDPOINT_URL` | The CA file is only for an emulator. Empty `BERITE_AZURE_CA_FILE` to scan real Azure. |
| `BERITE_AZURE_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----` and that `SCAN_UID` can read. |
| `BERITE_GCP_ENDPOINT_URL: want http(s)://<host>[:port] of a GCP-compatible API` | Drop the path, for example `http://floci-gcp:4588`. |
| `BERITE_GCP_ENDPOINT_URL needs BERITE_GCP_CREDENTIALS_FILE` | Set the key file too, or empty `BERITE_GCP_ENDPOINT_URL`. |
| `BERITE_GCP_CREDENTIALS_FILE: want …` | Give the absolute path of a service account key (JSON with `"type": "service_account"`) that `SCAN_UID` can read. Other key types (`external_account`, `authorized_user`) are refused. |
| `BERITE_GCP_CREDENTIALS_FILE: the key's token_uri must be …` | Without an endpoint setting, the key's `token_uri` must be `https://oauth2.googleapis.com/token`; with `BERITE_GCP_ENDPOINT_URL`, it must start with that endpoint and `/`. |
| `BERITE_OCI_TENANCY_ID, BERITE_OCI_USER_ID, BERITE_OCI_KEY_FILE, BERITE_OCI_REGION: set all four or none` | Set all four OCI settings, or empty all four. |
| `BERITE_OCI_TENANCY_ID: want the tenancy's OCID …` | Use the OCID from the tenancy's details, `ocid1.tenancy.…`, not a compartment's. |
| `BERITE_OCI_USER_ID: want the API key user's OCID …` | Use the user's OCID, `ocid1.user.…`, not its name. |
| `BERITE_OCI_REGION: want the tenancy's home region …` | Use the region identifier, for example `us-ashburn-1`, not its display name. |
| `BERITE_OCI_KEY_FILE: want …` | Give the absolute path of the API private key (PEM, RSA) that `SCAN_UID` can read. A key with a passphrase is refused; write a copy without it with `openssl rsa -in berite-oci.pem -out berite-oci-plain.pem`. If the file doesn't exist, `docker compose up` stops before Berite starts, with `bind source path does not exist: <path>`; put the key file at that path and start again. |
| `BERITE_OCI_KEY_FILE: the key is readable by other users (chmod 0400)` | Run `chmod 0400` on the key file, or `0440` if the group needs it, then restart the worker. |
| `bind source path does not exist: <path>` (from `docker compose up`) | A credential or CA file setting such as `BERITE_OCI_KEY_FILE` or `BERITE_GCP_CREDENTIALS_FILE`, or `DOCKER_SOCKET`, names a file that doesn't exist. Put the file there or fix the path, then start again. |
| `mount path must be absolute` (from `docker compose up`) | A credential or CA file setting such as `BERITE_OCI_KEY_FILE` or `BERITE_GCP_CREDENTIALS_FILE` is a relative path. Use the absolute path. |
| `BERITE_OCI_ENDPOINT_URL: want https://<host>[:port] of an OCI-compatible API` | Use `https://`, no path, and a port from 1 to 65535 or none, for example `https://floci-oci:4599`. |
| `BERITE_OCI_ENDPOINT_URL needs BERITE_OCI_TENANCY_ID, …` | Set the four OCI settings too, or empty `BERITE_OCI_ENDPOINT_URL`. |
| `BERITE_OCI_CA_FILE needs BERITE_OCI_ENDPOINT_URL` | The CA file is only for an emulator. Empty `BERITE_OCI_CA_FILE` to scan real OCI. |
| `BERITE_OCI_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----` and that `SCAN_UID` can read. |
| `schema is at …, this binary needs …` | The `migrate` job didn't run. Start with `docker compose up -d --wait`, not by starting `api` alone. |
| `BERITE_GITEA_URL: want https://<host>[:port] (no path, no credentials)` | Use `https://` in lower case, your Gitea's host, and a port from 1 to 65535 or none, for example `https://gitea.example.org`. |
| `BERITE_GITEA_URL: want a host other than github.com and BERITE_GITLAB_URL's` | Gitea needs its own host. Empty `BERITE_GITEA_URL` if your Git host is GitHub or GitLab. |
| `BERITE_GITEA_TOKEN needs BERITE_GITEA_URL: set it, or leave both empty` | Set `BERITE_GITEA_URL`, or empty both. |
| `BERITE_GIT_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----` and that `SCAN_UID` can read, not a folder, a relative path or a path with `..` or `.` in it. If the file doesn't exist, `docker compose up` stops before Berite starts, with `bind source path does not exist: <path>`. |
| `BERITE_GIT_CA_FILE: holds a private key; keep only the CA certificate(s)` | The file has a private key next to the certificate. Write a copy with the `CERTIFICATE` blocks only and point the setting at it. |
| `BERITE_GIT_CA_FILE needs BERITE_GITLAB_URL or BERITE_GITEA_URL: it is trusted only for those hosts. Servers saved in the app don't need it: empty this line` | Set your GitLab's or Gitea's URL, or empty `BERITE_GIT_CA_FILE`. |
| `BERITE_GIT_CA_FILE: BERITE_GITLAB_URL is github.com's, which never trusts a private CA` | Set `BERITE_GITLAB_URL` to your GitLab, or empty it. |
| `BERITE_SCAN_REGISTRY_URL: want https://<host>[:port] (no path, no credentials)` (or `BERITE_SCAN_REGISTRY_STORAGE_URL`) | Use `https://`, the host and a port from 1 to 65535 or none, for example `https://harbor.example.com`. |
| `BERITE_SCAN_REGISTRY_IMAGES needs BERITE_SCAN_REGISTRY_URL` | Set `BERITE_SCAN_REGISTRY_URL`, or empty `BERITE_SCAN_REGISTRY_IMAGES`. |
| `BERITE_SCAN_REGISTRY_IMAGES: line 2 names no tag: add one (:stable) or a pattern (:v2.*)` | Name the tag you deploy, for example `tools/api:stable`: see [Name the tag you deploy](../use/registries.md#name-the-tag-you-deploy). |
| `BERITE_SCAN_REGISTRY_IMAGES: line 1 is not [<project or owner>/]<image>:<tag> without the registry's address (* and ? make the tag a pattern)` | Write `tools/app:stable`, not `harbor.example.com/tools/app:stable`, and the image's name in lower case. |
| `BERITE_SCAN_REGISTRY_IMAGES: at most 100 lines, not 101` | Remove lines. |
| `BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD: set both or neither` | Set both: on Harbor the robot account's name and its secret, on Gitea and Forgejo a user's name and its token, on AWS ECR an access key's ID and its secret. Or empty both. |
| `BERITE_SCAN_REGISTRY_USER, BERITE_SCAN_REGISTRY_PASSWORD and BERITE_SCAN_REGISTRY_CA_FILE need BERITE_SCAN_REGISTRY_URL` | Set `BERITE_SCAN_REGISTRY_URL`, or empty all three. |
| `BERITE_SCAN_REGISTRY_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----` and that `SCAN_UID` can read. |
| `BERITE_OPENPROJECT_URL: want https://<host>[:port] (no path, no credentials)` | Use `https://`, your OpenProject's host and a port from 1 to 65535 or none, for example `https://openproject.example.org`. OpenProject under a sub-path, such as `https://example.org/openproject`, isn't supported. |
| `BERITE_OPENPROJECT_TOKEN and BERITE_OPENPROJECT_CA_FILE need BERITE_OPENPROJECT_URL: …` | Set `BERITE_OPENPROJECT_URL`, or empty all three OpenProject settings. |
| `BERITE_OPENPROJECT_CA_FILE: BERITE_OPENPROJECT_URL is OpenProject's cloud, which never needs a private CA` | Empty `BERITE_OPENPROJECT_CA_FILE`. |
| `BERITE_OPENPROJECT_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----`, not a folder, a relative path or a path with `..` or `.` in it. |
| `BERITE_OPENPROJECT_CA_FILE: holds a private key; keep only the CA certificate(s)` | Write a copy with the `CERTIFICATE` blocks only and point the setting at it. |
| `BERITE_TAIGA_URL: want https://<host>[:port] (no path, no credentials)` | Use `https://`, your Taiga's host and a port from 1 to 65535 or none, for example `https://taiga.example.org`. Taiga under a sub-path, such as `https://example.org/taiga`, isn't supported. |
| `BERITE_TAIGA_TOKEN and BERITE_TAIGA_CA_FILE need BERITE_TAIGA_URL: set it, or leave all three empty` | Set `BERITE_TAIGA_URL`, or empty all three Taiga settings. |
| `BERITE_TAIGA_CA_FILE: BERITE_TAIGA_URL is Taiga's cloud, which never needs a private CA` | Empty `BERITE_TAIGA_CA_FILE`. |
| `BERITE_TAIGA_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----`, not a folder, a relative path or a path with `..` or `.` in it. |
| `BERITE_TAIGA_CA_FILE: holds a private key; keep only the CA certificate(s)` | Write a copy with the `CERTIFICATE` blocks only and point the setting at it. |
| `worker: the database pool needs at least 4 connections, DATABASE_URL has pool_max_conns=3` | Your own worker `DATABASE_URL` needs `pool_max_conns=4` or more. |
| `BERITE_CHAT_URL needs BERITE_CHAT: …` (or another `BERITE_CHAT_*` setting) | Set `BERITE_CHAT` to `mattermost`, `zulip` or `matrix`, or empty every `BERITE_CHAT_*` setting. |
| `BERITE_CHAT: want mattermost, zulip or matrix, or empty for no chat` | Use one of those three words. |
| `BERITE_CHAT_URL is required with BERITE_CHAT: the chat server's https://<host>[:port]` | Set the chat server's URL. |
| `BERITE_CHAT_URL: want https://<host>[:port] (no path, no credentials)` | Use `https://`, the chat server's host and a port from 1 to 65535 or none, for example `https://chat.example.org`. A chat server under a sub-path isn't supported. |
| `BERITE_CHAT_ALERT_TOKEN: want …` | Mattermost: only the 26 characters at the end of the webhook's URL, not the whole URL. Zulip: the incoming webhook bot's API key. Matrix: the bot's access token from [its login](../use/chatops/matrix.md#2-the-bots-access-token). |
| `BERITE_CHAT_COMMAND_TOKEN: want …` | Mattermost: the slash command's token. Zulip: the `token=` line of the outgoing webhook bot's zuliprc, not its API key. |
| `BERITE_CHAT_COMMAND_TOKEN: Matrix needs no command token: …` | Empty it: on Matrix, `BERITE_CHAT_ALERT_TOKEN` also reads commands. |
| `BERITE_CHAT_ALERT_BOT is required with BERITE_CHAT_ALERT_TOKEN on Zulip: …` / `BERITE_CHAT_ALERT_CHANNEL is required …` | Set the bot's email and the channel's name too. |
| `BERITE_CHAT_ALERT_BOT: want the bot's email, e.g. berite-alerts-bot@chat.example.org` | Copy the whole email from the bot's row in Zulip. |
| `BERITE_CHAT_ALERT_CHANNEL is for Zulip: …` / `BERITE_CHAT_ALERT_BOT is for Zulip: …` | Mattermost: a webhook posts only to its own channel, so empty both. Matrix: Berite posts as the bot the token belongs to, so empty `BERITE_CHAT_ALERT_BOT`. |
| `BERITE_CHAT_ALERT_CHANNEL: want the alert room's id, like !abc123:example.org (Element: Room settings, Advanced)` | Matrix: the room's id, which starts with `!`, not its name or its `#` address: [where to find it](../use/chatops/matrix.md#4-a-room-without-encryption). |
| `BERITE_CHAT_CHANNELS is required with BERITE_CHAT_COMMAND_TOKEN: …` | List the ids of the channels commands may come from. |
| `BERITE_CHAT_CHANNELS: want a comma list of …` / `BERITE_CHAT_USERS: want a comma list of …` | Use ids, not names: [where to find them](../use/chatops/index.md#set-it-up). Matrix user ids are in lower case, like `@alice:example.org`. |
| `BERITE_CHAT_SIGNING_KEY is required with BERITE_CHAT_COMMAND_TOKEN on Mattermost: …` / `BERITE_CHAT_SIGNING_KEY: want Mattermost's AsymmetricSigningPublicKey …` | Copy `AsymmetricSigningPublicKey` from the URL in the message: [step 3](../use/chatops/mattermost.md#3-commands-a-slash-command). |
| `BERITE_CHAT_SIGNING_KEY is for Mattermost: …` | Empty it: Zulip signs nothing, and a Matrix homeserver sets each command's sender itself. |
| `BERITE_CHAT_CA_FILE: want the absolute path of a PEM CA file the worker can read` | Give the absolute path of a file that starts with `-----BEGIN CERTIFICATE-----`. |

A send to OpenProject that fails says why in the app; see [Send to OpenProject → Troubleshooting](../use/openproject.md#troubleshooting). The same goes for Taiga: [Send to Taiga → Troubleshooting](../use/taiga.md#troubleshooting). A chat alert or command that fails: see [Chat alerts and commands → Troubleshooting](../use/chatops/index.md#troubleshooting).

`docker compose up` itself stops early when a required value is missing, with a message such as `set BERITE_FINGERPRINT_KEY in .env`.

## Port 8080 is in use

`docker compose up` stops with `port is already allocated` when another program already uses port 8080. Pick a free port, for example 8081, and put it in a file called `compose.override.yaml` next to `compose.yaml`. Compose reads that file by itself:

```yaml
services:
  api:
    ports: !override # needs Docker Compose 2.24.4 or later
      - "127.0.0.1:8081:8080"
```

So that the links to choose a password have the new port, set `BERITE_PUBLIC_URL=http://berite.localhost:8081` in `.env`. Then run `docker compose up -d --wait` again, and use the new port in every address in these docs. `!override` needs Docker Compose 2.24 or later. Without it, Compose adds your port and still asks for 8080.

To run a second Berite on the same server, for example a test install next to the real one, use another checkout with its own `.env`. In that `.env`, set a new port as above, and give these settings values the first install doesn't use:

```sh
COMPOSE_PROJECT_NAME=berite-test
BERITE_DAST_NETWORK=berite-test_dast
BERITE_GIT_NETWORK=berite-test_git
BERITE_CLOUD_NETWORK=berite-test_cloud
BERITE_FETCH_NETWORK=berite-test_fetch
```

The networks need names of their own because each worker removes scan containers that an earlier one left on its networks. With the same names, two installs would remove each other's.

Give it a name of its own too, for example `BERITE_PUBLIC_URL=http://berite-test.localhost:8081`, and open it there. Browsers don't keep the cookies of two ports apart, so under the same name, signing in to one signs you out of the other.

Also give it its own `BERITE_VULNDB_DIR` and `BERITE_BLOB_DIR`. Without a new `COMPOSE_PROJECT_NAME`, the second checkout takes over the first install's containers.

## The scan root belongs to root

If `BERITE_SCAN_ROOT` didn't exist when Berite first started, Docker created it, owned by root. Putting a project in it then fails with `Permission denied`. Give the folder to `SCAN_UID`, from the folder that holds `compose.yaml`:

```sh
set -a; . ./.env; set +a
sudo chown "$SCAN_UID:$SCAN_GID" "$BERITE_SCAN_ROOT"
```

The containers see the new owner at once, so you don't need to restart them. If Docker also created `BERITE_VULNDB_DIR` or `BERITE_BLOB_DIR`, give them to `SCAN_UID` the same way.

## A scan says it found nothing

Before you trust "0 findings", look at the scan's coverage gaps: files Berite could not fully check are listed there instead of being skipped silently. See [Coverage gaps](../use/coverage-gaps.md).

## Secrets not fully checked

The scan is `done`, but its page has a **Secrets not fully checked** panel, or `coverage_gaps` has a gap with `"check": "secrets"`. Its `scanner` says which secret scanner's results are missing; the other one's count. The missing scanner's open secret findings stay open, and a pull or merge request gets the commit status `error`.

| The gap | Cause | What to do |
|---|---|---|
| `betterleaks`, `scan incomplete`: "Betterleaks did not finish its scan, so it did not check every file for secrets and its earlier secret findings stay open" | Betterleaks ran longer than 5 minutes and was stopped, or it said itself that its scan is incomplete. A huge archive in the scanned files, such as a zip that unpacks to hundreds of GiB, can do it: Betterleaks reads every file inside. The 5 minutes aren't a setting. | Find the large archive, remove it or move it out of the repository, and scan again. |
| `gitleaks` or `betterleaks`, `killed at its memory limit`: "… ran out of memory, so it checked no file for secrets and its earlier secret findings stay open" | The scanner hit its 1 GiB limit, for example on one huge file full of tokens. | Find that file, remove it or move it out of the repository, and scan again. |
| `gitleaks` or `betterleaks`, `report over its read budget`: "… reported more secrets than Berite reads back in one scan (8 GiB of files), so its later findings are missing from this scan and its earlier secret findings stay open" | Berite reads each secret back from its file to locate it, and stops after 8 GiB of reads in one scan, for example with thousands of secrets in huge files. The 8 GiB aren't a setting. | Find the large files with many secrets, often vendored or generated ones, remove them or move them out of the repository, and scan again. |
| No gap, but a secret in a zip inside another archive isn't found | Betterleaks skips a zip or 7z file of 512 bytes or more inside another archive, and Gitleaks reads no archives (see [Secrets](../use/checks.md#secrets)). | Keep secrets out of archives. To check one, unpack the outer archive into a folder and scan that folder. |

## Berite shows no scans after an upgrade

Berite starts, but the app has no scans, findings or repositories, and `docker volume ls` lists both a `_pg18` and a `_pg19` volume. The new version runs PostgreSQL 19, which can't read PostgreSQL 18's data, so it started on a new, empty `pg19` volume. The upgrade step was skipped. Nothing is lost: your data is still in `pg18`.

Berite now stops before it starts on that empty database: `docker compose up` fails with `service "migrate" didn't complete successfully: exit 1`, and `docker compose logs migrate` shows `not migrating: this PostgreSQL 19 database is empty and PostgreSQL 18's data is still in volume berite_pg18`. The fix is the same.

Removing `pg19` also removes anything done since the upgrade. Then go back to the version you came from and follow [Upgrade to PostgreSQL 19](upgrading.md#upgrade-to-postgresql-19) from step 1:

```sh
docker compose down
docker volume rm berite_pg19
git checkout <old version>
```

With another `COMPOSE_PROJECT_NAME`, the volume is `<project>_pg19`.

Don't point PostgreSQL 19 at the old volume instead: the `db` container then stops at once, and `docker compose logs db` shows `Error: in 18+, these Docker images are configured to store database data in a` … `there appears to be PostgreSQL data in:` `/var/lib/postgresql/18/docker`.

## You can't sign in

| What you see | What to do |
|---|---|
| "Nobody has an account yet" | Make the first Admin on the server: `docker compose exec api /berite admin yourname`. |
| "Signing in needs HTTPS at this address" | You opened Berite over plain HTTP from another computer. Use a [reverse proxy with HTTPS](security.md#reverse-proxy), or an SSH tunnel and `http://berite.localhost:8080`. |
| "Berite doesn't know this address" | Set `BERITE_PUBLIC_URL` to the address you opened, or add its host to `BERITE_ALLOWED_HOSTS`. Then run `docker compose up -d`. |
| "The name or the password is wrong" | Berite says the same when the name doesn't exist or the account is switched off. An Admin sees which under **Users** and can make a link for a new password. |
| "Too many tries", or `429` | Somebody typed ten wrong passwords for this name. Wait 15 minutes, or run the command from the first line with your name: it ends the wait and prints a new link. |
| "This link was used before, or it is older than 24 hours" | Ask an Admin for a new one, or run that command again. |
| "Another app on this address uses the same cookie as Berite" | Open Berite at `http://berite.localhost:8080`, or give it a host name of its own. |

No Admin can get in any more? The command always works for whoever can run it on the server: see [Locked out](../use/accounts.md#make-the-first-admin).

## The API answers with an error

| Status | Usual cause |
|---|---|
| `401 {"error":"not signed in"}` | The `Authorization: Bearer` header is missing, or its token is wrong, deleted or past its end. The shared token also gets this once an Admin has switched it off. |
| `403 {"error":"your role can't do this"}` | The account's [role](../use/accounts.md#what-each-role-may-do) is too low, or the route takes no token. |
| `403 {"error":"this token may only read"}` | Make a token without **It may only read**. |
| `403 {"error":"Not in one of your teams. Ask an Admin"}` | Only an Admin may scan or import [something new](../use/accounts.md#what-counts-as-new). |
| `403 {"error":"this request came from another address"}` | A proxy without HTTPS changes the `Host` header. Pass it on (nginx: `proxy_set_header Host $host;`), or better, use HTTPS. |
| `421 {"error":"host not allowed"}` | You reached Berite under a host name that isn't in `BERITE_ALLOWED_HOSTS` or `BERITE_PUBLIC_URL`. |
| `415` | The request body isn't sent as `Content-Type: application/json`. |
| `400 {"error":"path is outside BERITE_SCAN_ROOT"}` | The path isn't inside the scan root. Give it relative to the scan root (`myrepo`) or as an absolute path inside it. |

The [API reference](../api/index.md#errors) lists the error format.
