---
revision_date: 2027-01-02
---

# What leaves your network

Berite is built so that your code, your findings and your credentials stay on your servers. This page lists every destination outside the host that Berite can reach, what turns each one on, and its default. There is no telemetry and no update check.

Nothing else has a route out. The `api`, `worker`, database and every scanner container sit on Docker networks marked `internal`: no outbound NAT and no outside DNS. The `api`'s published port is on a network with outbound NAT turned off. Only `dbupdate` and the allow-list proxies are on a network with internet access.

## Every destination

All of them are HTTPS on port 443 unless a port is named.

**A scan reaches only its own server.** The table lists what each feature can need. While a scan runs, `git-proxy`, `cloud-proxy` or `fetch-proxy` lets through only the server of that scan. A clone from your GitLab can't reach `github.com`, and an AWS scan can't reach your cluster. Between scans, these three let nothing through; see [One server per scan](security.md#one-server-per-scan). `git-api-proxy` and `ai-proxy` serve the worker itself. `git-api-proxy` is open for the servers that have a login, and for no others; `ai-proxy` for the one model server.

| Destination | Who connects | Turned on by | Default |
|---|---|---|---|
| `grype.anchore.io`, `osv-vulnerabilities.storage.googleapis.com`, `vuln.go.dev`, `ghcr.io`, `pkg-containers.githubusercontent.com`, `github.com`, `codeload.github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | `dbupdate`; redirects to other hosts are refused | running `docker compose run --rm dbupdate`, by hand or from your cron | Only when you run it |
| `github.com`, `gitlab.com` and the GitLab, Gitea and Forgejo servers an Admin [connected](../use/repositories/index.md#connect-a-git-server) or `.env` names | Clone containers, through `git-proxy`: only the server the repository is on | A scan of a repository an Admin added | Only while a repository is cloned |
| The same servers, for GitHub `api.github.com` | The `worker`'s pull request feedback and its [check of the token](#the-token-check), through `git-api-proxy` | A saved login, or a token in `.env` | Off |
| AWS API hosts: `<service>[.<region>].amazonaws.com` for the services the cloud scanner reads, `<bucket>.s3[.<region>].amazonaws.com`, `<account>.s3-control.<region>.amazonaws.com` and `<account>.ddb.<region>.amazonaws.com` | The cloud scanner (Prowler), through `cloud-proxy` | `COMPOSE_PROFILES=cloud` and AWS keys | Off |
| Azure: `login.microsoftonline.com`, `management.azure.com`, `graph.microsoft.com`, `api.loganalytics.io` and `<vault>.vault.azure.net` | The cloud scanner (Prowler), through `cloud-proxy` | `COMPOSE_PROFILES=cloud` and the Azure service principal | Off |
| Google Cloud: `<name>.googleapis.com`, one label before `googleapis.com` (sign-in, API discovery and each service the cloud scanner reads) | The cloud scanner (Prowler), through `cloud-proxy` | `COMPOSE_PROFILES=cloud` and a GCP key file | Off |
| OCI: `<service>.<region>.oraclecloud.com` for audit, database, iaas, kms, notification, objectstorage and telemetry; `<service>.<region>.oci.oraclecloud.com` for cloudguard-cp-api, events, filestorage, functions, identity, logging and query; `analytics.<region>.ocp.oraclecloud.com`, `integration.<region>.ocp.oraclecloud.com`, `<vault>-management.kms.<region>.oraclecloud.com` and `idcs-<id>.identity.oraclecloud.com` (identity domains) | The cloud scanner (Prowler), through `cloud-proxy` | `COMPOSE_PROFILES=cloud` and the OCI API key settings | Off |
| The host and port of `BERITE_K8S_URL` | The [cluster scanner](../use/kubernetes.md) (Kubescape), through `cloud-proxy` | `COMPOSE_PROFILES=cloud` and the four `BERITE_K8S_` settings | Off |
| Your web app targets (`BERITE_DAST_TARGETS`) | The web app scanners (ZAP, Nuclei, Artemis) | the allow-list | Off. Targets must be containers on the internal DAST network, so this traffic never leaves the host. |
| The host and port of `BERITE_AI_BASE_URL`, over HTTP or HTTPS as the URL says | The `worker`'s AI assist calls, through `ai-proxy` | `COMPOSE_PROFILES=ai` and `BERITE_AI_BASE_URL` | Off |
| The host and port of `BERITE_OPENPROJECT_URL` | The `worker`'s [Send to OpenProject](../use/openproject.md) calls, through `git-api-proxy` | `BERITE_OPENPROJECT_URL` and `BERITE_OPENPROJECT_TOKEN` | Off |
| The host and port of `BERITE_TAIGA_URL` | The `worker`'s [Send to Taiga](../use/taiga.md) calls, through `git-api-proxy` | `BERITE_TAIGA_URL` and `BERITE_TAIGA_TOKEN` | Off |
| The host and port of `BERITE_CHAT_URL` (your Mattermost, Zulip or Matrix homeserver) | The `worker`'s [chat alerts](../use/chatops/index.md), and on Matrix its command reading, through `git-api-proxy`. Mattermost and Zulip commands come in through your reverse proxy; the api makes no call out. | `BERITE_CHAT`, `BERITE_CHAT_URL` and `BERITE_CHAT_ALERT_TOKEN` | Off |
| The host and port of `BERITE_SCAN_REGISTRY_URL`, and of `BERITE_SCAN_REGISTRY_STORAGE_URL` if set. For AWS ECR also `api.ecr.<region>.amazonaws.com`, which gives the password, and `prod-<region>-starport-layer-bucket.s3.<region>.amazonaws.com`, where AWS stores the images | The download container for [images from a registry](../use/registries.md), through `fetch-proxy` | `COMPOSE_PROFILES=registry`, `BERITE_SCAN_REGISTRY_URL`, `BERITE_SCAN_REGISTRY_IMAGES` and the login | Off |
| The sources the Dockerfiles pin: Docker Hub, `gcr.io`, `ghcr.io`, `pypi.org` and `files.pythonhosted.org`, `dl-cdn.alpinelinux.org`, `proxy.golang.org`, `registry.npmjs.org`, GitHub release downloads and source archives (`codeload.github.com`) | Your Docker daemon and the build steps | `docker compose build` or `up --build` | Only when you build |
| `ghcr.io` and `pkg-containers.githubusercontent.com`, for Berite's own images | Your Docker daemon | `docker compose pull`, or `up` when an image is missing | With `BERITE_REGISTRY=ghcr.io/berite-dev/` |

An endpoint setting (`BERITE_AWS_ENDPOINT_URL`, `BERITE_AZURE_ENDPOINT_URL`, `BERITE_GCP_ENDPOINT_URL` or `BERITE_OCI_ENDPOINT_URL`) is for an emulator container on `BERITE_CLOUD_NETWORK`, for tests. That provider's scans reach it directly, never through `cloud-proxy`. Nothing outside that network can be reached: a real cloud endpoint or an S3-compatible store on your LAN fails the scan with `cloud_unreachable`. But every container attached to that network can be reached by those scans, so attach only the emulators. A host Prowler still has built in fails there instead of going out: Azure scans look up the tenant name on `graph.microsoft.com`, which shows up as a coverage gap on `azure_provider`. `GET /v1/outbound` lists only the endpoint hosts; with the Azure, GCP and OCI emulator settings of the [Configuration](configuration.md#cloud-accounts) examples:

```json
{"host":"floci-az:4577","feature":"Azure cloud scans (Prowler)","internal":false}
{"host":"floci-gcp:4588","feature":"GCP cloud scans (Prowler)","internal":false}
{"host":"floci-oci:4599","feature":"OCI cloud scans (Prowler)","internal":false}
```

The proxies refuse everything not on their list with `403` before they connect anywhere: other host names (also look-alikes such as `github.com.evil` or a trailing dot), IP addresses, other ports and plain HTTP. They log one line per request (client, method, host and port), never headers, so never a token.

### When an Admin adds a server

Admins can add a Git server in the browser at any time. So you notice each new address:

- **Network** lists it from then on, with the next load of the page.
- **Log** gets a line **New address**, for example `https://git.example.org`, from **Berite itself**.
- If [chat alerts](../use/chatops/index.md) are on, your channel gets a message: "Berite now connects to a new address".

The worker writes the line before it connects there for the first time, and the api can't prevent it. Addresses in `.env` get a line too, but no chat message.

The form refuses some addresses: this server itself (`localhost`, `127.0.0.1` and other spellings), link-local addresses such as `169.254.169.254`, IPv6 addresses, and [three ports](#ports-a-scan-cant-use). Private addresses such as `10.0.0.5` are allowed, because company Git servers live there. If `.env` has an address the form refuses, that login goes on working from `.env`.

After you delete a server or change its address, `git-api-proxy` closes the old one with the worker's next call, or after five minutes at the latest. Only the worker can use that proxy.

### Ports a scan can't use

`git-proxy`, `cloud-proxy` and `fetch-proxy` refuse ports 80, 3128 and 10250 for every host. A cloud's key service, Berite's own proxies and the kubelet listen there. If your Git server, registry or cluster has its HTTPS address on one of these ports, its scans fail with `proxy_not_ready`. Give it another port, such as 443, and change its address in Berite. For a Git server, the form under **Integrations** refuses these ports at once.

The worker itself never connects to a registry. A separate container downloads the images you list from it, as files. Every scanner image must already be on the host; a missing one fails the scan with `sandbox_error` and makes no network call.

## The token check

When an Admin saves or tests a login and after each repository scan, Berite asks the Git server once whether it knows the token. Without a token there is no request. For a token in `.env`, it also asks when the worker starts, and once more after a minute if there was no clear answer. For a gitlab.com token there, the start asks only if a repository there is registered.

| Provider | Request |
|---|---|
| GitHub | `GET https://api.github.com/rate_limit` |
| GitLab | `GET <its address>/api/v4/personal_access_tokens/self` |
| Gitea and Forgejo | `GET <its address>/api/v1/user` |

The request carries the token and nothing about your code. It ends after 10 seconds, follows no redirect, and neither the start nor the scan waits for it. Berite stores only the time and which of its own few answers fits, such as accepted, refused or certificate not trusted, never the server's own text. **Repositories** and [Integrations](../use/integrations.md) show the result.

## On Kubernetes

The destinations are the same, and a scan reaches only its own server there too. `git-proxy`, `git-api-proxy`, `cloud-proxy` and `ai-proxy` always run. What they let through depends on your [values](configuration.md#on-kubernetes) and on what has a login:

- **Clones, cloud scans and cluster scans** have no switch: `git-proxy` and `cloud-proxy` let something through only while such a scan runs.
- **`git-api-proxy`** opens the Git servers that have a login, and the addresses in `openproject.url`, `taiga.url` and `chat.url`. With none of these, nothing listens there. `git.enabled` has no effect any more.
- **AI assist:** `ai-proxy` lets nothing through unless `ai.enabled` is `true`.

Images from a registry aren't available there yet. The `dbupdate` CronJob runs every day by itself.

NetworkPolicies take the place of Docker's internal networks. Only the `dbupdate` pods (on port 443) and the proxies may connect outside the cluster, to any IPv4 address except the link-local range `169.254.0.0/16`; the proxies' own allow-lists do the rest. The `api`, the worker and every scanner pod can't. The worker, `dbupdate` and the proxies use cluster DNS, which passes names outside the cluster to the node's resolvers.

Nothing is built. Your nodes pull Berite's images from `ghcr.io` (or your own registry), by digest, when a pod first needs them.

Web app targets are pods in another namespace of the cluster, so that traffic never leaves it.

## Ask your install

In the app, open **Network**. Only [Admins](../use/accounts.md#what-each-role-may-do) see it. It lists the hosts your running configuration can reach and the feature that needs each one. Some lines are summaries: OCI shows as `*.oraclecloud.com`, and `cloud-proxy` lets through only the patterns in the table above.

<a href="../assets/screens/network-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/network-mobile-light.webp 1.5x"><img src="../assets/screens/network-light.webp#only-light" alt="The Network page: the vulnerability data hosts, GitHub and two Gitea servers with a login, gitlab.com for public clones, the AWS endpoint and the DAST target, each with the feature that needs it"></picture></a>
<a href="../assets/screens/network-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/network-mobile-dark.webp 1.5x"><img src="../assets/screens/network-dark.webp#only-dark" alt="The Network page: the vulnerability data hosts, GitHub and two Gitea servers with a login, gitlab.com for public clones, the AWS endpoint and the DAST target, each with the feature that needs it"></picture></a>

With the API and an Admin's token, `GET /v1/outbound` returns the same list (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/outbound | jq -c '.destinations[]'
```

On a fresh install with nothing turned on:

```json
{"host":"grype.anchore.io","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"osv-vulnerabilities.storage.googleapis.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"ghcr.io","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"pkg-containers.githubusercontent.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"github.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"codeload.github.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"release-assets.githubusercontent.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"objects.githubusercontent.com","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"vuln.go.dev","feature":"vulnerability data update (berite dbupdate)","internal":false}
{"host":"github.com","feature":"GitHub repo scans (public clones)","internal":false}
{"host":"gitlab.com","feature":"GitLab repo scans (public clones)","internal":false}
```

github.com and gitlab.com are there from the start, for public repositories. They are reachable only while a repository there is being cloned. A Git server with a login has another text; here a Gitea at `https://gitea.berite.test:3000` (a test install):

```json
{"host":"gitea.berite.test:3000","feature":"Gitea repo scans (clone, API, PR/MR feedback)","internal":false}
```

Your OpenProject is listed only while `BERITE_OPENPROJECT_URL` is set; with `BERITE_OPENPROJECT_URL=https://openproject.berite.test:8443` (a test install):

```json
{"host":"openproject.berite.test:8443","feature":"OpenProject work packages (Send to OpenProject)","internal":false}
```

Your Taiga is listed only while `BERITE_TAIGA_URL` is set; with `BERITE_TAIGA_URL=https://taiga.berite.test:8443` (a test install):

```json
{"host":"taiga.berite.test:8443","feature":"Taiga issues (Send to Taiga)","internal":false}
```

Your container registry is listed only while `BERITE_SCAN_REGISTRY_URL` is set, and its storage while `BERITE_SCAN_REGISTRY_STORAGE_URL` is; with `BERITE_SCAN_REGISTRY_URL=https://harbor.example.com` and `BERITE_SCAN_REGISTRY_STORAGE_URL=https://s3.example.com` (a test install):

```json
{"host":"harbor.example.com","feature":"Registry image downloads (when COMPOSE_PROFILES has registry)","internal":false}
{"host":"s3.example.com","feature":"Registry image downloads (when COMPOSE_PROFILES has registry)","internal":false}
```

For AWS ECR, with `BERITE_SCAN_REGISTRY_URL=https://000000000000.dkr.ecr.eu-central-1.amazonaws.com`:

```json
{"host":"000000000000.dkr.ecr.eu-central-1.amazonaws.com","feature":"Registry image downloads (when COMPOSE_PROFILES has registry)","internal":false}
{"host":"api.ecr.eu-central-1.amazonaws.com","feature":"Registry image downloads (when COMPOSE_PROFILES has registry)","internal":false}
{"host":"prod-eu-central-1-starport-layer-bucket.s3.eu-central-1.amazonaws.com","feature":"Registry image downloads (when COMPOSE_PROFILES has registry)","internal":false}
```

Your chat server is listed only while `BERITE_CHAT_URL` is set and the worker has `BERITE_CHAT_ALERT_TOKEN`; with `BERITE_CHAT_URL=https://mm.berite.test:8065` (a test install):

```json
{"host":"mm.berite.test:8065","feature":"Chat alerts (Mattermost)","internal":false}
```

For Zulip, the feature reads `Chat alerts (Zulip)`. For Matrix, with `BERITE_CHAT_URL=https://matrix.example.org:8443` (a test install):

```json
{"host":"matrix.example.org:8443","feature":"Chat alerts and commands (Matrix)","internal":false}
```

## No internet at all

With no Git, cloud, AI, OpenProject, Taiga, chat or container registry settings, the only outbound traffic is `dbupdate`. You can stop running it and copy the vulnerability data in instead; see [Air-gapped installs](vulnerability-data.md#air-gapped-installs).
