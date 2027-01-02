---
revision_date: 2027-01-02
---

# Change settings

On Kubernetes, Berite's settings live in three places:

| Where | What | Example |
|---|---|---|
| Your values files | Everything that isn't secret | `git.enabled`, `worker.scanTimeout`, `api.allowedHosts` |
| Secret `berite-env`, from `.env` | Passwords, tokens and keys | `BERITE_FINGERPRINT_KEY`, `BERITE_GITHUB_TOKEN` |
| Secret `berite-files` | CA certificates and key files | `git-ca.pem`, `oci-key.pem` |

[Configuration → On Kubernetes](../configuration.md#on-kubernetes) lists which setting each value sets, and the keys the chart reads from `berite-env`.

## Change a value

Edit your values file, then upgrade with every values file you installed with. A file you leave out goes back to the chart's defaults:

```sh
helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml -f berite-values.yaml --wait --timeout 15m
```

Pods whose settings changed are recreated. The worker runs its self-checks again, so this takes about as long as the install.

## Change a secret

Edit `.env`, replace `berite-env` with it, then restart the api and the worker, which read the Secret only when they start:

```sh
kubectl -n berite create secret generic berite-env --from-env-file=.env --dry-run=client -o yaml | kubectl replace -f -
kubectl -n berite rollout restart deployment/berite-api deployment/berite-worker
```

People's passwords and tokens aren't in this Secret. Change those in the app: see [Accounts, roles and tokens](../../use/accounts.md).

## Change the database passwords

You need this only [after a break-in](../security.md#after-a-break-in). Change the superuser's password in the database and all four in `.env`, then replace the Secret:

```sh
new=$(openssl rand -hex 24)
echo "ALTER ROLE berite PASSWORD '$new'" | kubectl -n berite exec -i berite-postgres-0 -- psql -U berite -d berite
sed -i "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$new/" .env
for v in POSTGRES_APP_PASSWORD POSTGRES_API_PASSWORD POSTGRES_WORKER_PASSWORD; do
  sed -i "s/^$v=.*/$v=$(openssl rand -hex 24)/" .env
done
kubectl -n berite create secret generic berite-env --from-env-file=.env --dry-run=client -o yaml | kubectl replace -f -
kubectl -n berite rollout restart deployment/berite-worker
kubectl -n berite rollout status deployment/berite-worker --timeout=5m
kubectl -n berite rollout restart deployment/berite-api
```

The worker comes first, because it sets the other three passwords in the database when it starts.

!!! warning "Not verified yet"
    We ran the same change with Docker Compose, not on a cluster. With your own PostgreSQL (`externalDatabase`), change the passwords there.

## Add a file

A CA certificate or key file goes into Secret `berite-files` under a fixed key, and the matching value under `files` turns it on:

| Key in `berite-files` | Value | Setting it sets |
|---|---|---|
| `git-ca.pem` | `files.gitCA` | `BERITE_GIT_CA_FILE` |
| `openproject-ca.pem` | `files.openprojectCA` | `BERITE_OPENPROJECT_CA_FILE` |
| `taiga-ca.pem` | `files.taigaCA` | `BERITE_TAIGA_CA_FILE` |
| `chat-ca.pem` | `files.chatCA` | `BERITE_CHAT_CA_FILE` |
| `azure-ca.pem` | `files.azureCA` | `BERITE_AZURE_CA_FILE` |
| `oci-key.pem` | `files.ociKey` | `BERITE_OCI_KEY_FILE` |
| `oci-ca.pem` | `files.ociCA` | `BERITE_OCI_CA_FILE` |
| `gcp-credentials.json` | `files.gcpCredentials` | `BERITE_GCP_CREDENTIALS_FILE` |
| `k8s-token` | `files.k8sToken` | `BERITE_K8S_TOKEN_FILE` |
| `k8s-ca.pem` | `files.k8sCA` | `BERITE_K8S_CA_FILE` |

Only the worker mounts them, read-only. Create the Secret with every file it holds:

```sh
kubectl -n berite create secret generic berite-files --from-file=git-ca.pem
```

To add a file to an existing `berite-files`, replace it and list every file it keeps, since `replace` drops the rest. Here with `git-ca.pem` and a new `openproject-ca.pem`:

```sh
kubectl -n berite create secret generic berite-files --from-file=git-ca.pem --from-file=openproject-ca.pem \
  --dry-run=client -o yaml | kubectl replace -f -
```

Then upgrade with the value turned on, as in [Change a value](#change-a-value).

## Turn on a feature

Compose turns features on with `COMPOSE_PROFILES`; the chart does it with values. The allow-list proxies always run. These values turn each feature on:

| Feature | Compose profile | Values |
|---|---|---|
| [Repositories and pull requests](../../use/repositories/index.md) | `git` | `git.gitlabURL` or `git.giteaURL` for your own GitLab or Gitea, and `git.enabled: true` for comments on pull requests and the token check. Clones from github.com need no value |
| [Send to OpenProject](#send-to-openproject) | `openproject` | `openproject.enabled: true`, `openproject.url` |
| [Send to Taiga](#send-to-taiga) | `taiga` | `taiga.enabled: true`, `taiga.url` |
| [Chat alerts and commands](#chat-alerts-and-commands) | `chat` | `chat.server`, `chat.url` |
| [Cloud accounts](../../use/cloud-accounts.md) | `cloud` | The cloud's keys in `berite-env` are enough for AWS and Azure. Google Cloud needs `files.gcpCredentials`, OCI `files.ociKey` and `cloud.ociRegion` |
| [Kubernetes clusters](../../use/kubernetes.md) | `cloud` | `cloud.k8sURL`, `cloud.k8sCluster`, `files.k8sToken`, `files.k8sCA` |
| [AI assist](../configuration.md#ai-assist) | `ai` | `ai.enabled: true`, `ai.baseURL`, `ai.model` |
| [Windows VMs](../../use/vms.md#windows) | `windows` | `vm.windows: "on"`, and `storage.vulndb: 30Gi` at the first install: the data unpacks to 17 GB for a few minutes |
| [Web apps](../../use/web-apps.md) | `artemis` for Artemis | `dast.targets`, `dast.nuclei: active` for Nuclei's active checks, and `dast.artemis` for Artemis |

A web app target must be a pod in another namespace, named by its URL, its namespace, its pods' labels and the pod's port (the Service's `targetPort`):

```yaml
dast:
  targets:
    - url: http://shop.shop-test.svc.cluster.local:3000
      namespace: shop-test
      podSelector: {app: shop}
      port: 3000
```

## Send to OpenProject

Read [Send to OpenProject](../../use/openproject.md) first: it needs an OpenProject user for Berite and its API token.

1. Add the token to `.env` as `BERITE_OPENPROJECT_TOKEN` and replace `berite-env`, as in [Change a secret](#change-a-secret). Only the worker gets it, and only while `openproject.enabled` is on; the api gets the URL only.
2. If OpenProject's certificate comes from your own CA, add it to `berite-files` as `openproject-ca.pem`, as in [Add a file](#add-a-file). The worker trusts it for that host only.
3. Write a values file, here `openproject.yaml`:

    ```yaml
    openproject:
      enabled: true
      url: https://openproject.example.com # https://<host>[:port], no path
    files:
      openprojectCA: true # only if its certificate is from your own CA
    ```

4. Upgrade with it and every values file you installed with. The worker is recreated and reads the new Secret:

    ```sh
    helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml -f berite-values.yaml -f openproject.yaml --wait
    ```

`openproject.enabled` lets the worker use `git-api-proxy`, also with `git.enabled: false`. The worker reaches OpenProject only through it, and it allows only the URL's host and port.

An OpenProject on a private address works like a self-hosted GitLab or Gitea. The proxies may connect to any IPv4 address except link-local `169.254.0.0/16`, on any port; their own host allow-list does the rest. The proxy looks the host name up in cluster DNS, which passes names outside the cluster to the node's resolvers. So use a name the node can resolve, or, for an OpenProject in the cluster, its Service name (`https://openproject.<namespace>.svc.cluster.local:<port>`). The certificate must be valid for that name.

To turn it off, upgrade with `openproject.enabled: false`, `url: ""` and `files.openprojectCA: false`. The token may stay in `berite-env`: the worker gets it only while `openproject.enabled` is on.

## Send to Taiga

Read [Send to Taiga](../../use/taiga.md) first: it needs a Taiga user for Berite with the `Berite` role, and its application token. OpenProject and Taiga may both be on.

1. Add the token to `.env` as `BERITE_TAIGA_TOKEN` and replace `berite-env`, as in [Change a secret](#change-a-secret). Only the worker gets it, and only while `taiga.enabled` is on; the api gets the URL only.
2. If Taiga's certificate comes from your own CA, add it to `berite-files` as `taiga-ca.pem`, as in [Add a file](#add-a-file). The worker trusts it for that host only.
3. Write a values file, here `taiga.yaml`:

    ```yaml
    taiga:
      enabled: true
      url: https://taiga.example.com # https://<host>[:port], no path (no TAIGA_SUBPATH)
    files:
      taigaCA: true # only if its certificate is from your own CA
    ```

4. Upgrade with it and every values file you installed with. The worker is recreated and reads the new Secret:

    ```sh
    helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml -f berite-values.yaml -f taiga.yaml --wait
    ```

`taiga.enabled` lets the worker use `git-api-proxy`, also with `git.enabled: false`. The worker reaches Taiga only through it, and it allows only the URL's host and port. A Taiga on a private address or in the cluster works as for [OpenProject](#send-to-openproject), with its Service name (`https://taiga.<namespace>.svc.cluster.local:<port>`).

To turn it off, upgrade with `taiga.enabled: false`, `url: ""` and `files.taigaCA: false`. The token may stay in `berite-env`: the worker gets it only while `taiga.enabled` is on.

## Chat alerts and commands

Read [Chat alerts and commands](../../use/chatops/index.md) first: it sets up the bots, tokens and ids in Mattermost, Zulip or Matrix. Add the tokens to `.env` and replace `berite-env`, as in [Change a secret](#change-a-secret), and a private CA as `chat-ca.pem`, as in [Add a file](#add-a-file). Then write a values file, here `chat.yaml` (Mattermost), and upgrade with it and every values file you installed with, as for OpenProject:

```yaml
chat:
  server: mattermost # or zulip, or matrix
  url: https://chat.example.com # https://<host>[:port], no path
  signingKey: "MFkwEwYH…" # Mattermost: AsymmetricSigningPublicKey from <url>/api/v4/config/client?format=old
  channels: [<channel id>] # where commands may come from (Zulip: stream ids)
  users: [<user id>] # who may start scans
  alertBot: "" # Zulip: the incoming-webhook bot's email
  alertChannel: "" # Zulip: the stream alerts go to
files:
  chatCA: true # only if its certificate is from your own CA (key chat-ca.pem in berite-files)
```

- The alert token is `BERITE_CHAT_ALERT_TOKEN` in `berite-env`: only the worker gets it. The command token is `BERITE_CHAT_COMMAND_TOKEN`: only the api gets it. Each is read only while `chat.server` is set.
- `chat.url` lets the worker use `git-api-proxy`, also with `git.enabled: false`. The worker reaches the chat server only through it, and it allows only the URL's host and port.
- Commands come in through your Ingress: route `/v1/hooks/mattermost` or `/v1/hooks/zulip` to Service `berite-api`, and add the host the chat server calls to `api.allowedHosts`. Zulip signs nothing, so a source IP allow-list on `/v1/hooks/zulip` in your Ingress controller, for the Zulip server's outgoing address only, is required (and recommended on `/v1/hooks/mattermost`). It works only if the controller sees client addresses (`externalTrafficPolicy: Local` on its Service, or the PROXY protocol); otherwise it sees a node's address.
- Matrix (`server: matrix`): `url` is the homeserver's client API (`https://matrix.example.org[:port]`), `alertChannel` the alert room's id (`!…`), `channels` room ids, `users` user ids on the bot's own server (`@alice:example.org`). `BERITE_CHAT_ALERT_TOKEN` is the bot's access token: the worker sends alerts and reads commands with it (it long-polls the homeserver through `git-api-proxy`). Leave `signingKey`, `alertBot` and `BERITE_CHAT_COMMAND_TOKEN` empty: Berite refuses to start with them. Nothing comes in, so there is no Ingress path.
