# Berite Helm chart

Berite on Kubernetes 1.35 or newer: the api, one worker, PostgreSQL, the egress proxies and a daily vulnerability-data
update, with every scanner run in its own short-lived pod. There is no Docker socket anywhere. Three built-in layers
replace compose's docker-guard: RBAC, Pod Security `restricted`, and two ValidatingAdmissionPolicies. NetworkPolicies
replace compose's networks.

Status: tested on two local clusters: minikube (Kubernetes 1.35.12, containerd, Calico) and MicroK8s 1.37.4
(Calico). Not verified yet on k3s or a managed cluster.

## What you need

- Kubernetes 1.35+, cluster-admin for the install (the two admission policies and their bindings are cluster-scoped).
- A network plugin that enforces NetworkPolicy, egress included. Without one, `helm test` fails and the worker
  refuses to start.
- A `ReadWriteOnce` StorageClass with about 35 Gi free on one node: Berite's pods that share data run on one node.
  Claim sizes aren't limits on hostPath or local-path storage, so a scanner can fill the node's disk: use a
  StorageClass that enforces capacity, or a dedicated node.
- The kubelet's `podPidsLimit` at 1024 or more on that node.
- MicroK8s: these three, as root or as a member of the `microk8s` group (without `rbac` every account can read every
  Secret; whether Berite notices was not tested), and kubelet `--pod-max-pids=1024` in
  `/var/snap/microk8s/current/args/kubelet`:

  ```sh
  sudo microk8s enable dns
  sudo microk8s enable hostpath-storage
  sudo microk8s enable rbac
  ```
- No PriorityClass with `globalDefault: true`: the cluster would put it on every sandbox, and the sandbox policy
  denies any priority class, so no scan would start (`kubectl get priorityclass` shows `GLOBAL-DEFAULT false` for all).
- Nodes that pull from `ghcr.io` (linux/amd64): each release publishes Berite's images there and attaches
  `berite-images.yaml`, their digests, to the GitHub Release. Or your own registry, with images you build (below).

## Install

1. In a checkout of a release tag, download that release's `berite-images.yaml` (Not verified yet: no release has
   it so far):

   ```sh
   tag=$(git describe --tags --exact-match)
   curl -fsSLO "https://github.com/berite-dev/berite/releases/download/$tag/berite-images.yaml"
   ```

   Or, for your own registry (or a checkout that isn't a release), build every image, push it and write the digests
   into the same file (`REGISTRY` is where your nodes pull from; docker logged in to it):

   ```sh
   REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh berite-images.yaml
   ```

2. Make the namespace with Pod Security `restricted` (the chart checks the label and stops without it):

   ```sh
   kubectl create namespace berite
   kubectl label namespace berite pod-security.kubernetes.io/enforce=restricted \
     pod-security.kubernetes.io/enforce-version=latest pod-security.kubernetes.io/warn=restricted \
     pod-security.kubernetes.io/audit=restricted
   ```

3. Put the secrets in Secret `berite-env`, from the same `.env` as compose (`BERITE_FINGERPRINT_KEY` and
   `BERITE_API_TOKEN`: `openssl rand -hex 32` each). CA and key files go into Secret `berite-files` (keys
   `git-ca.pem`, `openproject-ca.pem`, `azure-ca.pem`, `oci-key.pem`, `oci-ca.pem`, `gcp-credentials.json`; turn each
   on under `files`):

   ```sh
   kubectl -n berite create secret generic berite-env --from-env-file=.env
   ```

4. Install, test, download the vulnerability data:

   ```sh
   helm install berite deploy/helm/berite -n berite -f berite-images.yaml --wait --timeout 15m
   helm test berite -n berite
   kubectl -n berite create job --from=cronjob/berite-dbupdate dbupdate-first
   ```

   `--wait` returns once the worker's sandbox self-checks have passed (its readiness probe). Their network check
   takes about 50 s: a fresh pod's network can take seconds to come up, so the sandbox that must hear nothing keeps
   asking for 45 s. If the sandbox allowed DNS isn't heard within 30 s, the worker runs the check once more, about
   50 s longer. `helm test`'s network canary asks for 120 s for the same reason. A finished dbupdate Job and its
   logs stay an hour.

Settings are in `values.yaml`, each checked by `values.schema.json`. Compose profiles become `git.enabled`,
`openproject.enabled`, `cloud.enabled`, `ai.enabled` and `dast.artemis`.

## Send to OpenProject

Compose's `openproject` profile. In a values file, here `openproject.yaml`:

```yaml
openproject:
  enabled: true
  url: https://openproject.example.com # https://<host>[:port], no path
files:
  openprojectCA: true # only if its certificate is from your own CA
```

- The token is `BERITE_OPENPROJECT_TOKEN` in `berite-env` (step 3): the API token of a non-admin OpenProject user.
  Only the worker gets it, and only while `openproject.enabled` is on; the api gets the URL only.
- Your own CA goes into `berite-files` as key `openproject-ca.pem`. The worker trusts it for that host only. If
  `berite-files` already exists, replace it and list every file it keeps, since `replace` drops the rest (here with
  `git-ca.pem` too):

  ```sh
  kubectl -n berite create secret generic berite-files --from-file=git-ca.pem --from-file=openproject-ca.pem \
    --dry-run=client -o yaml | kubectl replace -f -
  ```
- `openproject.enabled` starts `git-api-proxy`, also with `git.enabled: false`. The worker reaches OpenProject only
  through it, and it allows only the URL's host and port.
- An OpenProject on a private address works like a self-hosted GitLab or Gitea. The proxies may connect to any IPv4
  address except link-local `169.254.0.0/16`, on any port; their own host allow-list does the rest. The proxy looks
  the host name up in cluster DNS, which passes names outside the cluster to the node's resolvers. So use a name the
  node can resolve, or, for an OpenProject in the cluster, its Service name
  (`https://openproject.<namespace>.svc.cluster.local:<port>`). The certificate must be valid for that name.

To turn it on in a running install, add the token to `.env`, replace `berite-env`, then upgrade with the new values
file plus every values file you installed with (the others go back to their defaults otherwise). The worker is
recreated and reads the new Secret:

```sh
kubectl -n berite create secret generic berite-env --from-env-file=.env --dry-run=client -o yaml | kubectl replace -f -
helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml -f your-values.yaml -f openproject.yaml --wait
```

To turn it off, upgrade with `openproject.enabled: false`, `url: ""` and `files.openprojectCA: false`. The token
may stay in `berite-env`: the worker gets it only while `openproject.enabled` is on.

## What the chart makes

| Object | Name |
|---|---|
| api Deployment + Service (8080, no Ingress: bring your own). It serves the app only (`BERITE_SITE=off`): `/` goes to `/app/`, docs links to docs.berite.dev, and there's no landing page | `berite-api` |
| worker Deployment (1 replica, `Recreate`), init containers `db-init`, `migrate` | `berite-worker` |
| PostgreSQL StatefulSet + Service, claim `pg19` | `berite-postgres` |
| Proxies: Deployment `berite-<name>` + Service `<name>` | `git-proxy`, `git-api-proxy`, `cloud-proxy`, `ai-proxy` |
| Daily CronJob | `berite-dbupdate` |
| Data claims, kept on uninstall | `berite-blobs`, `berite-vulndb` |
| Admission policies + bindings (cluster-scoped) | `berite-sandbox-pods.<ns>`, `berite-sandbox-secrets.<ns>` |
| NetworkPolicies | `berite-default-deny`, one per role, `berite-sbx-git`, `-cloud`, `-dast`, `-dns`, `berite-test-dns-control` |
| ServiceAccounts, Roles | `berite-worker`, `berite-dbupdate` (1-hour tokens), `berite-api`, `berite-sandbox` (no token) |
| ResourceQuota | `berite` |

No Secret is rendered and no secret value is in any pod spec: passwords come from `berite-env` by `secretKeyRef`, and
`DATABASE_URL` holds a `$(VAR)` reference the kubelet expands at start.

## Known gaps against compose (accepted)

1. A sandbox can reach its own node: NetworkPolicy never blocks pod-to-own-node traffic. Sandboxes have no
   ServiceAccount token. Keep unauthenticated services off the Berite node on any address family, or give Berite a
   dedicated node.

   IPv6 is open this way even on an IPv4-only cluster: every pod has an IPv6 link-local address on its link to the
   node, and a network plugin that filters only IPv4 lets it through (on a test cluster with Calico, a pod in the
   release namespace reached the node's sshd, kubelet and API server). Close it on the node, for an IPv4-only cluster:

   - A dedicated Berite node with a host firewall that drops IPv6 from pod interfaces to the node itself (Calico
     names them `cali*`; make the rule persistent with the node's own firewall service):

     ```sh
     ip6tables --insert INPUT --in-interface 'cali+' --jump DROP
     ```

   - Or Calico with IPv6 support on (`FELIX_IPV6SUPPORT=true`), so its default drop of pod-to-node traffic covers
     IPv6 too. Not verified yet.

   Check from a pod in the release namespace, with any image that has `sh` and `nc` (the `git` image from your values
   file has both). `fe80::ecee:eeff:feee:eeee` is the node's address on every pod's link with Calico; with another
   plugin, use the node side of the pod's interface:

   ```sh
   img=<repository@digest of images.git>
   kubectl -n berite run v6-probe --rm -i --restart=Never --image="$img" --overrides='{"spec":{"containers":[{"name":"v6-probe","image":"'"$img"'","command":["sh","-c","sleep 5; for p in 22 10250 6443 8443 16443; do nc -z -w 3 fe80::ecee:eeff:feee:eeee%eth0 $p && echo node:$p OPEN || echo node:$p closed; done"],"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},"resources":{"limits":{"cpu":"100m","memory":"32Mi"}}}]}}'
   ```

   Without the rule the test cluster printed `node:22 OPEN`, `node:10250 OPEN`, `node:8443 OPEN`; with it, the four
   ports the check had then were all `closed`. Port 16443, added later, is MicroK8s' API server.
2. The worker uses cluster DNS; sandboxes have none, except the worker's start-up network check (`berite-sbx-dns`).
3. Process limits are per node (`podPidsLimit`), not per sandbox.

Also not in this version: image scans, path scans without `scanRoot.existingClaim`, path scans of a folder whose path
has a name that doesn't start with a letter, digit or `_` or holds anything but letters, digits, `.`, `_` and `-`
(`POST /v1/scans` answers 400; the scan root itself, `.`, works), the Go module cache and custom Opengrep rules, DAST
targets outside the cluster, more than one worker.

## Upgrade and uninstall

`helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml --wait`: the worker is recreated, its
`migrate` init container applies new migrations, then it works.

`helm uninstall berite -n berite` keeps `berite-blobs`, `berite-vulndb` and `pg19-berite-postgres-0`; a reinstall
finds the data again. To delete the data too:
`kubectl -n berite delete pvc berite-blobs berite-vulndb pg19-berite-postgres-0`.

## Checks

`sh deploy/helm/check.sh` runs what CI runs: `helm lint --strict`, kubeconform against the 1.35, 1.36 and 1.37
schemas (pinned to a commit), the no-secret-in-a-pod-spec check, the check that dbupdate mounts only its own out dirs,
and the check that every Pod field of those versions is classified for the sandbox policy
(`deploy/helm/pod-fields.txt`). With `BERITE_CHECK_CONTEXT=<kube context>` it also checks the installed policies'
type-checking warnings against the reviewed allow-list.
