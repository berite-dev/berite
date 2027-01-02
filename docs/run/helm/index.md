---
revision_date: 2027-01-02
---

# Run on Kubernetes

Berite has a Helm chart for Kubernetes 1.35 or newer, in `deploy/helm/berite` of the source. It runs the same Berite as [Docker Compose](../install.md), with every scanner in its own short-lived pod and no Docker socket anywhere.

The chart was tested on two local clusters: minikube (Kubernetes 1.35.12, containerd, Calico) and MicroK8s 1.37.4 (Calico).

!!! warning "Not verified yet"
    The chart hasn't been tested on k3s or on a managed cluster.

## What the chart runs

| Part | Kubernetes object |
|---|---|
| `api` | Deployment and Service `berite-api` on port 8080. No Ingress: you bring your own. It serves the app and the API only: `/` goes to `/app/`, and docs links go to docs.berite.dev. |
| `worker` | Deployment `berite-worker`, one replica. Its init containers `db-init` and `migrate` create the database roles and update the schema on every start. |
| Database | StatefulSet `berite-postgres`, PostgreSQL 19, with claim `pg19-berite-postgres-0`. Or your own PostgreSQL. |
| `dbupdate` | CronJob `berite-dbupdate`, daily. |
| Proxies | Deployment `berite-<name>` and Service `<name>` for `git-proxy`, `git-api-proxy`, `cloud-proxy` and `ai-proxy`. All four always run, but let through [only what your settings, saved logins and the running scan need](../outbound.md#on-kubernetes). |
| Scanners | One pod per scanner run, named `berite-sbx-w-…` (or `berite-sbx-d-…` for `dbupdate`), deleted when it ends. |
| Data | Claims `berite-blobs` (scan results and the proxies' lists, 20 Gi) and `berite-vulndb` (vulnerability data, 10 Gi). |

The chart also makes the NetworkPolicies, two admission policies, the ServiceAccounts and Roles, and a ResourceQuota. [Security model → On Kubernetes](../security.md#on-kubernetes) explains them.

## What you need

- Kubernetes 1.35 or newer, and cluster-admin for the install: the two admission policies and their bindings are cluster-scoped.
- A network plugin that enforces NetworkPolicy, egress included, such as Calico. Without one, `helm test` fails and the worker refuses to start.
- A `ReadWriteOnce` StorageClass with about 35 Gi free on one node. Berite's pods that share data run on one node. Claim sizes aren't limits on hostPath or local-path storage, so a scanner could fill the node's disk: use a StorageClass that enforces capacity, or a node for Berite alone. Use a disk, not [storage over a network](install.md#5-write-your-values-file).
- The kubelet's `podPidsLimit` at 1024 or more on that node.
- No PriorityClass with `globalDefault: true`. The cluster would put it on every scanner pod, the admission policy refuses any priority class, and no scan would start. `kubectl get priorityclass` must show `GLOBAL-DEFAULT false` for every class.
- Nodes that can pull from `ghcr.io` (linux/amd64, and linux/arm64 after 0.12.1), or your own registry with images you build: see [Your own images](install.md#your-own-images).
- `helm`, `kubectl`, `git` and `openssl` on your machine.

On MicroK8s, turn on these three add-ons, as root or as a member of the `microk8s` group, one command each. Without `rbac`, every account in the cluster can read every Secret.

```sh
sudo microk8s enable dns
sudo microk8s enable hostpath-storage
sudo microk8s enable rbac
```

Then set `--pod-max-pids=1024` in `/var/snap/microk8s/current/args/kubelet` and restart MicroK8s.

## Differences from Docker Compose

These features aren't in the chart yet:

- Container image scans, also of [images in a container registry](../../use/registries.md): there is no Docker on the nodes to read images from, and the chart has no download container yet. `POST /v1/scans` with an `image` answers `400`.
- Folder scans without a claim. Folders to scan go on a claim you fill, `scanRoot.existingClaim`; see [Create a claim for folder scans](install.md#4-create-a-claim-for-folder-scans).
- Folder scans of a path whose names don't start with a letter, digit or `_`, or hold anything but letters, digits, `.`, `_` and `-`. `POST /v1/scans` answers `400`. The scan root itself, `.`, works.
- The Go module cache (`BERITE_GO_MODCACHE`) and custom code rules (`BERITE_OPENGREP_RULES`).
- Web app targets outside the cluster. A target must be a pod in another namespace.
- More than one worker.
- Air-gapped installs: there is no documented way yet to fill the vulnerability data claim by hand.

## Known gaps

These are accepted limits of Kubernetes, not bugs:

1. **A scanner pod can reach its own node.** NetworkPolicy never blocks traffic from a pod to the node it runs on. Scanner pods have no ServiceAccount token. Keep unauthenticated services off the Berite node, on any address family, or give Berite a node of its own.
2. **The worker uses cluster DNS** to look up the names it pins into scanner pods. Scanner pods get no DNS, except the one the worker starts to check the network at start-up.
3. **Process limits are per node** (`podPidsLimit`), not per scanner pod.
4. **`git-proxy` and `cloud-proxy` have no disk limit of their own.** They write their answer to the worker into `berite-blobs`, and Kubernetes can't limit a single folder. A proxy that somebody has taken over could fill the claim and so stop scans. It can't read the scan results there.

### IPv6 to the node

Gap 1 holds for IPv6 too, even on an IPv4-only cluster. Every pod has an IPv6 link-local address on its link to the node, and a network plugin that filters only IPv4 lets that traffic through. On a test cluster with Calico, a pod in Berite's namespace reached the node's sshd, kubelet and API server this way.

To close it on an IPv4-only cluster, give Berite a node of its own with a host firewall rule that drops IPv6 from pod interfaces to the node. Calico names those interfaces `cali*`; make the rule persistent with the node's own firewall service:

```sh
ip6tables --insert INPUT --in-interface 'cali+' --jump DROP
```

Or turn on Calico's IPv6 support (`FELIX_IPV6SUPPORT=true`), so its default drop of pod-to-node traffic covers IPv6 too. That one is not verified yet.

To check, start a pod in Berite's namespace with an image that has `sh` and `nc`: the `git` image from `berite-images.yaml` has both. With Calico, `fe80::ecee:eeff:feee:eeee` is the node's address on every pod's link; with another plugin, use the node side of the pod's interface. Set `img` to the `git` image's `repository@digest`:

```sh
img=<repository@digest of images.git>
kubectl -n berite run v6-probe --rm -i --restart=Never --image="$img" --overrides='{"spec":{"containers":[{"name":"v6-probe","image":"'"$img"'","command":["sh","-c","sleep 5; for p in 22 10250 6443 8443 16443; do nc -z -w 3 fe80::ecee:eeff:feee:eeee%eth0 $p && echo node:$p OPEN || echo node:$p closed; done"],"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},"resources":{"limits":{"cpu":"100m","memory":"32Mi"}}}]}}'
```

Without the rule, a test cluster printed `node:22 OPEN`, `node:10250 OPEN` and `node:8443 OPEN`. With it, the four ports the check had then were all `closed`. Port 16443, added later, is the MicroK8s API server.

Next: [Install with Helm](install.md).
