---
revision_date: 2027-01-02
---

# Install with Helm

This page takes you from a Kubernetes cluster to a first scan, with the images each Berite release publishes. Nothing is built. Read [What you need](index.md#what-you-need) first.

The commands use namespace `berite` and release name `berite`. Run them from a machine with `kubectl` and `helm` set up for the cluster, as a cluster-admin.

## 1. Get the chart and the image list

The chart isn't in a Helm repository: it comes with the source. Check out a release tag, then download that release's `berite-images.yaml`, which names every image Berite runs by its digest. Releases are listed on [GitHub](https://github.com/berite-dev/berite/releases); 0.10.0 is the first with the chart.

```sh
tag=v0.10.0
git clone --branch "$tag" --depth 1 https://github.com/berite-dev/berite.git
cd berite
curl -fsSLO "https://github.com/berite-dev/berite/releases/download/$tag/berite-images.yaml"
```

The images are on `ghcr.io/berite-dev`, for linux/amd64 and, after 0.12.1, linux/arm64. For your own registry, or ARM64 nodes on an older release, build them yourself: see [Your own images](#your-own-images).

## 2. Create the namespace

The namespace must enforce Pod Security `restricted`. The chart checks the label and stops without it, so don't use `helm install --create-namespace`.

```sh
kubectl create namespace berite
kubectl label namespace berite pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted
```

## 3. Create the secrets

Berite's database passwords and its two keys go into a Secret called `berite-env`, made from a `.env` file. The chart never renders a Secret itself. Write the file, readable only by you:

```sh
install -m 600 /dev/null .env
cat > .env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
POSTGRES_APP_PASSWORD=$(openssl rand -hex 24)
POSTGRES_API_PASSWORD=$(openssl rand -hex 24)
POSTGRES_WORKER_PASSWORD=$(openssl rand -hex 24)
BERITE_FINGERPRINT_KEY=$(openssl rand -hex 32)
BERITE_CONNECTION_KEY=$(openssl rand -hex 32)
EOF
kubectl -n berite create secret generic berite-env --from-env-file=.env
```

Back up `.env`, above all the two keys. A new `BERITE_FINGERPRINT_KEY` makes every finding look new. Without `BERITE_CONNECTION_KEY`, the logins you save in the browser [are lost](../connection-key.md). Keep this backup [away from the database's](backups.md).

You save the logins of Git servers in the browser. Tokens for cloud accounts, AI assist, OpenProject and Taiga go into the same file later; [Configuration → On Kubernetes](../configuration.md#on-kubernetes) lists them. A Compose `.env` works too: the chart reads only the keys it needs.

## 4. Create a claim for folder scans

Berite scans folders on a claim you fill, mounted read-only. Skip this step if you only scan repositories.

Create the claim and a small pod to copy code into it. The pod uses the `git` image from `berite-images.yaml`, which has `tar` for `kubectl cp`:

```sh
img=$(awk '$1 == "git:" {f = 1} f && $1 == "repository:" {r = $2} f && $1 == "digest:" {print r "@" $2; exit}' berite-images.yaml)
kubectl -n berite apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: berite-scan-root
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 5Gi
---
apiVersion: v1
kind: Pod
metadata:
  name: scan-root-loader
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: loader
      image: $img
      command: [sleep, "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
      resources:
        limits: {cpu: 100m, memory: 64Mi}
      volumeMounts:
        - {name: scan-root, mountPath: /scan-root}
  volumes:
    - name: scan-root
      persistentVolumeClaim: {claimName: berite-scan-root}
EOF
kubectl -n berite wait --for=condition=Ready pod/scan-root-loader --timeout=5m
```

Copy a project in, for example the folder `myrepo`, then remove the pod:

```sh
kubectl -n berite cp myrepo scan-root-loader:/scan-root/myrepo
kubectl -n berite delete pod scan-root-loader
```

To change the code later, start the same pod again. Folder names on Kubernetes may hold only letters, digits, `.`, `_` and `-`, and must not start with `.` or `-`.

## 5. Write your values file

Settings that aren't secret go into a values file. Each key is checked against the chart's schema, and [Configuration → On Kubernetes](../configuration.md#on-kubernetes) lists which setting each one sets. For the claim from step 4, write `berite-values.yaml`:

```yaml
scanRoot:
  existingClaim: berite-scan-root
```

Without that claim, start with an empty file.

Berite's data goes on your cluster's default StorageClass. For another one, set `storage.storageClassName`, and `postgres.storageClassName` for the database.

!!! warning "Not verified yet"
    Berite was tested on the node's own disk only. Don't use storage over a network, such as NFS: the worker and the proxies agree on each scan's server through small files on `berite-blobs`, and nobody has tried yet whether that works there.

## 6. Install

```sh
helm install berite deploy/helm/berite -n berite -f berite-images.yaml -f berite-values.yaml --wait --timeout 15m
```

`--wait` returns once the worker is Ready, which it is only after its sandbox self-checks have passed: a scanner pod that breaks a rule is refused, and one without a network gets no answer from cluster DNS. The network check takes about 50 seconds, so the install took 1.5 to 2 minutes on the test clusters.

Then test it:

```sh
helm test berite -n berite
```

`helm test` starts each scanner image once for its version check, and a network canary that must stay unanswered for 120 seconds. It takes 3 to 4 minutes, longer the first time while the nodes pull the scanner images, and every test ends with `Phase: Succeeded`.

## 7. Download the vulnerability data

Scans need vulnerability data before they can run. The CronJob `berite-dbupdate` downloads it every day; start the first download now and wait for it:

```sh
kubectl -n berite create job --from=cronjob/berite-dbupdate dbupdate-first
kubectl -n berite wait --for=condition=complete job/dbupdate-first --timeout=30m
```

It took about 3 minutes on the test clusters. [Vulnerability data with Helm](vulnerability-data.md) has more.

## 8. Open the app

From your own machine only, forward the api's port and keep the command running. Keep 8080 as the local port, because the link from the next command points there:

```sh
kubectl -n berite port-forward --address 127.0.0.1 svc/berite-api 8080:8080
```

In a second terminal, make yourself the first Admin, with your own name instead of `yourname`:

```sh
kubectl -n berite exec deploy/berite-api -- /berite admin yourname
```

Open the link it prints, choose a password and sign in. From then on, the app is at <http://berite.localhost:8080/app/>, and at <http://127.0.0.1:8080/app/> if your browser doesn't find `berite.localhost`. It opens on the [dashboard](../../use/dashboard.md), which shows until your first scan whether the worker runs and the vulnerability data is there. The api serves no docs: its docs links open docs.berite.dev. The forward stops when the api pod is replaced (an upgrade, a restore, a changed secret): start it again then.

For everyone else, put your own Ingress with HTTPS in front of Service `berite-api`, port 8080. Without HTTPS, nobody can sign in through it. Add to `berite-values.yaml`:

```yaml
api:
  ingressFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
worker:
  publicURL: https://berite.example.org
```

`publicURL` is the address people open, with `https://`. The API accepts its host, and Berite's links start with it: those to choose a password, and those in pull request comments, OpenProject work packages and Taiga issues. Other host names go into `api.allowedHosts`, or the API answers `421`.

We recommend `ingressFrom`: it lets only your ingress controller's namespace reach the api. Without it, every pod in the cluster reaches the sign-in, Berite's own proxies too. If [Prometheus](../monitoring.md) reads Berite's numbers, its namespace must be on the list too. Apply the values with an upgrade, as in [Change settings](settings.md). The rest of [Reverse proxy](../security.md#reverse-proxy) applies to your Ingress too, such as the 20 MiB request bodies for SARIF uploads.

## 9. Run a first scan

In the app, open **Scans** and start one. Or use the API: make a token under **My account** → **New token**, and in the second terminal, with the port forward from step 8 running, run this line, paste the token and press Enter. The shell doesn't show it:

```sh
read -rs BERITE_TOKEN && auth="Authorization: Bearer $BERITE_TOKEN"
```

### A folder

Scan the folder you copied in step 4, from the app or with the API:

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"path":"myrepo"}' http://127.0.0.1:8080/v1/scans
```

```json
{"id":1,"status":"queued"}
```

A small project takes under a minute. Then read the result:

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1
curl -s -H "$auth" http://127.0.0.1:8080/v1/findings
```

### A repository

Register a public GitHub repository and scan its default branch. Use the `id` the first command returns:

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"url":"https://github.com/berite-dev/berite"}' http://127.0.0.1:8080/v1/repos
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"repo_id":1}' http://127.0.0.1:8080/v1/scans
```

This scan of Berite's own repository took about 2 minutes on a test cluster.

For private repositories, your own GitLab, Gitea or Forgejo, and pull request checks, [connect the Git server](../../use/repositories/index.md#connect-a-git-server) in the browser.

Next: [Use Berite](../../use/index.md) to learn what the findings mean.

## Your own images

Build every image yourself instead when your nodes can't pull from `ghcr.io`, or you install from a checkout that isn't a release. `deploy/helm/push-images.sh` builds each image, pushes it to your registry and writes their digests into a file the chart reads, in place of the release's `berite-images.yaml`. It needs Docker with buildx, logged in to the registry your nodes pull from:

```sh
REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh berite-images.yaml
```

Then go on with step 2. Each run pushes new digests, so every scanner pod's image changes on the next upgrade, even when nothing in it did.

The images are for the CPU of the machine that built them. For nodes with both, run the script on one machine of each with `TAG_ARCH` set, then join the two, which builds nothing:

```sh
TAG_ARCH=amd64 REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh   # on the amd64 machine
TAG_ARCH=arm64 REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh   # on the ARM64 machine
MERGE_ARCHES="amd64 arm64" REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh berite-images.yaml
```
