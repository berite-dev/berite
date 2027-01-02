---
revision_date: 2027-01-02
---

# Troubleshooting with Helm

A failed scan has the same error classes as on Docker Compose: [Troubleshooting → A scan failed](../troubleshooting.md#a-scan-failed) lists them. Where its fixes name a Compose command, use these:

| On Docker Compose | On Kubernetes |
|---|---|
| `docker compose logs worker --since 1h` | `kubectl -n berite logs deployment/berite-worker --since 1h` |
| `docker compose logs api` | `kubectl -n berite logs deployment/berite-api` |
| `docker compose logs migrate` | `kubectl -n berite logs deployment/berite-worker -c migrate` |
| `docker compose exec api /berite admin …` | `kubectl -n berite exec deploy/berite-api -- /berite admin …` |
| `docker compose run --rm worker worker --new-key <name>` | The value `worker.newKey`: [If the key is lost](../connection-key.md#if-it-is-lost) |
| `docker compose restart git-proxy` | `kubectl -n berite rollout restart deployment/berite-git-proxy` |
| `docker compose run --rm dbupdate` | A Job from the CronJob: [Run it now](vulnerability-data.md#run-it-now) |
| A setting in `.env` | A value or a secret: [Change settings](settings.md) |
| A profile in `COMPOSE_PROFILES` | A value: [Turn on a feature](settings.md#turn-on-a-feature) |
| `docker compose up -d` after a change | `helm upgrade` with every values file |

The worker and api messages in [The worker or api doesn't start](../troubleshooting.md#the-worker-or-api-doesnt-start) are the same too. The `docker-guard`, port and folder sections there are Compose only.

## `helm install` stops

The chart checks a few things before it creates anything, and stops with one of these:

| Message contains | Fix |
|---|---|
| `namespace berite does not exist` | Create the namespace with its label first: [Install, step 2](install.md#2-create-the-namespace). |
| `must enforce Pod Security restricted` | Label the namespace as in [Install, step 2](install.md#2-create-the-namespace). |
| `images.<name> is missing` | Pass the release's `berite-images.yaml` with `-f`, or build your own: [Your own images](install.md#your-own-images). |
| `files.openprojectCA needs openproject.enabled` | Turn OpenProject on, or `files.openprojectCA` off. |
| `files.taigaCA needs taiga.enabled` | Turn Taiga on, or `files.taigaCA` off. |
| `externalDatabase.cidrs: set where the database is` | With your own PostgreSQL, list its addresses for the egress rules. |
| `is in Berite's own namespace` | A web app target or cloud emulator must run in another namespace. |
| `kubeAPI.cidrs and kubeAPI.ports are empty` | The chart couldn't read the API server's addresses. Set `kubeAPI.cidrs` and `kubeAPI.ports` from `kubectl get endpointslice -n default kubernetes`. |

If `helm install --wait` runs into its timeout instead, see which pod isn't Ready:

```sh
kubectl -n berite get pods
```

A `Pending` pod usually waits for a claim: `kubectl -n berite get pvc` shows whether the StorageClass made them. A worker that is `Running` but not Ready failed its self-checks: see below.

With your own PostgreSQL and `externalDatabase.sslmode: verify-ca`, the certificate must also be valid for the name in `externalDatabase.host`, as with `verify-full`; otherwise the `migrate` log says `certificate is valid for …, not …`.

## The worker isn't Ready

At every start, before it takes a scan, the worker checks that the cluster really enforces Berite's rules. It is Ready only after this line:

```
time=2026-12-19T09:31:57.754Z level=INFO msg="sandbox self-checks passed: admission policies and network policy in force"
```

The network check takes about 50 seconds. If a check fails, the worker stops with `msg=exit` and the reason, and Kubernetes starts it again. Read the reason from the last run:

```sh
kubectl -n berite logs deployment/berite-worker --previous
```

| Reason starts with | What it means | What to do |
|---|---|---|
| `policy self-check: a compliant sandbox pod was refused` | A scanner pod that follows every rule was refused. | Check the namespace's Pod Security label, and that no PriorityClass has `globalDefault: true`. The rest of the message has the cluster's reason. |
| `policy self-check: a sandbox with … was admitted` | A scanner pod that breaks a rule was let in: the admission policies are missing, unbound or changed. | Upgrade with the chart of the same release as the images, so the policies are put back. |
| `network policy not enforced: a net=none sandbox got DNS answers` | A scanner pod without a network reached cluster DNS. The network plugin doesn't enforce NetworkPolicy egress, or another policy in the namespace allows it. | Use a plugin that enforces egress policies, and remove other policies that allow egress from Berite's pods. Berite won't start without this. |
| `network canary inconclusive` | A pod allowed to reach DNS got no answer either, so the check proves nothing. The worker has already tried twice. | Check that cluster DNS runs and that `clusterDNS` in your values matches its namespace and labels. |
| `network canary did not run` | The check's own pod didn't start. | `kubectl -n berite get events` names the reason, for example an image the node can't pull. |

`helm test berite -n berite` runs the same network check from outside the worker. A failed `berite-test-network-canary` means the network plugin doesn't enforce the policy.

## The worker stops with `permission denied`

The worker isn't Ready, and the last line of its log is:

```
level=ERROR msg=exit err="mkdir /var/lib/berite/blobs/sandbox/worker: permission denied"
```

The log of `git-proxy` or `cloud-proxy` can say `65532:65532 must be able to read /run/proxy/in and to write /run/proxy/out`.

The disk behind `berite-blobs` doesn't belong to Berite's group, 65532. This can happen on `local` volumes of an install that began with 0.17.0 or older. Kubernetes sets the group only while no pod uses the disk, so stop all Deployments once and start them again:

```sh
kubectl -n berite scale deployment --all --replicas=0
kubectl -n berite wait --for=delete pod -l 'app.kubernetes.io/component in (api,worker,git-proxy,cloud-proxy)' --timeout=2m
kubectl -n berite scale deployment --all --replicas=1
kubectl -n berite rollout status deployment/berite-worker --timeout=5m
```

This took about a minute on a test cluster. The database keeps running.

## A scan fails with `sandbox_error`

Often the node couldn't download a scanner image. The worker's log then says `ErrImagePull`, and the events name the image and the reason:

```sh
kubectl -n berite get events
```

Kubernetes deletes unused images when the disk is over 85% full. The next scan downloads them again, which took about 2 minutes in our test.

## A scan fails with `sandbox_denied`

The cluster refused the scanner's pod: an admission policy, Pod Security or the worker's permissions. Berite doesn't retry it, since the same pod would be refused again. The worker log has a line with `the cluster refused the sandbox` and the cluster's reason:

```sh
kubectl -n berite logs deployment/berite-worker --since 1h
```

One cause is a chart and images from different releases: the policies then expect other images. Upgrade with the chart and the `berite-images.yaml` of one release: [Upgrade](upgrading.md#upgrade).
