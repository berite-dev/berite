---
revision_date: 2027-01-02
---

# Upgrade and uninstall with Helm

!!! warning "Before you upgrade to 0.18.0, keep a copy of `.env` and your values files"
    You need them for the [way back](#go-back-to-the-version-before): 0.17.0 and older read the Secret `berite-env` and your values again. They know no accounts, no logins you saved in the browser and no role. Without the old Git tokens in `berite-env`, they can't clone a private repository.

## Upgrade to accounts

From 0.18.0 on, everybody signs in with a name and a password. `BERITE_API_TOKEN` no longer opens the app, but scripts and coding agents that send it keep working.

!!! warning "An Ingress needs HTTPS"
    Over plain HTTP, your browser doesn't keep you signed in. Before you upgrade, give your Ingress HTTPS and set `worker.publicURL` to its address, with `https://`. A port forward to your own machine still works without it.

1. If your values set `api.allowedHosts`, add `berite.localhost` to it. The chart's default has it now.
2. [Upgrade](#upgrade) as always.
3. Make yourself the first Admin, with your own name instead of `yourname`:

    ```sh
    kubectl -n berite exec deploy/berite-api -- /berite admin yourname
    ```

4. Open the link it prints, choose a password and sign in. Without `worker.publicURL`, the link points to `http://berite.localhost:8080`: forward [local port 8080](install.md#8-open-the-app) first.
5. Under **Users**, [make an account](../../use/accounts.md#add-somebody) for each colleague.
6. Give each script, build server and agent a token of its own, then [switch the shared token off](../../use/accounts.md#the-shared-token).

What else is new is on the [page for Compose](../upgrading.md#upgrade-to-accounts). On Kubernetes, all four proxies now always run. Clones and cloud scans no longer need `git.enabled`, `cloud.enabled` or `cloud.providers`. Your values files work as they are.

If the worker isn't Ready after the upgrade and its log says `permission denied`, [stop and start all Deployments once](troubleshooting.md#the-worker-stops-with-permission-denied).

!!! warning "Not verified yet"
    The images of 0.18.0 aren't published yet. With images built from the source, we ran the upgrade from 0.17.0 on a test cluster, and the command in step 3 on a new install. We haven't tried it with an Ingress.

## Upgrade to saved logins

From 0.18.0 on, an Admin can save the logins of Git servers [in the browser](../../use/repositories/index.md#connect-a-git-server), several of each kind. **You don't have to do anything:** the tokens in `berite-env` work as before. `git.enabled` does nothing any more and may stay in your values.

To move your logins into the browser, [make a key](../connection-key.md#make-it). The worker then saves them once. What happens, and which lines can go, is on the [page for Compose](../upgrading.md#upgrade-to-saved-logins). On Kubernetes, the lines are in three places:

- the tokens in `.env`: delete them and [replace the Secret](settings.md#change-a-secret);
- `git.gitlabURL` and `git.giteaURL` in your values: empty them;
- `files.gitCA`: set it to `false`, in the same upgrade as the two addresses.

!!! warning "Not verified yet"
    We saved logins and used them on a test cluster, but moved logins from `.env` only with Docker Compose.

## Upgrade

An upgrade is: back up, get the new chart and image list, upgrade, update the vulnerability data. The schema updates itself: the worker's `migrate` init container applies new migrations before the worker starts, and the api refuses to start on an old schema.

We tested the steps below on an upgrade from 0.16.1 to 0.17.0 with the published images: every scan, finding and repository came across unchanged, and the same scans again found nothing new and closed nothing.

Upgrade when no scan is running: a running one is cut, and starts over by itself as soon as the new worker is ready. Only if the old worker was killed, for example because its node went down, does that take about 15 minutes. In our test, the app didn't answer for about 20 seconds, because the release had a new PostgreSQL image, and new scans waited a little over a minute.

1. [Back up](backups.md) the database and `.env`.
2. Check out the new release's chart and download its `berite-images.yaml`, as in [Install, step 1](install.md#1-get-the-chart-and-the-image-list):

    ```sh
    tag=<new version>
    git fetch --depth 1 origin tag "$tag"
    git checkout "$tag"
    curl -fsSLO "https://github.com/berite-dev/berite/releases/download/$tag/berite-images.yaml"
    ```

    With your own images, run `push-images.sh` on the new checkout instead.

3. Upgrade with the new image list and every values file you installed with:

    ```sh
    helm upgrade berite deploy/helm/berite -n berite -f berite-images.yaml -f berite-values.yaml --wait --timeout 15m
    helm test berite -n berite
    ```

    The worker is recreated with `Recreate`, so the old and new worker never run at the same time.

4. Update the vulnerability data, since a new version can pin newer data: [Run it now](vulnerability-data.md#run-it-now). Until this has run, web app scans can fail with `vulndb_stale`.

## Go back to the version before

```sh
helm rollback berite -n berite --wait --timeout 15m
```

Your scans and findings stay, also those from after the upgrade. We tested this from 0.17.0 to 0.16.1.

**Back to 0.17.0 or older, the accounts don't count:** those versions know only `BERITE_API_TOKEN`. It opens everything again, also if you switched it off, and without it in `berite-env` the api doesn't start.

**Saved logins don't count either:** those versions read the Git tokens from `berite-env`, and the addresses and `git.enabled` from your values. `helm rollback` brings the old values back, but not the Secret. So first [replace `berite-env`](settings.md#change-a-secret) with your old `.env`. What is different then is on the [page for Compose](../upgrading.md#go-back-to-the-version-before).

## Uninstall

```sh
helm uninstall berite -n berite
```

This removes every object the chart made, the cluster-scoped admission policies too. It keeps your data:

- the claims `berite-blobs`, `berite-vulndb` and `pg19-berite-postgres-0`;
- what you made yourself: the Secrets `berite-env` and `berite-files`, the claim `berite-scan-root` and the namespace.

Installing again with the same `berite-env` finds the data again. To delete the data too:

```sh
kubectl -n berite delete pod,secret -l berite.dev/sandbox=1
kubectl -n berite delete pvc berite-blobs berite-vulndb pg19-berite-postgres-0
```

The first command removes a scanner pod left behind when you uninstall during a scan, and its Secret, which can hold the login for that scan. The pod still uses the claim `berite-blobs`, so without the first command the second one waits until that pod is gone. When there is none, it prints `No resources found`.
