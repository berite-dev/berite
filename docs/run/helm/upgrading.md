---
revision_date: 2026-12-29
---

# Upgrade and uninstall with Helm

## Upgrade

An upgrade is: back up, get the new chart and image list, upgrade, update the vulnerability data. The schema updates itself: the worker's `migrate` init container applies new migrations before the worker starts, and the api refuses to start on an old schema.

!!! warning "Not verified yet"
    0.10.0 is the first release with the chart, so no upgrade from one release to the next has been tested yet. The `helm upgrade` command below was tested between two builds of the chart: every scan, finding and repository came across unchanged.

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

## Uninstall

```sh
helm uninstall berite -n berite
```

This removes every object the chart made, the cluster-scoped admission policies too. It keeps your data:

- the claims `berite-blobs`, `berite-vulndb` and `pg19-berite-postgres-0`;
- what you made yourself: the Secrets `berite-env` and `berite-files`, the claim `berite-scan-root` and the namespace.

Installing again with the same `berite-env` finds the data again. To delete the data too:

```sh
kubectl -n berite delete pod -l berite.dev/sandbox=1
kubectl -n berite delete pvc berite-blobs berite-vulndb pg19-berite-postgres-0
```

The first command removes a scanner pod left behind when you uninstall during a scan. It still uses the claim `berite-blobs`, so without it the second command waits until that pod is gone. When there is none, it prints `No resources found`.
