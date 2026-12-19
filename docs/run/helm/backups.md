---
revision_date: 2026-12-19
---

# Backups with Helm

Back up these:

| What | Where | Why |
|---|---|---|
| The database | claim `pg19-berite-postgres-0` | Scans, findings, triage decisions and registered repositories. |
| `.env` | your machine, the file `berite-env` is made from | Passwords, the API token and, above all, `BERITE_FINGERPRINT_KEY`. Without the same key, a restored database treats every finding as new on the next scan. |
| Your values files and `berite-files`' files | your machine | To install the same way again. |
| Scan files | claim `berite-blobs` | The SBOM and SARIF files of past scans, and the stored copy of each [imported SBOM](../../use/sbom-import.md). Without them, the export links of old scans answer `404` and scheduled rescans of imported SBOMs fail with `sbom_missing`; findings are not affected. Back the claim up with your storage's own snapshot tools. |

You don't need to back up `berite-vulndb`: `dbupdate` downloads it again. With your own PostgreSQL (`externalDatabase`), back it up with your own tools.

## Back up the database

```sh
kubectl -n berite exec berite-postgres-0 -- pg_dump -U berite -d berite -Fc > berite.dump
```

This works while Berite is running. `berite.dump` holds every finding, so store it somewhere only you can read.

## Restore

These steps restore into a new install, for example on a new cluster or after losing the claim, or over a running one. They were tested over a running install: a scan started after the dump was gone, and the scans from before it were back.

1. Install as in [Install with Helm](install.md), with the `.env` from your backup, so `berite-env` has the same `BERITE_FINGERPRINT_KEY`.
2. Stop the api and the worker:

    ```sh
    kubectl -n berite scale deployment/berite-api deployment/berite-worker --replicas=0
    ```

3. Load the dump:

    ```sh
    kubectl -n berite exec -i berite-postgres-0 -- pg_restore -U berite -d berite --clean --if-exists --exit-on-error < berite.dump
    ```

4. Start them again and wait for the worker's self-checks:

    ```sh
    kubectl -n berite scale deployment/berite-api deployment/berite-worker --replicas=1
    kubectl -n berite rollout status deployment/berite-worker --timeout=5m
    ```
