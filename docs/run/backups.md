---
revision_date: 2026-12-11
---

# Backups and restore

This page is for Docker Compose. On Kubernetes, see [Backups with Helm](helm/backups.md).

Back up three things:

| What | Where | Why |
|---|---|---|
| The database | the `pg19` Docker volume | Scans, findings, triage decisions and registered repositories. |
| `.env` | next to `compose.yaml` | Passwords, the API token and, above all, `BERITE_FINGERPRINT_KEY`. Without the same key, a restored database treats every finding as new on the next scan. |
| Scan files | `BERITE_BLOB_DIR` | The SBOM and SARIF files of past scans, and the stored copy of each [imported SBOM](../use/sbom-import.md). Without them, the export links of old scans answer `404` and scheduled rescans of imported SBOMs fail with `sbom_missing`; findings are not affected. |

You don't need to back up `BERITE_VULNDB_DIR`: `dbupdate` downloads it again.

`.env` holds secrets. Store its backup somewhere only you can read.

## Back up the database

```sh
docker compose exec -T db pg_dump -U berite -d berite -Fc > berite.dump
```

This works while Berite is running. Run it from cron next to the [daily update](vulnerability-data.md#update-every-day) if you want daily backups.

## Restore

These steps restore into an empty database, for example on a new server or after losing the volume. They were tested by removing the database volume of a test install and restoring it: every scan and finding came back.

1. Put back `.env` (with the same `BERITE_FINGERPRINT_KEY`) and, if you have it, `BERITE_BLOB_DIR`.
2. Start only the database and create the database roles:

    ```sh
    docker compose up -d --wait db
    docker compose run --rm db-init
    ```

3. Load the dump:

    ```sh
    docker compose exec -T db pg_restore -U berite -d berite --clean --if-exists --exit-on-error < berite.dump
    ```

4. Start everything else:

    ```sh
    docker compose up -d --wait
    ```

To restore over a running install instead, stop `api` and `worker` first (`docker compose stop api worker`), then run steps 3 and 4.
