---
revision_date: 2027-01-02
---

# Backups and restore

This page is for Docker Compose. On Kubernetes, see [Backups with Helm](helm/backups.md).

!!! danger "You need the key and the database, and they belong in two places"
    Logins you save in the browser are locked with `BERITE_CONNECTION_KEY`, a line in `.env`.

    - **The database alone isn't enough.** Without the key, every saved login is lost, and you type in each one again.
    - **Both in one place is a risk.** Whoever gets that backup can read every saved login.

    So store `.env` and the database's backup [in two places](#the-key-in-another-place).

Back up three things:

| What | Where | Why |
|---|---|---|
| The database | the `pg19` Docker volume | Scans, findings, triage decisions, registered repositories, accounts, tokens, saved logins and the log. Passwords and Berite's own tokens are in it as hashes only, saved logins locked with the key. |
| `.env` | next to `compose.yaml` | The database passwords, your tokens for other tools and, above all, two keys. Without the same `BERITE_FINGERPRINT_KEY`, a restored database treats every finding as new on the next scan. Without `BERITE_CONNECTION_KEY`, nobody can open the saved logins. |
| Scan files | `BERITE_BLOB_DIR` | The SBOM and SARIF files of past scans, and the stored copy of each [imported SBOM](../use/sbom-import.md). Without them, the export links of old scans answer `404` and scheduled rescans of imported SBOMs fail with `sbom_missing`; findings are not affected. **Leave the folder `clones/` out:** while a repository is cloned, the login for it is in there. |

You don't need to back up `BERITE_VULNDB_DIR`: `dbupdate` downloads it again.

`.env` holds secrets, and the database holds every finding. Store both backups somewhere only you can read.

## The key in another place

1. Put `BERITE_CONNECTION_KEY` into a password manager, or store `.env` there as a whole.
2. Store the database's backup somewhere else: on another server or disk, with another login.
3. Look at your automatic backups. One that copies Berite's folder and the database together, or the whole server, holds both. Leave `.env` out of it.

If you [change the key](connection-key.md#change-it), keep the old one as long as you keep backups from before.

## Back up the scan files

With the settings loaded, this copies them without `clones/`:

```sh
set -a; . ./.env; set +a
tar -C "$BERITE_BLOB_DIR" --exclude=./clones -czf berite-blobs.tar.gz .
```

## Back up the database

```sh
docker compose exec -T db pg_dump -U berite -d berite -Fc > berite.dump
```

This works while Berite is running. Run it from cron next to the [daily update](vulnerability-data.md#update-every-day) if you want daily backups.

## Restore

These steps restore into an empty database, for example on a new server or after losing the volume. They were tested by removing the database volume of a test install and restoring it: every scan and finding came back.

1. Put back `.env` (with the same `BERITE_FINGERPRINT_KEY` and `BERITE_CONNECTION_KEY`) and, if you have it, `BERITE_BLOB_DIR`.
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

5. An old backup also brings back old accounts, passwords, tokens and Git servers: a colleague you switched off can sign in again, and a deleted token works again. So sign everybody out, then look at who and what is there:

    ```sh
    docker compose exec api /berite admin --signout
    docker compose exec api /berite admin --list
    ```

    `--signout` ends all sessions, tokens and open links and switches the shared token off. Everybody signs in again with their password, and your scripts need new tokens. Switch accounts you no longer want off under **Users**, and delete old Git servers under **Integrations**.

If the worker stops with a message about `BERITE_CONNECTION_KEY`, the backup needs the key from its time: see [If it is wrong or missing](connection-key.md#if-it-is-wrong-or-missing).

### Over a running install

Stop `api` and `worker` first, then run steps 3 to 5:

```sh
docker compose stop api worker
```

If the backup is from before an upgrade, also empty the database before step 3. **This deletes everything in it,** so make a new backup first. Without this, the start after the restore stops with `relation "…" already exists`:

```sh
docker compose exec -T db psql -U berite -d postgres \
  -c 'DROP DATABASE berite WITH (FORCE)' -c 'CREATE DATABASE berite'
```
