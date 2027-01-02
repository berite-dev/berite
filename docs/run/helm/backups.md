---
revision_date: 2027-01-02
---

# Backups with Helm

!!! danger "You need the key and the database, and they belong in two places"
    Logins you save in the browser are locked with `BERITE_CONNECTION_KEY`, a line in `.env`.

    - **The database alone isn't enough.** Without the key, every saved login is lost, and you type in each one again.
    - **Both in one place is a risk.** Whoever gets that backup can read every saved login.

    So store `.env` and the database's backup [in two places](../backups.md#the-key-in-another-place). A backup of the whole cluster holds both: the Secret `berite-env` and the claim of the database.

Back up these:

| What | Where | Why |
|---|---|---|
| The database | claim `pg19-berite-postgres-0` | Scans, findings, triage decisions, registered repositories, accounts, tokens, saved logins and the log. Passwords and Berite's own tokens are in it as hashes only, saved logins locked with the key. |
| `.env` | your machine, the file `berite-env` is made from | The database passwords, your tokens for other tools and, above all, two keys. Without the same `BERITE_FINGERPRINT_KEY`, a restored database treats every finding as new on the next scan. Without `BERITE_CONNECTION_KEY`, nobody can open the saved logins. |
| Your values files and `berite-files`' files | your machine | To install the same way again. |
| Scan files | claim `berite-blobs` | The SBOM and SARIF files of past scans, and the stored copy of each [imported SBOM](../../use/sbom-import.md). Without them, the export links of old scans answer `404` and scheduled rescans of imported SBOMs fail with `sbom_missing`; findings are not affected. Back the claim up with your storage's own snapshot tools, while no repository is being scanned: during a clone, the login for it is in the folder `clones/`. |

You don't need to back up `berite-vulndb`: `dbupdate` downloads it again. With your own PostgreSQL (`externalDatabase`), back it up with your own tools.

## Back up the database

```sh
kubectl -n berite exec berite-postgres-0 -- pg_dump -U berite -d berite -Fc > berite.dump
```

This works while Berite is running. `berite.dump` holds every finding, so store it somewhere only you can read.

## Restore

These steps restore into a new install, for example on a new cluster or after losing the claim, or over a running one. They were tested over a running install: a scan started after the dump was gone, and the scans from before it were back.

1. Install as in [Install with Helm](install.md), with the `.env` from your backup, so `berite-env` has the same `BERITE_FINGERPRINT_KEY` and `BERITE_CONNECTION_KEY`.
2. Stop everything except the database:

    ```sh
    kubectl -n berite scale deployment --all --replicas=0
    kubectl -n berite wait --for=delete pod -l 'app.kubernetes.io/component in (api,worker,git-proxy,cloud-proxy)' --timeout=2m
    ```

    If you have a backup of the claim `berite-blobs`, put it back now. The proxies must not run meanwhile, because `git-proxy` and `cloud-proxy` use the claim too. If they do, scans fail with `proxy_not_ready` until you restart both.

3. Load the dump:

    ```sh
    kubectl -n berite exec -i berite-postgres-0 -- pg_restore -U berite -d berite --clean --if-exists --exit-on-error < berite.dump
    ```

4. Start them again and wait for the worker's self-checks:

    ```sh
    kubectl -n berite scale deployment --all --replicas=1
    kubectl -n berite rollout status deployment/berite-worker --timeout=5m
    ```

5. An old backup also brings back old accounts, passwords, tokens and Git servers: a colleague you switched off can sign in again, and a deleted token works again. So sign everybody out, then look at who and what is there:

    ```sh
    kubectl -n berite exec deploy/berite-api -- /berite admin --signout
    kubectl -n berite exec deploy/berite-api -- /berite admin --list
    ```

    `--signout` ends all sessions, tokens and open links and switches the shared token off. Everybody signs in again with their password, and your scripts need new tokens. Switch accounts you no longer want off under **Users**, and delete old Git servers under **Integrations**.

If the worker stops with a message about `BERITE_CONNECTION_KEY`, the backup needs the key from its time: see [If it is wrong or missing](../connection-key.md#if-it-is-wrong-or-missing).

If the backup is from before an upgrade, empty the database before step 3. **This deletes everything in it,** so make a new backup first. Without this, the worker's `migrate` container stops with `relation "…" already exists`:

```sh
kubectl -n berite exec berite-postgres-0 -- psql -U berite -d postgres \
  -c 'DROP DATABASE berite WITH (FORCE)' -c 'CREATE DATABASE berite'
```

!!! warning "Not verified yet"
    We put the files of `berite-blobs` back with a copy on the node, not from a storage snapshot.
