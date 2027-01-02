---
revision_date: 2027-01-02
---

# Upgrading

This page is for Docker Compose. On Kubernetes, see [Upgrade with Helm](helm/upgrading.md).

!!! warning "Before you upgrade to 0.18.0, keep a copy of `.env`"
    You need it for the [way back](#go-back-to-the-version-before): 0.17.0 and older read `.env` again. They know no accounts, no logins you saved in the browser and no role. Without the old Git lines in `.env`, they can't clone a private repository, and some installs don't even start.

## Upgrade to accounts

From 0.18.0 on, everybody signs in with a name and a password. `BERITE_API_TOKEN` no longer opens the app, but scripts and coding agents that send it keep working.

!!! warning "From another computer, signing in needs HTTPS"
    Over plain HTTP, your browser doesn't keep you signed in. If your team opens Berite at an address like `http://berite.example.org`, that worked with the token and stops now. Set up a [reverse proxy with HTTPS](security.md#reverse-proxy) before you upgrade. On the server itself and through an SSH tunnel, plain HTTP still works.

1. [Upgrade](#upgrade) as always. If your `.env` sets `BERITE_ALLOWED_HOSTS`, add `berite.localhost` to it first, or Berite answers `421` at its new default address.
2. Make yourself the first Admin. Run this in Berite's folder, with your own name instead of `yourname`:

    ```sh
    docker compose exec api /berite admin yourname
    ```

3. Open the link it prints, choose a password and sign in. If the link has the wrong address, set `BERITE_PUBLIC_URL` in `.env` to the one you open Berite at, run `docker compose up -d` and repeat step 2.
4. Under **Users**, [make an account](../use/accounts.md#add-somebody) for each colleague.
5. Give each script, build server and agent a token of its own, then [switch the shared token off](../use/accounts.md#the-shared-token). Until then, whoever has `BERITE_API_TOKEN` can do almost everything, past every role.

**Also new:**

- The default address is now `http://berite.localhost:8080`. `http://127.0.0.1:8080` still works.
- Webhooks, chat commands and `BERITE_METRICS_TOKEN` work as before.
- A scan's container now reaches only [the server of that scan](security.md#one-server-per-scan). There is nothing to set. Only a Git server, registry or cluster on port 80, 3128 or 10250 [needs another port](outbound.md#ports-a-scan-cant-use).
- A request without a valid token now gets `401 {"error":"not signed in"}`. Before, the text was `unauthorized`.
- A script that makes a token has to sign in and send your password as `confirm`: see [Tokens](../api/accounts.md#tokens).

!!! warning "Not verified yet"
    The images of 0.18.0 aren't published yet. We tried the upgrade from 0.17.0 and the way back on a small Compose install without a worker, with the new program in the old image.

## Upgrade to saved logins

From 0.18.0 on, an Admin can save the logins of Git servers [in the browser](../use/repositories/index.md#connect-a-git-server), several of each kind. **You don't have to do anything:** the logins in your `.env` work as before.

**What happens by itself:** `git-proxy` and `git-api-proxy` now always run, and let nothing through until something needs them. So `git`, `openproject`, `taiga` and `chat` in `COMPOSE_PROFILES` do nothing any more. You can leave them there.

**To move your logins into the browser:**

1. Copy `.env` to a safe place, for the way back.
2. [Make a key](connection-key.md#make-it) and restart. The worker saves the Git logins from `.env` once, with their addresses and your CA file. Repositories, findings and webhooks stay as they are.
3. Open **Integrations** and select your Git server. When the login is saved, the panel lists the lines you can delete from `.env`.
4. Delete them, then run `docker compose up -d`.

| Line in `.env` | After that |
|---|---|
| `BERITE_GITHUB_TOKEN`, `BERITE_GITLAB_URL`, `BERITE_GITLAB_TOKEN`, `BERITE_GITEA_URL`, `BERITE_GITEA_TOKEN`, `BERITE_GIT_CA_FILE` | Can go, as soon as the panel lists them |
| `BERITE_GITHUB_WEBHOOK_SECRET`, `BERITE_GITLAB_WEBHOOK_SECRET`, `BERITE_GITEA_WEBHOOK_SECRET` | **Keep each one** until you have given its webhook [a new address](../api/webhooks.md#the-addresses-from-env) |
| `BERITE_CONNECTION_KEY` and everything else | Stays |

From then on, a new token in `.env` changes nothing. The panel then says **changed in .env, not used**: change the login there.

If the panel says that Berite can't save a login here, that login goes on working from `.env`, and the reason is next to it.

!!! warning "Not verified yet"
    The images of 0.18.0 aren't published yet. We ran all of this from 0.17.0, and the way back, on a Compose install with a local Gitea and a local Forgejo, with the new program in the old image. We haven't tried it with github.com, gitlab.com or a GitLab of your own.

## Upgrade

An upgrade is: back up, get the new source, rebuild, update the vulnerability data. The database schema updates itself: every start runs the `migrate` job before `api` and `worker`, and those two refuse to start on an old schema.

We tested the steps below on an upgrade from 0.16.1 to 0.17.0 with the published images, and the way back: every scan, finding and repository and the ignored findings came across unchanged, and the same scans again found nothing new and closed nothing.

1. [Back up](backups.md) the database and `.env`, in two places.
2. Get the new version:

    ```sh
    git fetch --tags
    git checkout <new version>
    ```

3. Compare `.env.example` with your `.env` and add any new settings you need. This command needs bash:

    ```bash
    diff <(grep -o '^[A-Z_]*=' .env.example | sort) <(grep -o '^[A-Z_]*=' .env | sort)
    ```

4. Download the new images and restart:

    ```sh
    docker compose pull
    docker compose up -d --wait
    ```

    This needs `BERITE_REGISTRY=ghcr.io/berite-dev/` in `.env`, which installs from 0.12.1 or earlier don't have yet. If you [build the images yourself](install.md#build-the-images-yourself), run `docker compose build --pull --no-cache` in place of `docker compose pull`. `--no-cache` rebuilds every image from scratch, so they get the newest operating-system security fixes. This takes as long as the first build (about 15 to 20 minutes). Without it, Docker reuses the package layers it built last time, even with `--pull`.

    The cloud scanner's image is only updated with `cloud` in `COMPOSE_PROFILES`, and the one of Artemis only with `artemis`.

5. Update the vulnerability data, since a new version can pin newer data. Until this has run, web app scans can fail with `vulndb_stale`:

    ```sh
    docker compose run --rm dbupdate
    ```

## Go back to the version before

Check out the version you came from and start it. Your scans and findings stay, also those from after the upgrade:

```sh
git checkout <old version>
docker compose pull
docker compose up -d --wait
```

If you had already run step 5, run `docker compose run --rm dbupdate` again too: a version can expect other data. We tested this from 0.17.0 to 0.16.1. If the old version doesn't start on the new database, [restore the backup](backups.md#over-a-running-install) from step 1.

**Back to 0.17.0 or older, the accounts don't count:** those versions know only `BERITE_API_TOKEN`. It opens everything again, also if you switched it off, and without it in `.env` they don't start. When you upgrade again, the accounts, passwords and the switched-off token are as you left them.

**Back to 0.17.0 or older, saved logins don't count either:** those versions read Git logins from `.env` only. Before you start the old version, put back the `.env` from before the upgrade, with the `BERITE_GITHUB_`, `BERITE_GITLAB_` and `BERITE_GITEA_` lines, `BERITE_GIT_CA_FILE` and `COMPOSE_PROFILES=git`. If only `BERITE_GITEA_WEBHOOK_SECRET` is left of the Gitea lines, 0.17.0 doesn't start: `BERITE_GITEA_TOKEN and BERITE_GITEA_WEBHOOK_SECRET need BERITE_GITEA_URL: set it, or leave all three empty`. With the old `.env`:

- A login you changed in the browser is the old one again. If you have deleted that token on the Git server, type the new one into `.env`.
- A server you deleted in the browser is connected again, if it is in that `.env`.
- Repositories on a server you added only in the browser stay in the list, but their scans fail with `repo_rejected`.
- Webhooks at the old addresses work. Those at `/v1/hooks/c/…` get `404`.

When you upgrade again with the same `BERITE_CONNECTION_KEY`, the saved logins are as you left them.

**Before you go back to 0.17.0 or older** after scanning [images from a registry](../use/registries.md), empty `BERITE_RESCAN_INTERVAL`: those versions look for the image in the server's Docker, and if it has one of the same name, that scan can mark the registry image's findings fixed.

## Database major versions

The database volume is named after the PostgreSQL major version (`pg19`). A data directory can't move between major versions, so a new major version uses a new volume, and the data comes across with a dump and restore. The old volume stays as it was: it is your way back.

## Upgrade to PostgreSQL 19

Berite moved from PostgreSQL 18 (volume `pg18`) to PostgreSQL 19 (volume `pg19`). If `docker volume ls` lists a volume ending in `_pg18`, do this once, in place of the steps above. A new install starts on 19 and can skip this section. Berite is down meanwhile, for a few minutes plus the image download or build.

If you skip it, nothing is lost, but Berite starts on a new, empty database: see [Berite shows no scans after an upgrade](troubleshooting.md#berite-shows-no-scans-after-an-upgrade).

If `docker compose up` stops with `service "migrate" didn't complete successfully: exit 1` and `docker compose logs migrate` shows `not migrating: this PostgreSQL 19 database is empty and PostgreSQL 18's data is still in volume <project>_pg18`, this section was skipped and Berite didn't start: follow [Berite shows no scans after an upgrade](troubleshooting.md#berite-shows-no-scans-after-an-upgrade).

We tested these steps, and the way back below, on a 0.5.2 install with a scanned repository (48 findings, one ignored as a false positive and one as an accepted risk), a registered GitHub repository with a webhook delivery, and a cloud scan of an AWS emulator (208 findings). Every table, sequence, owner and grant, the database roles and the C collation came across identical. Both ignored findings stayed ignored after a rescan, the API token and the webhook secret kept working, and a new cloud scan with the same credentials found the same 208 findings.

Steps 1 to 3 run on the version you have now, before you get the new one.

1. [Back up](backups.md) `.env` and `BERITE_BLOB_DIR`.
2. Stop Berite, then start only the database. This keeps every volume:

    ```sh
    docker compose stop
    docker compose up -d --wait db
    ```

3. Dump the database into `berite-pg18.dump` and keep that file: it is also a backup. The second command writes a fingerprint of the data (row count and checksum of every table, the sequences, owners, grants, roles and collation) to compare with after the restore. Then stop the database:

    ```sh
    docker compose exec -T db pg_dump -U berite -d berite -Fc > berite-pg18.dump
    docker compose exec -T db psql -X -At -v ON_ERROR_STOP=1 -U berite -d berite -f - < deploy/postgres/checksums.sql > pg18.txt
    docker compose stop db
    ```

4. Get the new version and compare `.env.example` with your `.env`, as in steps 2 and 3 of [Upgrade](#upgrade).
5. Download the new images, or build them, as in step 4 of [Upgrade](#upgrade):

    ```sh
    docker compose pull
    ```

6. Start PostgreSQL 19 on the new, empty `pg19` volume and create the database roles:

    ```sh
    docker compose up -d --wait db
    docker compose run --rm db-init
    ```

7. Load the dump, all or nothing:

    ```sh
    docker compose exec -T db pg_restore -U berite -d berite --single-transaction --exit-on-error < berite-pg18.dump
    ```

8. Check that the new database holds the same data. This prints `same` when it does:

    ```sh
    docker compose exec -T db psql -X -At -v ON_ERROR_STOP=1 -U berite -d berite -f - < deploy/postgres/checksums.sql > pg19.txt
    diff pg18.txt pg19.txt && echo same
    ```

9. Start Berite and update the vulnerability data. As on every start, `migrate` runs before `api` and `worker`:

    ```sh
    docker compose up -d --wait
    docker compose run --rm dbupdate
    ```

10. `docker compose exec db psql -U berite -d berite -tAc 'select version()'` now shows PostgreSQL 19.0, and your scans and findings are in the app.

To go back, stop Berite without removing volumes, check out the version you came from and start it. It runs on the untouched `pg18` volume. Scans and triage from after the upgrade exist only in `pg19`:

```sh
docker compose down
git checkout <old version>
docker compose up -d --build --wait
```

Keep the `pg18` volume until you are sure you don't need the way back. `docker compose down -v` doesn't remove it, because the new version no longer declares it. To free its space, remove it by name: `docker volume rm berite_pg18` (with another `COMPOSE_PROJECT_NAME`, `<project>_pg18`).

If the restore in step 7 fails with `already exists`, PostgreSQL 19 wasn't empty, usually because `docker compose up` ran before step 6. Nothing from before the upgrade is lost: it is in `pg18` and in `berite-pg18.dump`. Remove the new database and its volume, then start again at step 6:

```sh
docker compose stop
docker compose rm -sf db
docker volume rm berite_pg19
```
