---
revision_date: 2026-11-05
---

# Upgrading

An upgrade is: back up, get the new source, rebuild, update the vulnerability data. The database schema updates itself: every start runs the `migrate` job before `api` and `worker`, and those two refuse to start on an old schema.

!!! warning "Not verified yet"
    0.1.0 is the first release, so no upgrade from one release to the next has been tested yet. The steps below are the ones a rebuild already goes through.

1. [Back up](backups.md) the database and `.env`.
2. Get the new version:

    ```sh
    git fetch --tags
    git checkout <new version>
    ```

3. Compare `.env.example` with your `.env` and add any new settings you need. This command needs bash:

    ```bash
    diff <(grep -o '^[A-Z_]*=' .env.example | sort) <(grep -o '^[A-Z_]*=' .env | sort)
    ```

4. Rebuild the images and restart:

    ```sh
    docker compose build --pull --no-cache
    docker compose up -d --wait
    ```

    `--no-cache` rebuilds every image from scratch, so they get the newest operating-system security fixes. This takes as long as the first install (about 15 to 20 minutes). Without it, Docker reuses the package layers it built last time, even with `--pull`.

5. Update the vulnerability data, since a new version can pin newer data:

    ```sh
    docker compose run --rm dbupdate
    ```

## Database major versions

The database volume is named after the PostgreSQL major version (`pg18`). A data directory can't move between major versions, so a new major version uses a new volume, and the data comes across with a dump and restore. The old volume stays as it was: it is your way back.
