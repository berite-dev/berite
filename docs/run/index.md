---
revision_date: 2026-12-11
---

# Run Berite

This section is for the person who installs and looks after a Berite server.

A Berite install is one Docker Compose project on one Linux machine. The pieces are:

| Service | What it does |
|---|---|
| `api` | Serves the web app, these docs and the `/v1` API on `127.0.0.1:8080`. |
| `worker` | Takes scans from the queue and runs the scanners, one container per scanner. |
| `db` | PostgreSQL 19. Holds scans, findings and the job queue. Not reachable from outside the project. |
| `dbupdate` | Downloads vulnerability data. You run it by hand or from cron; `up` never starts it. |
| Scanner images | Built by Compose on the first start; the worker starts them for each scan. |
| `git-proxy`, `git-api-proxy`, `cloud-proxy` | Allow-list proxies for repository and cloud scans. Off until you turn those features on. |
| `docker-proxy` | Lets the `api` look up local images for image scans, and `migrate` check for a PostgreSQL 18 volume, and nothing else. |

Every start also runs two short jobs before `api` and `worker`: `db-init` creates the database roles and `migrate` brings the schema up to date.

Read the pages in order the first time:

1. [Prerequisites](prerequisites.md): the machine you need.
2. [Install](install.md): from an empty machine to a first scan.
3. [Configuration](configuration.md): every setting.
4. [Vulnerability data](vulnerability-data.md): the daily update, and how to run without internet access.
5. [Upgrading](upgrading.md) and [Backups](backups.md).
6. [What leaves your network](outbound.md) and the [Security model](security.md).
7. [Troubleshooting](troubleshooting.md) when a scan fails.
