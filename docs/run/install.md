---
revision_date: 2027-01-02
---

# Install with Docker Compose

This page takes you from an empty server to a first scan. Most of the time goes into downloading images and vulnerability data. For a Kubernetes cluster, see [Install with Helm](helm/install.md) instead.

Run every command as the user who will own the code you scan. The `worker` runs as that user, never as root.

## 1. Get the source

```sh
git clone https://github.com/berite-dev/berite.git
cd berite
git checkout "$(git describe --tags --abbrev=0)"
```

The last line picks the newest release. Its images are published for amd64 and ARM64, about half an hour after the release itself.

## 2. Create the settings file

Berite reads its settings from environment variables. Compose takes them from a file called `.env` next to `compose.yaml`. Start from the example and make it readable only by you, because it will hold passwords:

```sh
cp .env.example .env && chmod 600 .env
```

Open `.env` in an editor and set these values. The rest can stay as they are for now.

| Setting | What to put there |
|---|---|
| `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD`, `POSTGRES_API_PASSWORD`, `POSTGRES_WORKER_PASSWORD` | Four different passwords, one per database role. Make each with `openssl rand -hex 24`. Use hex only: they end up in a URL. |
| `BERITE_FINGERPRINT_KEY` | The key Berite uses to recognise a finding across scans. Make it with `openssl rand -hex 32` and back it up: a new key makes every finding look new. |
| `BERITE_CONNECTION_KEY` | The key that locks the logins you save in the browser, for example for your Git server. Make a second one with `openssl rand -hex 32`. Keep a copy in a password manager: without it, [every saved login is lost](connection-key.md). |
| `BERITE_SCAN_ROOT` | The absolute path of the folder that holds the code you want to scan, for example `/home/you/code`. Berite can scan only folders inside it. Step 3 creates it if it doesn't exist yet. |
| `SCAN_UID`, `SCAN_GID` | The owner of that folder: the output of `id -u` and `id -g`. |
| `DOCKER_GID` | The group of the Docker socket: `stat -c %g /var/run/docker.sock`. |
| `BERITE_VULNDB_DIR` | An absolute path for the vulnerability data, for example `/home/you/berite-data/vulndb`. Needs up to 7 GB. |
| `BERITE_BLOB_DIR` | An absolute path for scan results, for example `/home/you/berite-data/blobs`. |

`BERITE_REGISTRY` is already set, so Berite's images are downloaded. To build them yourself instead, see [Build the images yourself](#build-the-images-yourself).

Leave `BERITE_API_TOKEN` empty: it is only for installs from before 0.18.0. [Configuration](configuration.md) explains every other setting.

## 3. Create the folders

Load the settings into your shell, then create the scan root and the two data folders. They must belong to `SCAN_UID`, which they do when you run this as that user:

```sh
set -a; . ./.env; set +a
mkdir -p "$BERITE_SCAN_ROOT" "$BERITE_VULNDB_DIR" "$BERITE_BLOB_DIR" && chmod 750 "$BERITE_VULNDB_DIR" "$BERITE_BLOB_DIR"
```

Do this before step 4. If a folder is missing when Berite starts, Docker creates it as root, and you can't put projects in it. [Troubleshooting](troubleshooting.md#the-scan-root-belongs-to-root) has the fix.

## 4. Start Berite

!!! warning "One service controls Docker"
    `docker-guard` holds the Docker socket and lets the `worker` start only Berite's locked-down scanner containers. Whoever controls that socket controls the machine, so a flaw in the guard would too. Run Berite on [rootless Docker](prerequisites.md#rootless-docker) or on a server or VM that does nothing else. [Security](security.md#the-docker-socket) explains why.

Berite uses port 8080 on `127.0.0.1`. If another program uses that port, or Berite already runs on this server, read [Port 8080 is in use](troubleshooting.md#port-8080-is-in-use) first.

```sh
docker compose up -d --wait
```

The first run downloads the Berite image and the scanner images, about 0.9 GB. When the command returns, the long-running services are healthy and each scanner image has passed a quick self-check:

```console
$ docker compose ps --format '{{.Service}}\t{{.Status}}'
api	Up About a minute (healthy)
db	Up About a minute (healthy)
docker-guard	Up About a minute (healthy)
docker-proxy	Up About a minute
git-api-proxy	Up About a minute
git-proxy	Up About a minute
worker	Up 56 seconds
```

## 5. Download the vulnerability data

Scans need vulnerability data before they can run. Download it now:

```sh
docker compose run --rm dbupdate
```

For about 3 minutes it prints only Docker's container lines, until the first database is in, then one line per database. It is done when the prompt returns. This took 4 minutes 44 seconds on our test install and left 3.6 GB in `BERITE_VULNDB_DIR`. Scans refuse to run on data older than 48 hours, so set up the [daily update](vulnerability-data.md#update-every-day) next.

## 6. Sign in

Make yourself the first Admin, with your own name instead of `yourname`:

```sh
docker compose exec api /berite admin yourname
```

It prints a link that works once, for 24 hours. Open it in a browser on the server, choose a password and sign in. If you work from another computer, open an SSH tunnel there first and keep it running: `ssh -L 8080:127.0.0.1:8080 you@server`.

From then on, Berite is at <http://berite.localhost:8080/app/>. <http://127.0.0.1:8080/app/> works too, for example if your browser doesn't find `berite.localhost`.

To open Berite from other computers without a tunnel, put it behind a [reverse proxy with HTTPS](security.md#reverse-proxy). Over plain HTTP, nobody can sign in from another computer.

The app opens on the [dashboard](../use/dashboard.md). Until your first scan, it shows whether the worker runs and the vulnerability data is there.

## 7. Run a first scan

Put a project under `BERITE_SCAN_ROOT`, for example `$BERITE_SCAN_ROOT/myrepo`, and start a scan from the app: in **Scans**, pick **Directory**, type `myrepo` and select **Start scan**.

Or use the API. Make a token under **My account** → **New token**. Run this line, paste the token and press Enter. The shell doesn't show it:

```sh
read -rs BERITE_TOKEN && auth="Authorization: Bearer $BERITE_TOKEN"
```

Then start the scan:

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"path":"myrepo"}' http://127.0.0.1:8080/v1/scans
```

```json
{"id":1,"status":"queued"}
```

A small project takes under a minute. Then read the result:

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1
curl -s -H "$auth" http://127.0.0.1:8080/v1/findings
```

Next: [connect your Git server](../use/repositories/index.md#connect-a-git-server), [add your colleagues](../use/accounts.md#add-somebody), or read [Use Berite](../use/index.md) to learn what the findings mean.

## Stop and start

```sh
docker compose stop        # stop, keep everything
docker compose up -d --wait  # start again
```

## Build the images yourself

Empty `BERITE_REGISTRY` in `.env` (`BERITE_REGISTRY=`) and add `--build`:

```sh
docker compose up -d --build --wait
```

This builds every image from the Dockerfiles in `deploy/`, which pin each download by version and checksum. The first build takes about 15 to 20 minutes (17 minutes on an 8-core test machine) and downloads about 4.5 GB; later ones take about a minute. Do the same on a checkout that isn't a release: its images aren't published. For your own registry, push the images with [`push-images.sh`](helm/install.md#your-own-images) and set `BERITE_REGISTRY` to its address, with a slash at the end.

## What runs

| Service | What it does |
|---|---|
| `api` | Serves the web app, these docs and the `/v1` API on `127.0.0.1:8080`. |
| `worker` | Takes scans from the queue and runs the scanners, one container per scanner. |
| `db` | PostgreSQL 19. Holds scans, findings and the job queue. Not reachable from outside the project. |
| `dbupdate` | Downloads vulnerability data. You run it by hand or from cron; `up` never starts it. |
| Scanner images | Downloaded or built by Compose on the first start; the worker starts them for each scan. The cloud scanner and Artemis come only with their profile in [`COMPOSE_PROFILES`](configuration.md#required). |
| `git-proxy`, `git-api-proxy` | Allow-list proxies for Git servers, OpenProject, Taiga and chat. They always run, but let nothing through until you use one of these. |
| `cloud-proxy`, `ai-proxy`, `fetch-proxy` | The same for clouds and clusters, AI and container registries. Off until you turn those features on. |
| `docker-guard` | The only service with the Docker socket. The `worker` and `dbupdate` reach Docker through it. |
| `docker-proxy` | Lets the `api` look up local images for image scans, and `migrate` check for a PostgreSQL 18 volume, and nothing else. |

Every start also runs two short jobs before `api` and `worker`: `db-init` creates the database roles and `migrate` brings the schema up to date.
