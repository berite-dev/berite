---
revision_date: 2027-01-02
---

# Prerequisites

With Docker Compose, Berite runs on one Linux server with Docker. You need shell access with permission to use Docker. For a Kubernetes cluster, see [Run on Kubernetes](helm/index.md#what-you-need) instead.

## Machine

| | Minimum | Why |
|---|---|---|
| CPU | x86_64 (amd64) or ARM64 (aarch64), 2 cores | Every image is published for both, and Docker picks the one of the server's CPU. Each scanner container gets up to 2 CPUs. |
| Memory | 2 GB; 6 GB for cloud scans | Scanners run one at a time, each capped at 1 GiB. Grype is capped at 2 GiB and only gets near 1 GiB on very large images. The cloud scanner and Artemis are capped at 4 GiB. The database, `api` and `worker` together are capped at under 400 MiB. |
| Disk | 20 GB free | See below. |

Disk space, as measured on a fresh install:

| What | Size |
|---|---|
| Docker images (Berite, the scanners, PostgreSQL) | about 3.5 GB; 2.5 GB more with `cloud` in `COMPOSE_PROFILES`, 0.4 GB more with `artemis`, 0.14 GB more with `windows` |
| Vulnerability data (`BERITE_VULNDB_DIR`) | 3.6 GB, and up to 7 GB while an update runs. With [Windows VMs](../use/vms.md#windows) 1 GB more, and 20 GB more must be free while an update runs |
| Scan results (`BERITE_BLOB_DIR`) | a few KB to a few MB per scan, kept until you delete them |
| Database | grows with findings; a few MB for a small team |

!!! warning "Not verified yet"
    The CPU and memory minimums come from the limits Berite sets on its containers, not from a test on a small machine.

    ARM64 was tested in a Linux ARM64 virtual machine with 12 cores and 12 GB of memory (Docker Engine 29.8, kernel 7.2): a full install, a vulnerability data update and one scan of each kind (a directory, a repository, a container image, a web app with Artemis on, and a cloud account on an emulator). It wasn't tested on a small board such as a Raspberry Pi.

### Scan files

Berite keeps the SBOM and SARIF files of every finished scan, pull and merge request scans included, in `BERITE_BLOB_DIR/scans/<scan id>`. Nothing deletes them. To free the space, delete old ones; their findings stay, and only those scans' export links answer `404`. Files of a failed scan are never served. For example, the files of scans older than 90 days, with your `BERITE_BLOB_DIR` (the `clones` folder next to `scans` belongs to the worker):

```sh
find /home/you/berite-data/blobs/scans -mindepth 1 -maxdepth 1 -type d -mtime +90 -exec rm -r {} +
```

## One worker

Run one `worker` per database, as the shipped `compose.yaml` does. Two workers that save scans of the same repository at the same time can mark a finding fixed that both scans reported.

## Software

- Linux with **Docker Engine 26 or later** and the **Docker Compose plugin 2.20.2 or later** (`docker compose`, not `docker-compose`). `docker-guard` hands folders to the scanners as volume subpaths, which need Engine 26 (Docker API 1.45). Older Compose versions refuse `compose.yaml`'s healthcheck `start_interval`. Berite is tested with Docker Engine 29.10 and Compose 5.7.
- `git` to get the source, and `openssl` to make passwords and keys.
- Internet access from the server, once for the images and daily for vulnerability data. A server without internet access works too; see [Air-gapped installs](vulnerability-data.md#air-gapped-installs).

Check your versions:

```sh
docker version --format '{{.Server.Version}}'
docker compose version
```

## Rootless Docker

Only `docker-guard` holds the Docker socket. The `worker` and `dbupdate` reach Docker through it and can start only Berite's locked-down scanner containers; see [Security model](security.md#the-docker-socket). The guard itself can still control Docker, and on rootful Docker that means the machine. So we recommend [rootless Docker](https://docs.docker.com/engine/security/rootless/) or Podman: there, a scanner's user maps to an unprivileged user on the host, and whoever controls the socket is your user, not root. Point `DOCKER_SOCKET` in `.env` at the rootless socket (`$XDG_RUNTIME_DIR/docker.sock`) and set `DOCKER_GID` to its group.

!!! warning "Not verified yet"
    The Compose setup has been tested on rootful Docker only.

## Network

Berite listens on `127.0.0.1:8080` only. To reach it from other machines, put a reverse proxy with TLS in front of it; see [Security model](security.md#reverse-proxy). You don't need to open any port for a first install.

Next: [Install](install.md).
