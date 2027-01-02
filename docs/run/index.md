---
revision_date: 2027-01-02
---

# Run Berite

This section is for the person who installs and looks after a Berite server.

## What Berite needs

Every Berite install has the same parts:

| Part | What it does |
|---|---|
| `api` | Serves the web app and the `/v1` API. |
| `worker` | Takes scans from the queue and runs the scanners, each in its own sandbox. |
| Database | PostgreSQL 19. Holds scans, findings and the job queue. |
| `dbupdate` | Downloads vulnerability data. Scans refuse data older than 48 hours by default. |
| Proxies | `git-proxy`, `git-api-proxy`, `cloud-proxy`, `ai-proxy` and `fetch-proxy`: allow-list proxies for Git servers, OpenProject, Taiga, chat, clouds, AI and container registries. The first two always run, the others start with their feature. Each lets nothing through until something needs it. |

It also needs disk for the vulnerability data (3.6 GB, up to 7 GB during an update), the scan results and the database, and internet access once a day for the vulnerability data.

## Choose how to run it

| | Docker Compose | Helm (Kubernetes) |
|---|---|---|
| Where | One Linux server with Docker | A Kubernetes 1.35 or newer cluster you already run |
| Scanner sandboxes | One container per scanner, through `docker-guard` | One pod per scanner, checked by admission policies |
| Images | Built on the server from the source | Pulled from `ghcr.io/berite-dev`, or built into your own registry |
| Folder scans | Folders under `BERITE_SCAN_ROOT` on the server | Folders on a volume claim you fill |
| Container image scans | Yes, of images on the server's Docker and [in a container registry](../use/registries.md) | No |
| What the `api` serves | The app, the API, these docs and the landing page | The app and the API only. Docs links go to docs.berite.dev. |

Pick **Docker Compose** if you have one server for Berite. It is the simplest install and has every feature. Start with [Prerequisites](prerequisites.md), then [Install with Docker Compose](install.md).

Pick **Helm** if you already run a Kubernetes cluster and want Berite in it. There is no Docker socket anywhere, and each scanner runs in its own short-lived pod. Start with [Run on Kubernetes](helm/index.md), then [Install with Helm](helm/install.md).

## Pages for both

- [Configuration](configuration.md): every setting, and how the chart's values map to them.
- [Monitoring with Prometheus](monitoring.md): Berite's numbers, and three alerts.
- [What leaves your network](outbound.md): every outside destination.
- [Security model](security.md): what a scanner can and can't do.
