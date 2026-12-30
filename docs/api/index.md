---
revision_date: 2026-12-30
---

# API

Everything the web app does goes through a small JSON API under `/v1/`. You can use it to start scans from CI, pull findings into another tool, or script your own reports.

The examples use `http://127.0.0.1:8080`, the default address. Every response on these pages comes from a real install; long ones are shortened, and local paths are replaced with `/home/you/code`.

## Authentication

Send the API token (`BERITE_API_TOKEN`) as a bearer token:

```sh
set -a; . ./.env; set +a
auth="Authorization: Bearer $BERITE_API_TOKEN"
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans
```

There is one token per install, with full access. Treat it like a password. Two kinds of route don't take it: [`/v1/meta`](meta.md), which is public, and the [webhooks](webhooks.md), which check their own secret.

## Requests

- Send bodies as JSON with `Content-Type: application/json`. Anything else gets `415`.
- A field a body can't have, or a parameter that the dashboard or the lists of scans and findings don't know, gets `400` with its name, for example `{"error":"unknown parameter \"stauts\""}`. So a typo never runs a different request than you meant.
- The `Host` header must be one of `BERITE_ALLOWED_HOSTS` (by default `localhost`, `127.0.0.1` and `::1`), or you get `421`. Behind a reverse proxy, add your public hostname there.
- Lists are newest first. Page with `limit` (1 to 1000, default 100) and `before` (an id): `?limit=50&before=120` returns up to 50 items with an id below 120. The [list of problems](findings.md#list-problems) is different: the highest severity comes first, and it has no pages.

## Errors

Errors are JSON with one `error` field that says what went wrong:

```console
$ curl -s http://127.0.0.1:8080/v1/scans
{"error":"unauthorized"}
```

| Status | Meaning |
|---|---|
| `400` | The request is invalid; the message says why, for example `{"error":"path does not exist"}` |
| `401` | Missing or wrong token |
| `404` | No such scan, finding, repository or route: `{"error":"not found"}` |
| `409` | The request can't be done now; the message says why |
| `415` | Wrong `Content-Type` |
| `421` | `Host` not in `BERITE_ALLOWED_HOSTS` |
| `429` | Too many at once; wait for the number of seconds in `Retry-After` |
| `503` | Berite can't answer now; the message says why |

## Routes

| Method and path | What it does |
|---|---|
| [`GET /v1/dashboard`](dashboard.md) | Everything the dashboard shows, in one answer |
| [`POST /v1/scans`](scans.md#start-a-scan) | Start a scan |
| [`GET /v1/scans`](scans.md#list-scans) | List scans |
| [`GET /v1/scans/{id}`](scans.md#get-a-scan) | One scan |
| [`GET /v1/scans/{id}/sbom`](scans.md#exports) | CycloneDX SBOM |
| [`GET /v1/scans/{id}/sbom.csv`](scans.md#exports) | SBOM as a CSV table |
| [`GET /v1/scans/{id}/spdx`](scans.md#exports) | SPDX SBOM |
| [`GET /v1/scans/{id}/sarif`](scans.md#exports) | SARIF findings |
| [`GET /v1/findings`](findings.md#list-findings) | List findings |
| [`GET /v1/findings.csv`](findings.md#findings-as-a-table-csv) | Findings as a CSV table |
| [`GET /v1/findings/groups`](findings.md#list-problems) | List problems: findings that one piece of work closes, in one row |
| [`GET /v1/findings/counts`](findings.md#count-open-problems) | Count the open problems, in total and by kind |
| [`GET /v1/findings/{id}`](findings.md#get-a-finding) | One finding |
| [`PATCH /v1/findings/{id}`](findings.md#ignore-or-restore-a-finding) | Ignore or restore a finding |
| [`PATCH /v1/findings`](findings.md#ignore-or-restore-several-findings) | Ignore or restore up to 1,000 findings |
| [`POST /v1/findings/{id}/ai/{action}`](findings.md#ask) | Ask the model to explain, suggest a fix or give a triage hint |
| [`GET /v1/findings/{id}/ai`](findings.md#answers) | The model's latest answers for a finding |
| [`POST /v1/findings/{id}/openproject`](findings.md#send-a-finding) | Send a finding to OpenProject as a work package |
| [`GET /v1/findings/{id}/openproject`](findings.md#a-findings-work-package) | A finding's work package and send state |
| [`GET /v1/openproject`](findings.md#openproject-and-its-projects) | Whether OpenProject is on, and the projects Berite may send to |
| [`POST /v1/openproject/refresh`](findings.md#refresh-the-project-list) | Read the project list from OpenProject again |
| [`POST /v1/findings/{id}/taiga`](findings.md#send-a-finding-to-taiga) | Send a finding to Taiga as an issue |
| [`GET /v1/findings/{id}/taiga`](findings.md#a-findings-taiga-issue) | A finding's Taiga issue and send state |
| [`GET /v1/taiga`](findings.md#taiga-and-its-projects) | Whether Taiga is on, and the projects Berite may send to |
| [`POST /v1/taiga/refresh`](findings.md#refresh-taigas-project-list) | Read the project list from Taiga again |
| [`POST /v1/imports`](imports.md) | Import a SARIF file or an SBOM |
| [`POST /v1/vex`](vex.md#upload-a-document) | Upload a VEX document |
| [`GET /v1/vex`](vex.md#list-documents) | List an asset's VEX documents |
| [`DELETE /v1/vex/{id}`](vex.md#delete-a-document) | Delete a VEX document |
| [`POST /v1/repos`](repos.md#register-a-repository) | Register a repository |
| [`GET /v1/repos`](repos.md#list-repositories) | List repositories and providers |
| [`DELETE /v1/repos/{id}`](repos.md#remove-a-repository) | Remove a repository |
| [`POST /v1/hooks/github`](webhooks.md) | GitHub webhook |
| [`POST /v1/hooks/gitlab`](webhooks.md) | GitLab webhook |
| [`POST /v1/hooks/gitea`](webhooks.md) | Gitea webhook |
| [`POST /v1/hooks/mattermost`](webhooks.md#chat-commands) | Mattermost slash command |
| [`POST /v1/hooks/zulip`](webhooks.md#chat-commands) | Zulip outgoing webhook bot |
| [`GET /v1/chat`](meta.md#chat) | Whether chat alerts and commands are on, and the last alert |
| [`GET /v1/registry`](meta.md#registry) | The images Berite watches in a registry, and how their last scans ended |
| [`GET /v1/outbound`](meta.md#outbound) | Hosts this install can reach |
| [`GET /v1/meta`](meta.md#meta) | Name, version, license, source |

Coding agents use the same token at `POST /mcp`, which is off by default. See [Connect a coding agent (MCP)](../use/mcp.md).
