---
revision_date: 2027-01-02
---

# API

Everything the web app does goes through a small JSON API under `/v1/`. You can use it to start scans from CI, pull findings into another tool, or script your own reports.

The examples use `http://127.0.0.1:8080`, the default address. Every response on these pages comes from a real install; long ones are shortened, and local paths are replaced with `/home/you/code`.

## Authentication

Make a token in the app, under **My account** → **New token**, and send it as a bearer token. Run this line, paste the token and press Enter. The shell doesn't show it:

```sh
read -rs BERITE_TOKEN && auth="Authorization: Bearer $BERITE_TOKEN"
```

Then send it with each request:

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans
```

A token can do what the [role](../use/accounts.md#what-each-role-may-do) of its owner can, or only read, until it ends. Treat it like a password. For a build server, use [an account for CI](../use/accounts.md#a-build-server).

These routes don't take a token:

- [`/v1/meta`](meta.md) is public.
- The [webhooks](webhooks.md) check their own secret.
- The routes for [accounts, tokens and the log](accounts.md) and for [Git servers](connections.md) need somebody who signed in with a password.

If an `Authorization: Bearer` header is there, only its token counts, also when a cookie comes along. The [shared token](../use/accounts.md#the-shared-token) of installs from before 0.18.0 works the same way until an Admin switches it off.

## Requests

- Send bodies as JSON with `Content-Type: application/json`. Anything else gets `415`.
- A field a body can't have, or a parameter that the dashboard or the lists of scans and findings don't know, gets `400` with its name, for example `{"error":"unknown parameter \"stauts\""}`. So a typo never runs a different request than you meant.
- The `Host` header must be one of `BERITE_ALLOWED_HOSTS` (by default `localhost`, `127.0.0.1`, `::1` and `berite.localhost`) or the host of `BERITE_PUBLIC_URL`, or you get `421`.
- Lists are newest first. Page with `limit` (1 to 1000, default 100) and `before` (an id): `?limit=50&before=120` returns up to 50 items with an id below 120. The [list of problems](findings.md#list-problems) is different: the highest severity comes first, and it has no pages.

## Errors

Errors are JSON with one `error` field that says what went wrong:

```console
$ curl -s http://127.0.0.1:8080/v1/scans
{"error":"not signed in"}
```

| Status | Meaning |
|---|---|
| `400` | The request is invalid; the message says why, for example `{"error":"path does not exist"}` |
| `401` | Not signed in: the token is missing, wrong, deleted or past its end |
| `403` | You are signed in but may not do this: your role is too low, the token may only read, only an Admin may scan [something new](../use/accounts.md#what-counts-as-new), or your own password is missing or wrong |
| `404` | No such scan, finding, repository or route: `{"error":"not found"}` |
| `409` | The request can't be done now; the message says why |
| `410` | The one-time link was used or is too old |
| `415` | Wrong `Content-Type` |
| `421` | `Host` not in `BERITE_ALLOWED_HOSTS` |
| `429` | Too many at once; wait for the number of seconds in `Retry-After` |
| `503` | Berite can't answer now; the message says why |

## Routes

**Role** is the lowest [role](../use/accounts.md#what-each-role-may-do) that may use the route. Scanning or importing [something new](../use/accounts.md#what-counts-as-new) needs more.

| Method and path | Role | What it does |
|---|---|---|
| [`GET /v1/dashboard`](dashboard.md) | Viewer | Everything the dashboard shows, in one answer |
| [`POST /v1/scans`](scans.md#start-a-scan) | Member | Start a scan |
| [`GET /v1/scans`](scans.md#list-scans) | Viewer | List scans |
| [`GET /v1/scans/{id}`](scans.md#get-a-scan) | Viewer | One scan |
| [`POST /v1/scans/{id}/cancel`](scans.md#cancel-a-scan) | Member | Cancel a scan |
| [`GET /v1/scans/{id}/sbom`](scans.md#exports) | Viewer | CycloneDX SBOM |
| [`GET /v1/scans/{id}/sbom.csv`](scans.md#exports) | Viewer | SBOM as a CSV table |
| [`GET /v1/scans/{id}/spdx`](scans.md#exports) | Viewer | SPDX SBOM |
| [`GET /v1/scans/{id}/sarif`](scans.md#exports) | Viewer | SARIF findings |
| [`GET /v1/findings`](findings.md#list-findings) | Viewer | List findings |
| [`GET /v1/findings.csv`](findings.md#findings-as-a-table-csv) | Viewer | Findings as a CSV table |
| [`GET /v1/findings/groups`](findings.md#list-problems) | Viewer | List problems: findings that one piece of work closes, in one row |
| [`GET /v1/findings/counts`](findings.md#count-open-problems) | Viewer | Count the open problems, in total and by kind |
| [`GET /v1/findings/{id}`](findings.md#get-a-finding) | Viewer | One finding |
| [`PATCH /v1/findings/{id}`](findings.md#ignore-or-restore-a-finding) | Member | Ignore or restore a finding |
| [`PATCH /v1/findings`](findings.md#ignore-or-restore-several-findings) | Member | Ignore or restore up to 1,000 findings |
| [`POST /v1/findings/{id}/ai/{action}`](findings.md#ask) | Member | Ask the model to explain, suggest a fix or give a triage hint |
| [`GET /v1/findings/{id}/ai`](findings.md#answers) | Viewer | The model's latest answers for a finding |
| [`POST /v1/findings/{id}/openproject`](findings.md#send-a-finding) | Member | Send a finding to OpenProject as a work package |
| [`GET /v1/findings/{id}/openproject`](findings.md#a-findings-work-package) | Viewer | A finding's work package and send state |
| [`GET /v1/openproject`](findings.md#openproject-and-its-projects) | Member | Whether OpenProject is on, and the projects Berite may send to |
| [`POST /v1/openproject/refresh`](findings.md#refresh-the-project-list) | Team lead | Read the project list from OpenProject again |
| [`POST /v1/findings/{id}/taiga`](findings.md#send-a-finding-to-taiga) | Member | Send a finding to Taiga as an issue |
| [`GET /v1/findings/{id}/taiga`](findings.md#a-findings-taiga-issue) | Viewer | A finding's Taiga issue and send state |
| [`GET /v1/taiga`](findings.md#taiga-and-its-projects) | Member | Whether Taiga is on, and the projects Berite may send to |
| [`POST /v1/taiga/refresh`](findings.md#refresh-taigas-project-list) | Team lead | Read the project list from Taiga again |
| [`POST /v1/imports`](imports.md) | Member | Import a SARIF file or an SBOM |
| [`POST /v1/vex`](vex.md#upload-a-document) | Member | Upload a VEX document |
| [`GET /v1/vex`](vex.md#list-documents) | Viewer | List an asset's VEX documents |
| [`DELETE /v1/vex/{id}`](vex.md#delete-a-document) | Member | Delete a VEX document |
| [`POST /v1/repos`](repos.md#register-a-repository) | Admin | Register a repository |
| [`GET /v1/repos`](repos.md#list-repositories) | Viewer | List repositories and providers |
| [`DELETE /v1/repos/{id}`](repos.md#remove-a-repository) | Team lead | Remove a repository |
| [`POST /v1/hooks/c/{id}`](webhooks.md) | none | Webhook of one [connected Git server](connections.md) |
| [`POST /v1/hooks/github`](webhooks.md) | none | GitHub webhook |
| [`POST /v1/hooks/gitlab`](webhooks.md) | none | GitLab webhook |
| [`POST /v1/hooks/gitea`](webhooks.md) | none | Gitea webhook |
| [`POST /v1/hooks/mattermost`](webhooks.md#chat-commands) | none | Mattermost slash command |
| [`POST /v1/hooks/zulip`](webhooks.md#chat-commands) | none | Zulip outgoing webhook bot |
| [`GET /v1/chat`](meta.md#chat) | Admin | Whether chat alerts and commands are on, and the last alert |
| [`GET /v1/registry`](meta.md#registry) | Member | The images Berite watches in a registry, and how their last scans ended |
| [`GET /v1/outbound`](meta.md#outbound) | Admin | Hosts this install can reach |
| [`GET /v1/meta`](meta.md#meta) | none | Name, version, license, source |

The routes for signing in, accounts, tokens and the log are on [a page of their own](accounts.md), and so are those for [Git servers](connections.md).

Coding agents send a token to `POST /mcp`, which is off by default. See [Connect a coding agent (MCP)](../use/mcp.md).
