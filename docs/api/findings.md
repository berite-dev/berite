---
revision_date: 2026-12-18
---

# Findings

## List findings

`GET /v1/findings` returns `{"findings":[…]}`, newest first. With no filter it returns every status.

| Parameter | Values |
|---|---|
| `status` | `open`, `fixed`, `ignored` or `all` |
| `kind` | `secret`, `dependency`, `iac`, `license`, `dast`, `sast`, `cloud`, `crypto` or `all` |
| `reachable` | `true`, `false` or `unknown` (Go reachability; every non-Go finding is `unknown`) |
| `scan` | A scan id: only the findings that scan saw last (their `last_seen_scan_id`), not those a later scan of the same asset saw again. An unknown id gives an empty list; anything but a whole number from 1 up is `400 {"error":"scan must be a positive integer"}` |
| `limit`, `before` | Paging, see [Requests](index.md#requests) |

```sh
curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings?kind=dependency&status=open'
```

One finding from that list:

```json
{
  "id": 2,
  "asset": "/home/you/code/demo",
  "kind": "dependency",
  "scanner": "grype",
  "rule_id": "CVE-2018-18074",
  "title": "Insufficiently Protected Credentials in Requests",
  "file": "requirements.txt",
  "line": null,
  "purl": "pkg:pypi/requests@2.19.0",
  "severity": "high",
  "status": "open",
  "first_seen": "2026-11-05T04:44:35.094922Z",
  "last_seen": "2026-11-05T04:57:22.672514Z",
  "last_seen_scan_id": 8,
  "fixed_at": null,
  "reopened_at": null,
  "reopen_count": 0,
  "fixed_in": ["2.20.0"],
  "ignored_reason": null,
  "ignored_note": null,
  "ignored_at": null,
  "fingerprint": "h1:21119977fb98f012965b1be30ce313d3556c8e0427b2e81246181231be6c5671",
  "sources": [
    {"scanner": "grype", "rule_id": "GHSA-x84v-xcm2-53pg"},
    {"scanner": "osv-scanner", "rule_id": "PYSEC-2018-28"}
  ],
  "description": null,
  "resource": null,
  "resolution": null,
  "references": [],
  "license": null,
  "url": null,
  "method": null,
  "parameter": null,
  "evidence": null,
  "cwe": [],
  "snippet": null,
  "confidence": null,
  "reachable": null,
  "account": null,
  "region": null,
  "service": null,
  "compliance": null
}
```

Every finding has the same fields; the ones that don't apply to its kind are `null` or empty. `url`, `method`, `parameter` and `evidence` are for web app findings; `account`, `region`, `service` and `compliance` for cloud findings; `snippet`, `cwe` and `confidence` for code findings, and for IaC findings Opengrep reported (an IaC finding only Opengrep reported has no `resource` or `resolution`). A [crypto finding](../use/crypto.md#with-the-api) has what was found in `description`, the image layer in `resource`, and `confidence` `low` when it was found only in a dependency's test folder. Dependency findings also have `aliases` and `vex`, see [VEX → On findings](vex.md#on-findings).

An unknown filter value answers `400` and names the allowed ones:

```json
{"error":"kind must be secret, dependency, iac, license, dast, sast, cloud, crypto or all"}
```

## Get a finding

`GET /v1/findings/{id}` returns one finding with its triage: the same object as one item of the list.

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/findings/1289
```

```json
{"id":1289,"asset":"/home/you/code/app","kind":"secret","scanner":"gitleaks","rule_id":"github-pat","title":"GitHub personal access token","file":"config.go","line":12,"severity":"high","status":"ignored","ignored_reason":"false_positive","ignored_note":"test fixture","ignored_at":"2026-11-27T01:44:23.767979+03:00"}
```

(Shortened: the answer has every field of a list item.)

| Answer | Why |
|---|---|
| `400 {"error":"id must be a positive integer"}` | The id is not a whole number from 1 up |
| `404 {"error":"not found"}` | No such finding |

## Ignore or restore a finding

`PATCH /v1/findings/{id}` changes a finding's status and returns the updated finding.

To ignore it, send `status`, a `reason` (`false_positive` or `accepted_risk`) and an optional `note` of up to 500 characters:

```sh
curl -s -X PATCH -H "$auth" -H 'Content-Type: application/json' \
  -d '{"status":"ignored","reason":"false_positive","note":"test fixture"}' \
  http://127.0.0.1:8080/v1/findings/1
```

```json
{"id": 1, "kind": "secret", "rule_id": "github-pat", "status": "ignored", "ignored_reason": "false_positive", "ignored_note": "test fixture", "ignored_at": "2026-11-05T04:45:21.232376Z"}
```

(Shortened: the answer has every field shown above.)

`ignored_reason` is `false_positive` or `accepted_risk` for findings ignored this way, `ignore_file` for findings the repository's `.beriteignore` ignored, and `vex` for findings a [VEX](vex.md) statement ignored. An `ignore_file` finding's `ignored_note` names the pattern and its line, such as `"rules/js/ (line 5)"`; a `vex` finding's has the statement's justification and words, such as `"inline_mitigations_already_exist: argv is parsed from constants only."`. `?status=ignored` lists them all. You can't set `ignore_file` or `vex` yourself, and restoring such a finding lasts only until the next scan; see [Triage](../use/triage.md#ignore-whole-folders-with-beriteignore).

To restore it, send `{"status":"open"}`. It goes back to open, or to fixed if no scan has seen it since it was fixed.

| Answer | Why |
|---|---|
| `400 {"error":"reason must be false_positive or accepted_risk"}` | Ignored without a valid reason |
| `404 {"error":"not found"}` | No such finding |

## AI assist

When [AI assist](../run/configuration.md#ai-assist) is on, a model you run or choose can explain a finding, suggest a fix or give a triage hint. Berite sends one request per action to your OpenAI-compatible endpoint, with secrets masked first. The answer is a suggestion only: it never changes the finding's status or triage.

### Ask

`POST /v1/findings/{id}/ai/{action}`, where `action` is `explain`, `fix` or `triage`, takes no body. The worker asks the model in the background, one request at a time.

```sh
curl -s -X POST -H "$auth" http://127.0.0.1:8080/v1/findings/38/ai/triage
```

```json
{"id":117,"finding_id":38,"action":"triage","status":"pending","model":"gemma4:e4b","scan_id":6,"created_at":"2026-12-13T11:02:50.544094+03:00","finished_at":null,"duration_ms":null,"tokens":null,"output":null,"triage":null,"error":null,"message":null}
```

| Answer | Why |
|---|---|
| `202` + the request | Asked; `status` is `pending` until the model answers. A request already pending for this finding and action is returned as it is |
| `200` + the answer | The latest answer for this action is for the finding as last scanned and the current model. Add `?again=1` to ask again |
| `400 {"error":"id must be a positive integer"}` | The id is not a whole number from 1 up |
| `400 {"error":"again must be 1"}` | `again` has another value |
| `404 {"error":"not found"}` | No such finding, or an action other than the three |
| `409 {"error":"AI assist is off: set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on"}` | AI assist is off |

### Answers

`GET /v1/findings/{id}/ai` returns `{"results":[…]}`: the latest request for each action, in the order `explain`, `fix`, `triage`. It is empty while AI assist is off. Poll it while a request is `pending`.

```json
{
  "id": 117,
  "finding_id": 38,
  "action": "triage",
  "status": "done",
  "model": "gemma4:e4b",
  "scan_id": 6,
  "created_at": "2026-12-13T11:02:50.544094+03:00",
  "finished_at": "2026-12-13T11:03:02.220554+03:00",
  "duration_ms": 11655,
  "tokens": 1251,
  "output": "{\"verdict\":\"true_positive\",\"reason\":\"The 'host' variable is derived from user input and concatenated into a shell command executed with shell=True, creating a clear command injection vulnerability.\"}",
  "triage": {"verdict": "true_positive", "reason": "The 'host' variable is derived from user input and concatenated into a shell command executed with shell=True, creating a clear command injection vulnerability."},
  "error": null,
  "message": null
}
```

| Field | Meaning |
|---|---|
| `status` | `pending`, `done` or `failed` |
| `scan_id` | The finding's `last_seen_scan_id` when it was asked. If the finding's is newer, a later scan may have changed the code |
| `tokens` | Prompt and answer tokens, as the endpoint counts them (characters / 4 when it reports none). A request that failed after it was sent counts its prompt's characters / 4 + 4096; one that never reached the endpoint counts 0. `null` until the request ends |
| `output` | `explain` and `fix`: plain text, which may hold code in fenced blocks. Show it as text, never as HTML. `triage`: the verdict as JSON |
| `triage` | For a done `triage`: `verdict` (`true_positive`, `false_positive` or `unsure`) and `reason` |
| `error`, `message` | For a failed request: a short class and the same in plain words |

| `error` | Means |
|---|---|
| `timeout` | No answer within `BERITE_AI_TIMEOUT` |
| `unreachable` | Berite couldn't connect to the endpoint |
| `endpoint_error` | The endpoint answered with an error, or not as an OpenAI-compatible API |
| `invalid_answer` | The answer didn't follow the format. A triage answer must be the JSON object above; it isn't asked again |
| `cap_reached` | This month's tokens (UTC) reached `BERITE_AI_MONTHLY_TOKENS` |
| `off` | The worker has AI assist off |
| `interrupted` | The worker stopped before the model answered |
| `internal_error` | Berite failed before sending the request; the worker's log says why |

A failed request isn't retried: ask again with `?again=1`.

## Send to OpenProject

When [OpenProject](../run/configuration.md#openproject) is on, a finding can become one work package in an OpenProject project. The api only records the request; the worker creates the work package in the background, so poll the finding's state for the link. See [Send to OpenProject](../use/openproject.md) for what is sent and how to set it up.

### OpenProject and its projects

`GET /v1/openproject` says whether it is on and lists the projects the worker last read: the active projects where Berite's OpenProject user may add work packages, cut to 500.

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/openproject
```

```json
{"enabled":true,"error":null,"host":"openproject.berite.test:8443","message":null,"projects":[{"id":3,"name":"Demo app","identifier":"demo-app"},{"id":4,"name":"Website","identifier":"website"}],"refreshed_at":"2026-12-18T19:08:37.892313Z","token_set":true}
```

While `BERITE_OPENPROJECT_URL` is unset, the answer is `{"enabled":false}` and nothing else.

| Field | Meaning |
|---|---|
| `host` | `BERITE_OPENPROJECT_URL`'s host and port |
| `token_set` | Whether the worker has `BERITE_OPENPROJECT_TOKEN`. `null` until a worker has started with OpenProject on |
| `projects` | `id`, `name` and `identifier` of each project, as OpenProject has them. Names are cut to 100 characters. Show them as text, never as HTML |
| `refreshed_at` | When the worker last read the list successfully |
| `error`, `message` | Why the last refresh failed, with OpenProject's own message when there is one; `projects` then still holds the last good list. The `error` values are those of a [failed send](#a-findings-work-package) |

### Refresh the project list

`POST /v1/openproject/refresh` takes no body and asks the worker to read the list again, which takes about a second. Poll `GET /v1/openproject` until `refreshed_at` or `error` changes.

```json
{"status":"queued"}
```

| Answer | Why |
|---|---|
| `202 {"status":"queued"}` | Asked |
| `409 {"error":"OpenProject is off: set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN"}` | OpenProject is off |

### Send a finding

`POST /v1/findings/{id}/openproject` with the project's `id` from `GET /v1/openproject`:

```sh
curl -s -X POST -H "$auth" -H 'Content-Type: application/json' \
  -d '{"project_id":3}' http://127.0.0.1:8080/v1/findings/3/openproject
```

```json
{"status":"pending","project_id":3,"project_name":"Demo app","work_package_id":null,"url":null,"error":null,"message":null,"requested_at":"2026-12-18T19:08:42.683161Z","sent_at":null,"suggested_project_id":3}
```

A finding is sent once. Before it creates a work package, the worker looks for the one Berite already made for this finding (by its `[Berite <id>]` subject prefix and its author), in any project, so retries never make a second one. When it finds one, the finding links it, and `project_id` and `project_name` say where it is, even if you asked for another project.

| Answer | Why |
|---|---|
| `202` + the state | Queued: a first send, or a failed one sent again |
| `200` + the state | Nothing queued: the finding is already `sent` (the answer has the link) or `pending` |
| `202` + the state, with `?again=1` | A sent finding checked again. If its work package still exists, the link stays and nothing is created; if it was deleted, the worker creates a new one and replaces the link |
| `400 {"error":"project_id must be a project from GET /v1/openproject"}` | The project isn't in the last list. Refresh it first if you have since added Berite's user to the project |
| `400 {"error":"invalid JSON body: want {\"project_id\": N}"}` | The body isn't that JSON |
| `400 {"error":"again must be 1"}` | `again` has another value |
| `404 {"error":"not found"}` | No such finding |
| `409 {"error":"OpenProject is off: set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN"}` | OpenProject is off |
| `415 {"error":"Content-Type must be application/json"}` | The body isn't sent as JSON |

### A finding's work package

`GET /v1/findings/{id}/openproject` returns the state the send above returns. Poll it while `status` is `pending`; the worker gives up on a send after 60 seconds.

```json
{
  "status": "sent",
  "project_id": 3,
  "project_name": "Demo app",
  "work_package_id": 39,
  "url": "https://openproject.berite.test:8443/work_packages/39",
  "error": null,
  "message": null,
  "requested_at": "2026-12-18T19:08:42.683161Z",
  "sent_at": "2026-12-18T19:08:45.748729Z",
  "suggested_project_id": 3
}
```

| Field | Meaning |
|---|---|
| `status` | `none` (never sent), `pending`, `sent` or `failed` |
| `url` | `<BERITE_OPENPROJECT_URL>/work_packages/<work_package_id>`. A failed send may keep the link of an earlier one: use it only when `status` is `sent` |
| `requested_at`, `sent_at` | The last request; when the work package was first linked. A check that keeps the link keeps `sent_at` |
| `suggested_project_id` | The project the last finding of the same repository, image or target went to, while it is still in the list; else `null` |
| `error`, `message` | For a failed send: a class, and OpenProject's own message when there is one |

`400 {"error":"id must be a positive integer"}` and `404 {"error":"not found"}` as above.

| `error` | Means |
|---|---|
| `openproject_off` | The worker has no `BERITE_OPENPROJECT_TOKEN` |
| `openproject_auth` | OpenProject refused the token (401), for example `You did not provide the correct credentials.` |
| `openproject_forbidden` | Berite's user may not add work packages in that project (403), for example `You are not authorized to access this resource.` |
| `openproject_invalid` | OpenProject refused the work package (422), for example for a required custom field |
| `openproject_cert` | OpenProject's certificate isn't trusted: `the OpenProject server's certificate isn't trusted: set BERITE_OPENPROJECT_CA_FILE` |
| `openproject_unreachable` | No connection: DNS, connect, a 20-second timeout, or the egress proxy, for example `GET /work_packages: proxyconnect tcp: … connect: connection refused` when the proxy isn't running |
| `openproject_error` | OpenProject failed (5xx) or answered something else |
| `interrupted` | The worker stopped before the send finished |

A failed send isn't retried: send again with the same `POST`.

## Send to Taiga

When [Taiga](../run/configuration.md#taiga) is on, a finding can become one issue in a Taiga project. It works like [Send to OpenProject](#send-to-openproject), and both may be on: the api only records the request, and the worker creates the issue in the background. See [Send to Taiga](../use/taiga.md) for what is sent and how to set it up.

### Taiga and its projects

`GET /v1/taiga` says whether it is on and lists the projects the worker last read: the projects where Berite's Taiga user may add issues, with Issues turned on and not blocked, cut to 500.

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/taiga
```

```json
{"enabled":true,"error":null,"host":"taiga.berite.test:8443","message":null,"projects":[{"id":5,"name":"Demo app","slug":"demo-app"},{"id":6,"name":"Website","slug":"website"}],"refreshed_at":"2026-12-19T12:13:57.535321Z","token_set":true}
```

While `BERITE_TAIGA_URL` is unset, the answer is `{"enabled":false}` and nothing else.

| Field | Meaning |
|---|---|
| `host` | `BERITE_TAIGA_URL`'s host and port |
| `token_set` | Whether the worker has `BERITE_TAIGA_TOKEN`. `null` until a worker has started with Taiga on |
| `projects` | `id`, `name` and `slug` of each project, as Taiga has them. Names are cut to 100 characters. Show them as text, never as HTML |
| `refreshed_at` | When the worker last read the list successfully |
| `error`, `message` | Why the last refresh failed, with Taiga's own message when there is one, for example `taiga_auth` and `Invalid token`; `projects` then still holds the last good list. The `error` values are those of a [failed send](#a-findings-taiga-issue) |

### Refresh Taiga's project list

`POST /v1/taiga/refresh` takes no body and asks the worker to read the list again. Poll `GET /v1/taiga` until `refreshed_at` or `error` changes.

| Answer | Why |
|---|---|
| `202 {"status":"queued"}` | Asked |
| `409 {"error":"Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN"}` | Taiga is off |

### Send a finding to Taiga

`POST /v1/findings/{id}/taiga` with the project's `id` from `GET /v1/taiga`:

```sh
curl -s -X POST -H "$auth" -H 'Content-Type: application/json' \
  -d '{"project_id":5}' http://127.0.0.1:8080/v1/findings/2/taiga
```

```json
{"status":"pending","project_id":5,"project_name":"Demo app","issue_id":null,"issue_ref":null,"url":null,"error":null,"message":null,"requested_at":"2026-12-19T12:14:14.466983Z","sent_at":null,"suggested_project_id":5}
```

A finding is sent once. Before it creates an issue, the worker looks for the one Berite already made for this finding (by its tag `berite-<id>` and its owner, Berite's user), in any project, so retries never make a second one. When it finds one, the finding links it, and `project_id` and `project_name` say where it is, even if you asked for another project.

| Answer | Why |
|---|---|
| `202` + the state | Queued: a first send, or a failed one sent again |
| `200` + the state | Nothing queued: the finding is already `sent` (the answer has the link) or `pending` |
| `202` + the state, with `?again=1` | A sent finding checked again. If its issue still exists, the link stays and nothing is created; if it was deleted, the worker creates a new one and replaces the link. If Berite's user can no longer see it, the send fails with `taiga_forbidden` and nothing is created |
| `400 {"error":"project_id must be a project from GET /v1/taiga"}` | The project isn't in the last list. Refresh it first if you have since added Berite's user to the project |
| `400 {"error":"invalid JSON body: want {\"project_id\": N}"}` | The body isn't that JSON |
| `400 {"error":"again must be 1"}` | `again` has another value |
| `404 {"error":"not found"}` | No such finding |
| `409 {"error":"Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN"}` | Taiga is off |
| `415 {"error":"Content-Type must be application/json"}` | The body isn't sent as JSON |

### A finding's Taiga issue

`GET /v1/findings/{id}/taiga` returns the state the send above returns. Poll it while `status` is `pending`; the worker gives up on a send after 60 seconds.

```json
{
  "status": "sent",
  "project_id": 5,
  "project_name": "Demo app",
  "issue_id": 28,
  "issue_ref": 2,
  "url": "https://taiga.berite.test:8443/project/demo-app/issue/2",
  "error": null,
  "message": null,
  "requested_at": "2026-12-19T12:14:14.466983Z",
  "sent_at": "2026-12-19T12:14:16.005555Z",
  "suggested_project_id": 5
}
```

| Field | Meaning |
|---|---|
| `status` | `none` (never sent), `pending`, `sent` or `failed` |
| `issue_id`, `issue_ref` | Taiga's id of the issue, and its number in the project, the `#2` Taiga shows |
| `url` | `<BERITE_TAIGA_URL>/project/<slug>/issue/<issue_ref>`. A failed send may keep the link of an earlier one: use it only when `status` is `sent` |
| `requested_at`, `sent_at` | The last request; when the issue was first linked. A check that keeps the link keeps `sent_at` |
| `suggested_project_id` | The project the last finding of the same repository, image or target went to, while it is still in the list; else `null` |
| `error`, `message` | For a failed send: a class, and Taiga's own message when there is one |

`400 {"error":"id must be a positive integer"}` and `404 {"error":"not found"}` as above.

| `error` | Means |
|---|---|
| `taiga_off` | The worker has no `BERITE_TAIGA_TOKEN` |
| `taiga_auth` | Taiga refused the token (401): `Invalid token` |
| `taiga_forbidden` | Berite's user may not add issues in that project (403), for example `You do not have permission to perform this action.`; or Berite's check before it creates refused the project: `the Taiga project has its Issues module turned off`, `Berite's Taiga user may not add issues in this project: give it the Berite role` or `the Taiga project is blocked` |
| `taiga_invalid` | Taiga refused the issue (400); the message is `<field>: <error>` |
| `taiga_cert` | Taiga's certificate isn't trusted: `the Taiga server's certificate isn't trusted: set BERITE_TAIGA_CA_FILE` |
| `taiga_unreachable` | No connection: DNS, connect, a 20-second timeout, or the egress proxy, for example `GET /users/me: proxyconnect tcp: … connect: connection refused` when the proxy isn't running |
| `taiga_error` | Taiga failed (5xx) or answered something else |
| `interrupted` | The worker stopped before the send finished |

A failed send isn't retried: send again with the same `POST`.
