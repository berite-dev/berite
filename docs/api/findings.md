---
revision_date: 2026-12-13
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
