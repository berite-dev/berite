---
revision_date: 2027-01-02
---

# Findings

## List findings

`GET /v1/findings` returns `{"findings":[…]}`, newest first. With no filter it returns every status.

| Parameter | Values |
|---|---|
| `status` | `open`, `fixed`, `ignored` or `all` |
| `kind` | `secret`, `dependency`, `iac`, `license`, `dast`, `sast`, `cloud`, `crypto` or `all` |
| `reachable` | `true`, `false` or `unknown` (Go reachability; every non-Go finding is `unknown`) |
| `kev` | `true`: only findings whose vulnerability is known to be exploited |
| `scan` | A scan id: only the findings that scan saw last (their `last_seen_scan_id`), not those a later scan of the same asset saw again. An unknown id gives an empty list; anything but a whole number from 1 up is `400 {"error":"scan must be a positive integer"}` |
| `like` | A finding's id: only the findings of the same problem, see [Places of a problem](#places-of-a-problem) |
| `asset` | The exact `asset` of a finding. Write a `#` in it as `%23`, see [Copies in pull requests](#copies-in-pull-requests) |
| `account` | The exact `account` of a cloud finding. Every AWS account has the asset `aws`, so this is how you pick one |
| `via` | `mcp`: only what an agent ignored or restored over [MCP](../use/mcp.md). `vex`: only what a [VEX](vex.md) statement ignored |
| `sort` | `risk`: highest risk first, findings without a risk score last |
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

Every finding has the same fields; the ones that don't apply to its kind are `null` or empty. `url`, `method`, `parameter` and `evidence` are for web app findings; `account`, `region`, `service` and `compliance` for cloud findings; `snippet`, `cwe` and `confidence` for code findings, and for IaC findings Opengrep reported (an IaC finding only Opengrep reported has no `resource` or `resolution`). A [crypto finding](../use/crypto.md#with-the-api) has what was found in `description`, the image layer in `resource`, and `confidence` `low` when it was found only in a dependency's test folder. Dependency findings also have `aliases` and `vex`, see [VEX → On findings](vex.md#on-findings), and `cwe` `["CWE-506"]` when the advisory says the package holds malicious code.

The title of a dependency finding has at most 120 characters. When the advisory only has a longer text, the title is its first sentence or first words, and `description` has all of it.

A scan cuts very long texts when it saves them, and a cut text ends with `…`: `title`, `description` and `resolution` at 32,768 characters, rule ids at 200, and names, paths and licenses at 8,192. A list, such as `fixed_in`, keeps its first values up to 1 MiB.

An unknown filter value answers `400` and names the allowed ones:

```json
{"error":"kind must be secret, dependency, iac, license, dast, sast, cloud, crypto or all"}
```

A `like`, `asset` or `account` that no finding has gives an empty list. These values answer `400`:

| Answer | Why |
|---|---|
| `400 {"error":"like must be a positive integer"}` | `like` is not a whole number from 1 up |
| `400 {"error":"asset and account must be UTF-8 text without NUL"}` | `asset` or `account` has bytes that are not text |
| `400 {"error":"via must be mcp or vex"}` | `via` has another value |

The MCP tool `list_findings` doesn't take `like`, `asset`, `account` or `via`.

## Findings as a table (CSV)

`GET /v1/findings.csv` gives the same findings as [List findings](#list-findings), in the same order, as a CSV file with one row per finding.

It takes every parameter of List findings except `limit` and `before`: the file is always the whole result. It has one more:

| Parameter | Values |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low` or `info`: only findings of this severity. [List problems](#list-problems) has a filter of the same name, but that one goes by the highest severity of a whole problem. Here each finding counts by its own, so a medium place of a high problem is under `medium` |

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings.csv?scan=1&status=open&severity=critical' -o findings.csv
$ head -n 2 findings.csv
id,severity,status,kind,title,rule_id,aliases,asset,file,line,purl,fixed_in,confidence,reachable,risk,kev,epss,cwe,first_seen,last_seen,fixed_at,ignored_reason,ignored_note,scanners,url
136,critical,open,dependency,Django vulnerable to privilege abuse in GenericInlineModelAdmin,CVE-2026-4277,BIT-django-2026-4277 | CVE-2026-4277 | GHSA-pwjp-ccjc-ghwg | PYSEC-2026-52,sbom://shop-api,.,,pkg:pypi/django@4.2.1,4.2.30 | 5.2.13 | 6.0.4,,,0.13515000000000002,false,0.0051,,2026-12-28T16:15:45.365286Z,2026-12-28T16:15:45.365286Z,,,,grype | osv-scanner,http://127.0.0.1:8080/app/#/findings?f=136&status=all
```

| Columns | Meaning |
|---|---|
| `id`, `severity`, `status`, `kind`, `title`, `rule_id`, `asset`, `file`, `line`, `purl`, `confidence`, `reachable`, `risk`, `kev`, `epss`, `first_seen`, `last_seen`, `fixed_at`, `ignored_reason`, `ignored_note` | The fields of the same name in List findings. `null` is an empty cell |
| `aliases`, `fixed_in`, `cwe` | The same, with ` | ` between several values |
| `scanners` | The scanners in `sources`, with ` | ` between them |
| `url` | The finding's page in Berite, empty without `BERITE_PUBLIC_URL`. This is not the `url` of List findings, which is the address a web app finding was seen at |

**Never in the file:** `snippet`, `evidence`, `description` and `resolution`, and AI answers. They can hold your source code, and they make a table hard to read.

Berite puts a `'` in front of a cell that a spreadsheet could run as a formula, see [Open a CSV export in a spreadsheet](../use/exports.md#open-a-csv-export-in-a-spreadsheet).

**While the file is made**, scans go on and people triage. Berite reads the findings in small steps, and each finding is in the file as it was when its step was read. One that no longer matches the filters by then, or is new since the start, isn't in it. No finding is there twice. Only with `sort=risk`, one whose risk changes meanwhile can be missing or there twice, and a new one can be in it.

**If something goes wrong**, the download breaks off instead of ending early, so check that it finished: curl's exit code is then not 0. The same happens after 10 minutes.

| Answer | Why |
|---|---|
| `400 {"error":"unknown parameter \"limit\""}` | `limit`, `before`, or a parameter that doesn't exist |
| `400 {"error":"severity must be critical, high, medium, low or info"}` | `severity` has another value |

Every other filter has the errors of List findings. There is no import for this file: findings of other tools come in as [SARIF](imports.md#sarif).

## List problems

`GET /v1/findings/groups` returns one row per problem instead of one per finding. A **problem** is a group of findings that one piece of work closes, such as all vulnerabilities of one package, or one code rule in every file that breaks it. A **place** is one finding in that group.

For example, two folders use `requests` 2.19.0, which has five known vulnerabilities. That is one problem, `requests`, with ten places. One upgrade in each folder closes all ten.

Each secret is a problem of its own, because you have to replace each one.

The call takes every filter of [List findings](#list-findings). The filters choose places, and a row counts only the places that match. Without `status`, places with any status count. It has one filter more, and `limit` works differently:

| Parameter | Values |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low` or `info`: only problems whose highest severity is this one |
| `limit` | How many problems to return, 1 to 1000, default 100. There are no pages, and `before` changes nothing: raise `limit` or add a filter to see the rest |

The highest severity comes first, then known exploited problems, then the newest place. With `sort=risk`, the highest risk comes first.

```sh
curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings/groups?status=open&kind=dependency'
```

```json
{
  "total": {"groups": 1, "places": 10, "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0},
  "pr_copies": 0,
  "assets": [
    {"asset": "/home/you/code/billing", "account": null, "places": 6, "mcp_ignored": 0},
    {"asset": "/home/you/code/shop", "account": null, "places": 6, "mcp_ignored": 0},
    {"asset": "https://github.com/acme/shop#pr/7", "account": null, "places": 3, "mcp_ignored": 0},
    {"asset": "https://github.com/acme/shop", "account": null, "places": 2, "mcp_ignored": 0}
  ],
  "groups": [
    {
      "id": 1,
      "kind": "dependency",
      "title": "requests",
      "severity": "high",
      "places": 10,
      "assets": 2,
      "rules": 5,
      "fixable": 5,
      "open": 10,
      "ignored": 0,
      "fixed": 0,
      "newest": "2026-12-25T20:41:48.008362Z",
      "kev": false,
      "epss": 0.06925,
      "risk": 5.1937500000000005,
      "reachable": 0,
      "not_reachable": 0,
      "fixed_in": [],
      "place": {
        "id": 1,
        "asset": "/home/you/code/shop",
        "account": null,
        "rule_id": "CVE-2018-18074",
        "file": "requirements.txt",
        "line": null,
        "purl": "pkg:pypi/requests@2.19.0",
        "license": null,
        "url": null,
        "method": null,
        "resource": null
      }
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `total` | The number of problems (`groups`), their places, and the problems by severity. `severity` and `limit` don't change it |
| `pr_copies` | How many findings were left out as [copies in pull requests](#copies-in-pull-requests) |
| `assets` | The assets with findings of that `status`, for a filter menu. No other filter changes this list. `places` counts all those findings, copies in pull requests too, and `mcp_ignored` counts the ones an agent ignored. An asset with ignored findings is always listed, so its `places` can be 0 |

Each row in `groups`:

| Field | Meaning |
|---|---|
| `id` | The oldest finding of the problem that matches the filters, whatever its status. A problem has no id of its own, so other filters can give another `id` |
| `title` | The package's name for a dependency, else the title of the finding in `place`. At most 300 characters |
| `severity`, `epss`, `risk` | The highest of its places. `epss` and `risk` are `null` if no place has one |
| `kev` | `true` if any place is known to be exploited, `null` if no place is rated |
| `places`, `assets` | The number of places, and the number of assets they are in. A pull request counts as its repository |
| `rules`, `fixable` | The number of different `rule_id`s (for a dependency, its vulnerabilities), and how many of them have a version that fixes them |
| `open`, `ignored`, `fixed` | Its places by status, whatever `status` you ask for |
| `newest` | When Berite first saw the newest place |
| `reachable`, `not_reachable` | The number of places that Go reachability found reachable, and not reachable. The other places have no result |
| `fixed_in` | The versions that fix it, if they are the same for every place, else empty |
| `place` | Its oldest place that matches, with the fields that say where it is. Texts from the scan are cut at 500 characters; `GET /v1/findings/{id}` has them as stored |

| Answer | Why |
|---|---|
| `400 {"error":"severity must be critical, high, medium, low or info"}` | `severity` has another value |
| `400 {"error":"limit must be an integer 1-1000"}` | `limit` is too low or too high |
| `503 {"error":"the list took too long: filter by asset or kind"}` | The list wasn't ready after 25 seconds. Berite makes one of these lists at a time, and the next ones wait |

### Places of a problem

`GET /v1/findings?like=<id>` lists the places of the problem that a finding belongs to. The id of any of its places works. Send the same filters as for the problems, without `severity`, and you get the places that the row counted.

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings?like=1&status=open&limit=2' | jq -c '.findings[] | {id, asset, rule_id, status}'
{"id":23,"asset":"/home/you/code/billing","rule_id":"CVE-2026-25645","status":"open"}
{"id":21,"asset":"/home/you/code/billing","rule_id":"CVE-2024-35195","status":"open"}
```

### Copies in pull requests

An open pull or merge request repeats the findings of its repository. While the repository has the same finding open or ignored, the one in the pull request is a copy, not a place. Berite leaves copies out of the problems and out of `like`, and `pr_copies` says how many.

A finding that only the pull request has is a place. So is one that the repository has already fixed.

Here, pull request 7 repeats two findings of its repository and adds one. The problem has three places, and two copies are left out:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings/groups?status=open&like=27' | jq -c '{places: .total.places, pr_copies}'
{"places":3,"pr_copies":2}
```

To see the copies, ask for the pull request by its asset, `<repository>#pr/<number>`. Then all its findings count, and `pr_copies` is 0:

```console
$ curl -s -G -H "$auth" -d status=open --data-urlencode 'asset=https://github.com/acme/shop#pr/7' http://127.0.0.1:8080/v1/findings | jq -c '.findings[] | {id, asset, file}'
{"id":31,"asset":"https://github.com/acme/shop#pr/7","file":"src/coupon.js"}
{"id":30,"asset":"https://github.com/acme/shop#pr/7","file":"src/search.js"}
{"id":29,"asset":"https://github.com/acme/shop#pr/7","file":"src/cart.js"}
```

`--data-urlencode` writes the `#` as `%23`. With a plain `#`, curl drops the rest of the URL, and you get the repository's findings without an error.

`GET /v1/findings` without `like` lists copies like any other finding.

## Count open problems

`GET /v1/findings/counts` returns the number of open [problems](#list-problems), in total and by kind. It takes no parameters.

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/findings/counts
{"open":5,"kinds":{"dependency":2,"sast":2,"secret":1}}
```

`open` is the `total.groups` you get from `GET /v1/findings/groups?status=open`, and each number in `kinds` is the one you get with `&kind=<kind>` added. So a problem in several repositories counts once, and [copies in pull requests](#copies-in-pull-requests) don't count. A kind without an open problem is left out.

| Answer | Why |
|---|---|
| `400 {"error":"unknown parameter \"kind\""}` | The request has a parameter |
| `503 {"error":"counting took too long"}` | The numbers weren't ready after 5 seconds. Berite works on one of these requests at a time, and the next ones wait. They never wait for the list of problems, and the list never waits for them |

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

## Ignore or restore several findings

`PATCH /v1/findings` makes the same change to up to 1,000 findings. Send their `ids` with the `status`, `reason` and `note` you would send for one. This ignores one vulnerability in two folders:

```sh
curl -s -X PATCH -H "$auth" -H 'Content-Type: application/json' \
  -d '{"ids":[1,15],"status":"ignored","reason":"accepted_risk","note":"upgrade planned for January"}' \
  http://127.0.0.1:8080/v1/findings
```

```json
{"changed":2}
```

`changed` is the number of findings that changed. It can be lower than the number of ids, because the call leaves some findings as they are:

| `status` | Changes | Leaves alone |
|---|---|---|
| `ignored` | Open findings | Fixed findings, and ignored ones: they keep their reason and note |
| `open` | Findings that a person or an agent ignored. They go back to open, or to fixed as [above](#ignore-or-restore-a-finding) | Open and fixed findings, and those that `.beriteignore` or a [VEX](vex.md) statement ignored |

An unknown id is skipped, and an id you send twice counts once in `changed`. To change the reason or note of an ignored finding, use the call for one finding.

**A place found later starts open.** The call takes ids, never a problem. To ignore a whole problem, get its open places with [`like`](#places-of-a-problem) and send their ids. If a later scan finds the problem in a new place, that place is open and the problem is back in the list. Here, three places were ignored before a scan found a fourth:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings/groups?status=open&like=11' | jq -c '.groups[] | {id, places, open, ignored}'
{"id":11,"places":1,"open":1,"ignored":3}
```

The call is all or nothing. After any of these errors, no finding has changed:

| Answer | Why |
|---|---|
| `400 {"error":"ids must be a list of 1 to 1000 positive integers"}` | No ids, more than 1,000, or one that is not a whole number from 1 up. An id you send twice counts twice here |
| `400 {"error":"status must be ignored or open"}` | `status` is missing or has another value |
| `400 {"error":"reason must be false_positive or accepted_risk"}` | Ignored without a valid reason |
| `400 {"error":"reason and note apply only when ignoring"}` | A `reason` or `note` with `"status":"open"` |
| `400 {"error":"note must be at most 500 characters"}` | The note is too long |
| `400 {"error":"note must not contain NUL"}` | The note has a NUL character (`\u0000`) |
| `400 {"error":"the body must be at most 64 KiB"}` | The body is too big. 1,000 ids with the longest note fit |
| `400 {"error":"invalid JSON body"}` | The body isn't that JSON |
| `409 {"error":"a scan is saving some of these findings and nothing was changed: try again"}` | A scan was still saving these findings after half a second. Send the request again; after a big scan it can take a minute until it works |
| `415 {"error":"Content-Type must be application/json"}` | The body isn't sent as JSON |

## AI assist

When [AI assist](../run/configuration.md#ai-assist) is on, a model you run or choose can explain a finding, suggest a fix or give a triage hint. Berite sends one request per action to your endpoint, with secrets masked first. The answer is a suggestion only: it never changes the finding's status or triage.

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
| `endpoint_error` | The endpoint answered with an error, or not as the API in `BERITE_AI_API` |
| `refused` | The model declined to answer about this finding. Only the Claude API reports this |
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
{"enabled":true,"error":null,"host":"openproject.berite.test:8443","last_send":{"status":"sent","error":null,"at":"2026-12-18T19:12:04.118207Z"},"message":null,"projects":[{"id":3,"name":"Demo app","identifier":"demo-app"},{"id":4,"name":"Website","identifier":"website"}],"refreshed_at":"2026-12-18T19:08:37.892313Z","token_set":true}
```

While `BERITE_OPENPROJECT_URL` is unset, the answer is `{"enabled":false}` and nothing else.

| Field | Meaning |
|---|---|
| `host` | `BERITE_OPENPROJECT_URL`'s host and port |
| `token_set` | Whether the worker has `BERITE_OPENPROJECT_TOKEN`. `null` until a worker has started with OpenProject on |
| `projects` | `id`, `name` and `identifier` of each project, as OpenProject has them. Names are cut to 100 characters. Show them as text, never as HTML |
| `refreshed_at` | When the worker last read the list successfully |
| `error`, `message` | Why the last refresh failed, with OpenProject's own message when there is one; `projects` then still holds the last good list. The `error` values are those of a [failed send](#a-findings-work-package) |
| `last_send` | The newest finding sent there that has ended: `status` (`sent` or `failed`), `error` (one of a [failed send](#a-findings-work-package), or `null`) and `at`, when it was asked for. `null` before the first one |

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
{"enabled":true,"error":null,"host":"taiga.berite.test:8443","last_send":{"status":"failed","error":"taiga_auth","at":"2026-12-19T12:20:41.309518Z"},"message":null,"projects":[{"id":5,"name":"Demo app","slug":"demo-app"},{"id":6,"name":"Website","slug":"website"}],"refreshed_at":"2026-12-19T12:13:57.535321Z","token_set":true}
```

While `BERITE_TAIGA_URL` is unset, the answer is `{"enabled":false}` and nothing else.

| Field | Meaning |
|---|---|
| `host` | `BERITE_TAIGA_URL`'s host and port |
| `token_set` | Whether the worker has `BERITE_TAIGA_TOKEN`. `null` until a worker has started with Taiga on |
| `projects` | `id`, `name` and `slug` of each project, as Taiga has them. Names are cut to 100 characters. Show them as text, never as HTML |
| `refreshed_at` | When the worker last read the list successfully |
| `error`, `message` | Why the last refresh failed, with Taiga's own message when there is one, for example `taiga_auth` and `Invalid token`; `projects` then still holds the last good list. The `error` values are those of a [failed send](#a-findings-taiga-issue) |
| `last_send` | The newest finding sent there that has ended: `status` (`sent` or `failed`), `error` (one of a [failed send](#a-findings-taiga-issue), or `null`) and `at`, when it was asked for. `null` before the first one |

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
