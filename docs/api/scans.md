---
revision_date: 2026-11-16
---

# Scans

## Start a scan

`POST /v1/scans` queues a scan and answers `202 Accepted` with its id. The body says what to scan; give exactly one of these:

| Field | Scans | Example |
|---|---|---|
| `path` | A folder under the scan root, relative or absolute | `{"path":"myrepo"}` |
| `include_untracked` | With `path`: also files Git doesn't track (default `false`) | `{"path":"myrepo","include_untracked":true}` |
| `repo_id`, `ref` | A [registered repository](repos.md) at a branch, tag or commit; no `ref` means the default branch | `{"repo_id":1,"ref":"main"}` |
| `image` | An image in the server's Docker | `{"image":"alpine:3.20.3"}` |
| `target` | An allow-listed web app | `{"target":"http://app:8080/"}` |
| `cloud` | A cloud account: `aws` (`azure` and `gcp` are coming soon) | `{"cloud":"aws"}` |

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/json' -d '{"path":"demo"}' http://127.0.0.1:8080/v1/scans
HTTP/1.1 202 Accepted
Content-Type: application/json
Location: /v1/scans/9

{"id":9,"status":"queued"}
```

Errors you'll meet:

| Answer | Why |
|---|---|
| `400 {"error":"path does not exist"}` | No such folder under the scan root |
| `400 {"error":"DAST disabled"}` | `BERITE_DAST_TARGETS` is empty |
| `400 {"error":"no such image in this host's Docker; Berite scans local images only (docker pull it first)"}` | Pull or build the image first |
| `400 {"error":"cloud scanning not configured: set BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY for the worker"}` | See [Cloud accounts](../use/cloud-accounts.md) |
| `429` with `Retry-After` | A cloud scan of that provider finished less than `BERITE_CLOUD_MIN_INTERVAL` ago |

## Get a scan

`GET /v1/scans/{id}`:

```json
{
  "id": 1,
  "path": "demo",
  "target": null,
  "repo": null,
  "repo_id": null,
  "ref": null,
  "commit": null,
  "pr": null,
  "image": null,
  "image_digest": null,
  "cloud": null,
  "cloud_accounts": null,
  "cloud_results": null,
  "scanner": "gitleaks,syft,grype,osv-scanner,trivy,grant,bandit,gosec,opengrep,govulncheck",
  "type": "scan",
  "include_untracked": false,
  "status": "done",
  "error": null,
  "findings": 10,
  "findings_by_kind": {"iac": 3, "dast": 0, "sast": 1, "cloud": 0, "secret": 1, "license": 0, "dependency": 5},
  "new_findings": 10,
  "fixed_findings": 0,
  "reopened_findings": 0,
  "raw_findings": 20,
  "dup_ratio": 2,
  "unchecked_dependencies": 1,
  "coverage_gaps": [
    {
      "fix": "pin",
      "file": "requirements.txt",
      "check": "vulnerabilities",
      "count": 1,
      "reason": "not in the SBOM with an exact version (a plain == pin), so it was not matched against the vulnerability data",
      "examples": ["flask"],
      "ecosystem": "PyPI"
    }
  ],
  "sast_not_reported": {"count": 2, "by_tool": {"gosec": 0, "bandit": 2, "opengrep": 0}, "min_severity": "medium"},
  "ignore_file": null,
  "created_at": "2026-11-05T04:44:06.410183Z",
  "started_at": "2026-11-05T04:44:06.419322Z",
  "finished_at": "2026-11-05T04:44:35.109301Z",
  "next_rescan_at": null
}
```

`status` is `queued`, `running`, `done` or `failed`. A failed scan has its class in `error`, for example `"vulndb_stale"`; [Troubleshooting](../run/troubleshooting.md) lists them. [Scans](../use/scans.md#what-a-scan-reports) explains the counts and [Coverage gaps](../use/coverage-gaps.md) the gaps.

`ignore_file` is `null` unless the scanned folder or repository has a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore). With one, it counts the patterns applied, the findings they ignored and the lines not applied. This is a scan of Berite itself:

```json
"ignore_file": {"patterns": 3, "ignored": 310, "gaps": 0}
```

A pull request scan reads its target branch's file; if that branch has none, `patterns` is `0`.

## List scans

`GET /v1/scans` returns `{"scans":[…]}`, newest first, each scan in the shape above. It takes `limit` and `before`:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/scans?limit=0'
{"error":"limit must be an integer 1-1000"}
```

## Exports

| Route | Content type | Format |
|---|---|---|
| `GET /v1/scans/{id}/sbom` | `application/vnd.cyclonedx+json` | CycloneDX 1.7 |
| `GET /v1/scans/{id}/spdx` | `application/spdx+json` | SPDX 2.3 |
| `GET /v1/scans/{id}/sarif` | `application/sarif+json` | SARIF 2.1.0 |

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom -o sbom.cdx.json
```

An unknown scan, or one without that file, answers `404 {"error":"not found"}`.
