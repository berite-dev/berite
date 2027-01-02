---
revision_date: 2027-01-02
---

# Scans

## Start a scan

`POST /v1/scans` queues a scan and answers `202 Accepted` with its id. The body says what to scan; give exactly one of these:

| Field | Scans | Example |
|---|---|---|
| `path` | A folder under the scan root, relative or absolute | `{"path":"myrepo"}` |
| `include_untracked` | With `path`: also files Git doesn't track (default `false`) | `{"path":"myrepo","include_untracked":true}` |
| `repo_id`, `ref` | A [registered repository](repos.md) at a branch, tag or commit (the full 40-character sha); no `ref` means the default branch | `{"repo_id":1,"ref":"main"}` |
| `image` | An image in the server's Docker, or a line of `BERITE_SCAN_REGISTRY_IMAGES` with the registry's host in front ([images from a registry](#images-from-a-registry)) | `{"image":"alpine:3.20.3"}` |
| `target` | An allow-listed web app | `{"target":"http://app:8080/"}` |
| `cloud` | A cloud account (`aws`, `azure`, `gcp` or `oci`) or the [Kubernetes cluster](../use/kubernetes.md) (`kubernetes`) | `{"cloud":"aws"}` |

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
| `400 {"error":"no such image in this host's Docker (docker pull it first), and no line of BERITE_SCAN_REGISTRY_IMAGES (written harbor.example.com/<line>)"}` | The same, on an install with a registry. For an [image from it](#images-from-a-registry), send the line exactly as it is in the settings, with the registry's host in front |
| `400 {"error":"image must be an image reference (name[:tag][@sha256:…]) or an image ID (sha256:…), or a line of BERITE_SCAN_REGISTRY_IMAGES (written harbor.example.com/<line>)"}` | Not a valid image name, for example a pattern that isn't one of your lines |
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
  "scanner": "gitleaks,betterleaks,syft,grype,osv-scanner,trivy,grant,bandit,gosec,opengrep,govulncheck",
  "type": "scan",
  "sbom": null,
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
      "reason": "not in the SBOM with an exact version (a plain == pin), so it was not matched against the vulnerability data and its earlier findings stay open",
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

`status` is `queued`, `running`, `done` or `failed`. A failed scan has its class in `error`, for example `"vulndb_stale"`; [Troubleshooting](../run/troubleshooting.md) lists them. [Scans](../use/scans.md#what-a-scan-reports) explains the counts and [Coverage gaps](../use/coverage-gaps.md) the gaps. A `secrets` gap also has `scanner`, the secret scanner whose results are missing: `gitleaks` or `betterleaks`.

`ignore_file` is `null` unless the scanned folder or repository has a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore). With one, it counts the patterns applied, the findings they ignored and the lines not applied. This is a scan of Berite itself:

```json
"ignore_file": {"patterns": 3, "ignored": 310, "gaps": 0}
```

A pull request scan reads its target branch's file; if that branch has none, `patterns` is `0`.

`vex` is `null` unless the scanned folder, repository, image or SBOM product has [VEX](../use/vex.md) statements, from its files or uploaded. With them, it counts what VEX did in this scan:

```json
"vex": {"files": 1, "ignored": 2, "affected": 1, "documents": 2, "unmatched": 0, "statements": 6, "versionless": 1, "under_investigation": 1}
```

[VEX → What a scan reports](../use/vex.md#what-a-scan-reports) explains each field. A VEX file Berite couldn't read, and a statement that tried to ignore malware, are coverage gaps with check `vex`.

### Image scans

An image scan's `crypto` field is its crypto inventory, and `findings_by_kind` counts its `crypto` findings:

```json
"findings_by_kind": {"iac": 2, "dast": 0, "sast": 0, "cloud": 0, "crypto": 8, "secret": 1, "license": 0, "dependency": 0},
"crypto": {"keys": 6, "algorithms": 6, "trust_store": 1, "certificates": 4, "private_keys": 4, "trivy_version": "0.76.2"}
```

`crypto` is `null` for other scans, and when the crypto check couldn't run; then a coverage gap with check `crypto` says why. [Crypto findings](../use/crypto.md#with-the-api) explains each field.

### Images from a registry

To scan a line of `BERITE_SCAN_REGISTRY_IMAGES`, send its name: the registry's host, a slash and the line, pattern included. The port is part of the host unless it is 443. [`GET /v1/registry`](meta.md#registry) lists the names.

```console
$ curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"image":"harbor.example.com/tools/api:v2.*"}' http://127.0.0.1:8080/v1/scans
{"id":2,"status":"queued"}
```

The scan's `type` is `registry`, `image` is that name, and `image_digest` is `null`. The `registry` field says which image it was (`null` for every other scan):

```json
"type": "registry",
"image": "harbor.example.com/tools/api:v2.*",
"image_digest": null,
"registry": {
  "tag": "v2.7",
  "size": 3630493,
  "digest": "sha256:7408baa9ed8f0cf7ec72277e088ae518362ec4ce349461e87f0f51e828ce2d1e",
  "platform": "linux/amd64",
  "pushed_at": "2026-12-14T08:30:00Z"
}
```

A field Berite doesn't know is left out:

| Field | Meaning |
|---|---|
| `tag` | The tag that was scanned |
| `digest` | What the tag pointed to: `sha256:…` or `sha512:…` |
| `platform` | The image's platform, for example `linux/amd64` or `linux/arm64/v8` |
| `size` | Size of the download in bytes (the compressed layers) |
| `pushed_at` | When the tag was pushed. Only for a pattern |
| `same_as` | The id of the scan that read this same image. This scan downloaded nothing and [checked only the packages again](../use/registries.md#what-same-image-means) |
| `message` | Why the scan failed. Part of it can come from the registry, so show it as plain text |

A failed one, for a tag that isn't in the registry:

```json
"status": "failed",
"error": "image_missing",
"registry": {
  "message": "not in the registry, or a part of it is missing (HTTP 404): tools/web:stable"
}
```

[When a scan fails](../use/registries.md#when-a-scan-fails) lists the errors. A scan you start is always a full one; only a scheduled rescan can have `same_as`.

### SBOM imports

`type` is `scan` for a scan you started, `import` for a [SARIF import](imports.md#sarif), `sbom` for an [SBOM import](imports.md#sbom), `registry` for an [image from a registry](#images-from-a-registry) and `vm` for the [report of a VM](vms.md), whose `path` is `vm://` and its name. An SBOM import's `path` is `sbom://` and the product, and its `sbom` field says what the file held (`null` for every other scan):

```json
"sbom": {
  "format": "CycloneDX",
  "product": "shop-api",
  "version": "1.6.0",
  "warning": "This SBOM lists 1 component, the last one listed 3. Findings missing from it were marked fixed.",
  "components": 1,
  "spec_version": "1.6",
  "without_purl": 0,
  "previous_components": 3
}
```

| Field | Meaning |
|---|---|
| `format`, `spec_version` | `CycloneDX` 1.4 to 1.7, or `SPDX` 2.2 or 2.3. `CSV` for a table, which has no `spec_version` |
| `product`, `version` | The product, and its version as the SBOM gives it (`""` if none) |
| `components`, `without_purl` | Components Berite kept, and how many of them have no package URL (not counting an `operating-system` component, which names the distribution) |
| `previous_components` | `components` of the product's last SBOM; `null` for its first |
| `warning` | Only when this SBOM lists fewer than half of `previous_components`, or fewer than half the components with a package URL that the last one had: findings it no longer lists were still marked fixed. See [Import an SBOM](../use/sbom-import.md#the-next-version) |

A scheduled rescan of a product is a new `sbom` scan of the stored SBOM, without an upload.

## List scans

`GET /v1/scans` returns `{"scans":[…]}`, newest first, each scan in the shape above. These filters work alone and together:

| Parameter | Values |
|---|---|
| `status` | `queued`, `running`, `done`, `failed` or `canceled` |
| `type` | `scan`, `import`, `sbom`, `registry` or `vm` |
| `newest` | `true`: only the newest finished scan of each target, see [below](#the-newest-scan-of-each-target) |

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/scans?type=sbom' | jq -r '.scans[] | [.id, .path, .status, .sbom.version, .sbom.components] | @tsv'
5	sbom://shop-api	done	1.6.0	1
4	sbom://shop-api	done	1.5.0	3
3	sbom://shop-web	done		2
2	sbom://base-image	done		15
1	sbom://shop-api	done	1.4.0	4
```

It takes `limit` and `before` for paging:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/scans?limit=0'
{"error":"limit must be an integer 1-1000"}
```

### The newest scan of each target

With `newest=true`, the list has one scan for each target: the newest that ended as `done` or `failed`. A target is what the next scan looks at again: a folder, a repository's default branch or another branch, an image name, a web app, an SBOM's product, a cloud account, or the imports of one tool.

With `status=failed` too, you get the scans that failed and haven't worked since:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/scans?status=failed&newest=true' | jq -r '.scans[] | [.id, .path, .error, .finished_at] | @tsv'
21	legacy-erp	repo_too_large	2026-12-29T15:08:07.075554+03:00
```

Some scans are never in this list:

- a failed scan that ended more than 30 days ago: until its target is scanned again, the target is missing here
- canceled scans
- scans of pull and merge requests
- scans of repositories you removed from Berite

The default branch counts as a target of its own when you ask for it by name. So after a failed scan with `"ref":"main"`, a scan without `ref` doesn't replace it: scan `main` again.

`newest` takes only `true`. Anything else answers `400 {"error":"newest must be true"}`.

## Cancel a scan

`POST /v1/scans/{id}/cancel`, with no body, cancels a queued or running scan and answers `202 Accepted` with the scan in the shape above:

- A queued scan ends at once: its `status` and `error` are `canceled`, and the worker never runs it.
- A running scan is still `running` in the answer. The worker stops it at its next progress write, within 15 seconds, and it ends `canceled` with nothing saved.
- Once a scan has started saving its results, it can't be canceled, so a scan is never half saved.

```console
$ curl -s -X POST -H "$auth" http://127.0.0.1:8080/v1/scans/2/cancel | jq -c '{id, status, error, finished_at}'
{"id":2,"status":"canceled","error":"canceled","finished_at":"2026-12-19T12:58:21.28871+03:00"}
```

| Answer | Why |
|---|---|
| `404 {"error":"not found"}` | No scan has that id |
| `409 {"error":"the scan has ended or is saving its results"}` | The scan is `done`, `failed` or `canceled`, or is saving its results |

!!! warning "Not verified yet"
    The answers above were run against an api without a worker; the running scan was set to `running` in the database. A worker stopping a running scan wasn't run for these docs.

## Exports

| Route | Content type | Format |
|---|---|---|
| `GET /v1/scans/{id}/sbom` | `application/vnd.cyclonedx+json` | CycloneDX 1.7; for an SBOM import, Berite's normalised copy in CycloneDX 1.6 |
| `GET /v1/scans/{id}/sbom.csv` | `text/csv; charset=utf-8` | The packages as a table, see [SBOM as a table](../use/exports.md#sbom-as-a-table-csv). It breaks off at a package that needs over 512 KiB for its row |
| `GET /v1/scans/{id}/spdx` | `application/spdx+json` | SPDX 2.3 |
| `GET /v1/scans/{id}/sarif` | `application/sarif+json` | SARIF 2.1.0 |

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom -o sbom.cdx.json
```

An unknown scan, or one without that file, answers `404 {"error":"not found"}`. The CSV is made from the CycloneDX file, so a scan has both or neither. If something goes wrong while it is made, the download breaks off: curl then ends with an error, so check its exit code.

A download can take 10 minutes, then it is cut off.

For a scan's findings as a table, use [`GET /v1/findings.csv?scan={id}`](findings.md#findings-as-a-table-csv).
