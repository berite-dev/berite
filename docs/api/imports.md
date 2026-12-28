---
revision_date: 2026-12-28
---

# Imports

`POST /v1/imports` takes a file another tool made and runs Berite's checks on it. The body's `Content-Type` says what the file is:

| `Content-Type` | File | Becomes |
|---|---|---|
| `application/sarif+json` or `application/json` | SARIF 2.1.0 from any tool, such as CodeQL or Semgrep | `sast` findings, in a scan of type `import` |
| `application/vnd.cyclonedx+json` | CycloneDX JSON 1.4 to 1.7 | `dependency` and `license` findings, in a scan of type `sbom` |
| `application/spdx+json` | SPDX JSON 2.2 or 2.3 | The same as CycloneDX |
| `text/csv` | A [table of components](../use/sbom-import.md#import-a-table-csv) | The same as CycloneDX |

Any other type answers `415`:

```console
$ curl -s -H "$auth" -H 'Content-Type: text/plain' --data-binary @bom.xml http://127.0.0.1:8080/v1/imports
{"error":"Content-Type must be application/sarif+json, application/json, application/vnd.cyclonedx+json, application/spdx+json or text/csv"}
```

Berite takes one upload at a time, imports and [VEX uploads](vex.md) together. Another one during an upload answers `429` with `Retry-After`.

An older file never replaces a newer one. When an import fails and waits for its retry, and a newer import of the same product, or from the same tool into the same place, finishes first, the older import ends `canceled` and changes nothing more. A SARIF file with results from several tools ends this way when the newer import shares one of them; to get the other tools' results, import them again.

## SARIF

The file's results become `sast` findings. The import answers `202 Accepted` with its scan id and the number of results, then runs as a scan of type `import`.

Say where the results belong with query parameters:

| Parameter | Meaning |
|---|---|
| `path` | A folder under the scan root |
| `repo_id` | A [registered repository](repos.md); its default branch unless you add `ref` |
| `ref` | With `repo_id`: a branch name, a commit or `HEAD` |

```console
$ curl -s -H "$auth" -H 'Content-Type: application/sarif+json' --data-binary @results.sarif 'http://127.0.0.1:8080/v1/imports?path=demo'
{"id":10,"results":1,"status":"queued"}
```

The scan's `scanner` is the tool's name from the file. A later import from the same tool into the same place marks the results it no longer has as fixed; other tools' findings aren't touched. Locations outside the folder are dropped, and Berite never reads a file the SARIF names.

| Answer | Why |
|---|---|
| `400` | Invalid SARIF; the message says what is wrong |
| `400 {"error":"name is for SBOM imports; a SARIF import takes path or repo_id (+ ref)"}` | `name` is for SBOMs only |
| `408` | The upload took over 60 seconds |
| `413` | The file is over 20 MiB |

## SBOM

An SBOM import checks the components of a product; [Import an SBOM](../use/sbom-import.md) explains how. It takes one optional parameter:

| Parameter | Meaning |
|---|---|
| `name` | The product, 1 to 200 characters, without its version. Without `name`, the product is the one the SBOM names: `metadata.component.name` in CycloneDX, the package the document describes in SPDX. That works only for a product with no SBOM import yet; see the `400` below. A CSV names no product, so it always needs `name` |

```console
$ curl -s -H "$auth" -H 'Content-Type: application/vnd.cyclonedx+json' --data-binary @shop-api-1.5.0.cdx.json 'http://127.0.0.1:8080/v1/imports?name=shop-api'
{"components":3,"id":4,"product":"shop-api","status":"queued","without_purl":1}
```

It answers `202 Accepted`, with the scan's URL in `Location`. `product` is the product the import belongs to. `components` counts the components Berite kept: duplicates, file entries and the product itself are left out. `without_purl` counts those without a package URL, which can't be matched against vulnerability data.

For a CSV, the answer also has `ignored_columns`: the names of the columns Berite doesn't know and didn't use, `[]` if there are none.

```console
$ curl -s -H "$auth" -H 'Content-Type: text/csv' --data-binary @shop-api.csv 'http://127.0.0.1:8080/v1/imports?name=shop-api'
{"components":6,"id":1,"ignored_columns":["supplier"],"product":"shop-api","status":"queued","without_purl":1}
```

The scan's `path` is `sbom://` followed by the product, and its [`sbom` field](scans.md#sbom-imports) says what the file held. A later SBOM with the same product marks the findings it no longer lists as fixed, on that product only.

A CycloneDX SBOM can carry VEX: `vulnerabilities[]` entries with an `analysis`. Berite stores them as one document of the product (`source` `sbom` in [`GET /v1/vex`](vex.md#list-documents)) and applies them; the product's next SBOM replaces them. See [VEX](../use/vex.md#inside-an-imported-sbom).

| Answer | Why |
|---|---|
| `400 {"error":"invalid SBOM: …"}` | Not a valid file of that format. For example `invalid SBOM: specVersion must be 1.4, 1.5, 1.6 or 1.7`, or, for a CycloneDX file sent as `application/spdx+json`, `invalid SBOM: spdxVersion must be SPDX-2.2 or SPDX-2.3` |
| `400 {"error":"invalid SBOM: row 3: …"}` | A CSV row is wrong. Rows are counted as a spreadsheet does, with the header row as row 1. For example `invalid SBOM: row 3: name is required` or `invalid SBOM: row 3: purl is not a valid package URL`. Two columns of the same name, or no `name` column, are errors of the header row |
| `400 {"error":"invalid SBOM: row 3 is not UTF-8 text: save the file as UTF-8 (in Excel: \"CSV UTF-8 (Comma delimited)\")"}` | The CSV has another encoding. A UTF-16 file gets the same message with `the file` instead of the row |
| `400 {"error":"invalid SBOM: the table has no components"}` | The CSV has a header row, but only empty rows or files under it. As the product's next SBOM it would mark all its findings fixed |
| `400 {"error":"invalid VEX: …"}` | The SBOM's `vulnerabilities[]` are not valid VEX, for example `invalid VEX: vulnerabilities[0].analysis.state must be one of not_affected, false_positive, resolved, resolved_with_pedigree, exploitable, in_triage`. Nothing is stored |
| `400 {"error":"give ?name=: this SBOM names no product"}` | Add `name`. A CSV always needs it |
| `400 {"error":"this SBOM names an existing product, shop-api; pass ?name=shop-api to add a version of it"}` | No `name`, and the product the SBOM names has an SBOM import already. Add `name` to add the file as that product's next version. Without this check, anyone's SBOM could mark a product's findings fixed by naming it |
| `400 {"error":"give ?name=: the SBOM's product name is not usable (1-200 characters, no control characters, no leading /)"}` | The SBOM names a path, such as `/src`. Add `name` |
| `400 {"error":"name must be 1-200 characters without control characters, leading or trailing spaces or a leading /"}` | Fix `name` |
| `400 {"error":"an SBOM import takes name, not path, repo_id or ref"}` | `path`, `repo_id` and `ref` are for SARIF only |
| `408` | The upload took over 120 seconds |
| `413 {"error":"SBOM body over 50 MiB"}` | The file is over 50 MiB |
| `415 {"error":"CycloneDX XML is not supported; export CycloneDX JSON"}` | SPDX tag-value (`text/spdx`) and SPDX 3 (`application/ld+json`) get their own message |

Limits inside the file: 100,000 components, nesting 64 levels deep, 512 characters for a group, name, version or license id (each id of an SPDX expression such as `MIT AND ISC` on its own), 2 KiB for a package URL or CPE, and 32 licenses per component. In the whole file: 8 MiB of groups, names and versions, 4 MiB of license text and 100,000 license ids (an expression counts each of its ids), so the worker can hold the license report. A package URL must start with `pkg:` and its type, and can't have `.` or `..` segments, an encoded `/` in a segment or control characters; a CPE starts with `cpe:2.3:` or `cpe:/`. The product's own entry is left out, so its package URL isn't checked: an image's often has an encoded `/`. A file over any limit answers `400` and nothing is stored.

A CSV has the same limits, and one of its own: a row can have at most 128 KiB. A component at every other limit takes about 80 KiB.

## Behind a reverse proxy

Let it pass 50 MiB bodies on `/v1/imports`, or 20 MiB if you import only SARIF. nginx allows 1 MiB by default: set `client_max_body_size 50m`.
