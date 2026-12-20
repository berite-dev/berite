---
revision_date: 2026-12-03
---

# VEX

Upload, list and delete the VEX documents of a scanned folder, repository, image or SBOM product. [VEX](../use/vex.md) explains what the statements do, and the repository files Berite reads without an upload.

Every route takes an `asset`: what a scan scanned.

| Asset | As in the scan's | Example |
|---|---|---|
| A folder, relative to the scan root | `path` | `shop` |
| A repository; covers its branches and pull requests | `repo` | `https://github.com/acme/shop` |
| A container image, as you asked for it | `image` | `nginx:1.27` |
| An imported SBOM's product | `path` | `sbom://shop-api` |

An asset that no scan has answers `400`:

```json
{"error":"unknown asset: give the asset of a scan (a scanned path, repo URL, image or sbom://\u003cproduct\u003e)"}
```

## Upload a document

`POST /v1/vex?asset=<asset>` with an OpenVEX or CycloneDX VEX JSON document as the body. The `Content-Type` is `application/json` or `application/openvex+json` for OpenVEX, and `application/vnd.cyclonedx+json` for CycloneDX. Berite tells the formats apart by the content.

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/json' --data-binary @minimist.openvex.json 'http://127.0.0.1:8080/v1/vex?asset=shop'
HTTP/1.1 201 Created
Content-Type: application/json
Location: /v1/vex/1

{"id":1,"statements":1,"matched":1,"ignored":1,"unmatched":0}
```

The document applies at once, to the asset's existing findings, and again on every later scan.

| Field | Meaning |
|---|---|
| `id` | The document's id in Berite, for `DELETE` |
| `statements` | Its statements, one per package |
| `matched` | Findings whose statement now comes from this document |
| `ignored` | Of those, the findings it ignores |
| `unmatched` | Statements that matched no finding, plus packages it names in a way no finding can match, such as a CPE |

A CycloneDX VEX with an `exploitable` and an `in_triage` statement ignores nothing; both findings stay open with the statement:

```console
$ curl -s -H "$auth" -H 'Content-Type: application/vnd.cyclonedx+json' --data-binary @lodash.cdx.json 'http://127.0.0.1:8080/v1/vex?asset=shop'
{"id":2,"statements":2,"matched":2,"ignored":0,"unmatched":0}
```

A document is known by its id: OpenVEX `@id`, CycloneDX `serialNumber`, or the SHA-256 of the body if it has none. Upload a higher `version` of it to replace it. The same or a lower version answers `409`:

```json
{"error":"this asset has the document at version 1 already; upload a higher version to replace it"}
```

| Answer | Why |
|---|---|
| `400 {"error":"invalid VEX: …"}` | Not OpenVEX or CycloneDX VEX; the message says what is wrong. For example `invalid VEX: statements[0].status must be not_affected, affected, fixed or under_investigation`, `invalid VEX: timestamp is not an RFC 3339 timestamp` or `invalid VEX: neither OpenVEX nor CycloneDX: no OpenVEX @context and no bomFormat CycloneDX` |
| `400 {"error":"unknown asset: …"}` | No `asset`, or no scan has it |
| `409` | The asset has this document at the same or a higher version |
| `415 {"error":"Content-Type must be application/json, application/openvex+json or application/vnd.cyclonedx+json"}` | Another `Content-Type` |
| `429 {"error":"another import is running; retry later"}` with `Retry-After: 10` | Another VEX upload or a SARIF or SBOM [import](imports.md) is running. Berite takes one at a time; wait the seconds in `Retry-After` and send it again |

Limits: 5 MiB per document, 100,000 array items in it (each `""` or `{}` costs memory well beyond its 3 bytes; past that the answer is `400 {"error":"invalid VEX: more than 100000 JSON array items"}`), 10,000 statements once each is split into one per package, and 100 aliases per vulnerability. A `vers:` range over 4 KB is counted as unmatched. A justification, statement, action or author over 500 characters is cut there. Each package's statement stores its vulnerability ids, justification, statement, action and version range again, and together they may take at most 8 MiB per document: past that the answer is `400 {"error":"invalid VEX: the statements are over 8 MiB once split per package"}`. The same limits apply to VEX in an imported SBOM (the import is a `400`) and in a repository file (a coverage gap). An upload that, together with the asset's other documents (uploaded and from an imported SBOM), would pass 1,000 documents, 10,000 statements or 8 MiB stored (document ids, authors and version ranges count too) is `400 {"error":"this asset's VEX documents together would be over 1000 documents, 10000 statements or 8 MiB stored: delete or merge documents first"}`. An SBOM import whose embedded VEX would pass them next to the product's uploads is a `400` with the same message after `the SBOM's VEX: `.

## List documents

`GET /v1/vex?asset=<asset>` returns the asset's uploaded and SBOM documents, newest first:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/vex?asset=shop'
```

```json
{
  "documents": [
    {
      "id": 2,
      "source": "upload",
      "scan_id": null,
      "format": "cyclonedx",
      "doc_id": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
      "version": 1,
      "author": "Security team",
      "issued_at": "2026-12-02T11:00:00Z",
      "uploaded_at": "2026-12-02T22:25:21.912315Z",
      "statements": 2,
      "matched": 2
    },
    {
      "id": 1,
      "source": "upload",
      "scan_id": null,
      "format": "openvex",
      "doc_id": "https://vendor.example/vex/42",
      "version": 1,
      "author": "Vendor PSIRT",
      "issued_at": "2026-12-02T10:00:00Z",
      "uploaded_at": "2026-12-02T22:25:21.886624Z",
      "statements": 1,
      "matched": 1
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `source` | `upload`, or `sbom` for the VEX inside an [imported SBOM](imports.md#sbom) |
| `scan_id` | For `sbom`: the import's scan |
| `format` | `openvex` or `cyclonedx` |
| `doc_id`, `version`, `author`, `issued_at` | From the document; `issued_at` is `null` if it has no timestamp |
| `statements`, `matched` | Its statements, and the findings whose statement now comes from it |

The repository's own VEX files are not listed; the scan's [`vex` field](scans.md#get-a-scan) counts them.

## Delete a document

`DELETE /v1/vex/{id}` deletes a document. The findings it ignored open again at once, unless another statement covers them.

```console
$ curl -s -X DELETE -H "$auth" -w '%{http_code}\n' http://127.0.0.1:8080/v1/vex/3
204
```

An unknown id answers `404 {"error":"not found"}`.

## On findings

Every finding has two fields for VEX, from [`GET /v1/findings`](findings.md#list-findings):

```json
{
  "id": 3,
  "rule_id": "CVE-2021-44906",
  "status": "ignored",
  "ignored_reason": "vex",
  "ignored_note": "inline_mitigations_already_exist: argv is parsed from constants only.",
  "aliases": ["CVE-2021-44906", "GHSA-xvch-5gv4-984h"],
  "vex": {
    "action": "",
    "source": "upload",
    "status": "not_affected",
    "statement": "argv is parsed from constants only.",
    "timestamp": "2026-12-02T10:00:00Z",
    "document_id": 1,
    "justification": "inline_mitigations_already_exist"
  }
}
```

(Shortened: the answer has every field of a finding.)

| Field | Meaning |
|---|---|
| `aliases` | The vulnerability's ids from every source. A statement matches any of them |
| `vex` | The statement that applies now, whatever its status; `null` if none |
| `vex.status` | `not_affected`, `fixed`, `affected` or `under_investigation` (CycloneDX states are mapped to these) |
| `vex.justification`, `vex.statement`, `vex.action` | The statement's words. `action` is OpenVEX `action_statement` or CycloneDX `response` |
| `vex.source` | `upload`, `sbom`, or the repository file's path, such as `.openvex.json` |
| `vex.document_id` | The document's `id` for `upload` and `sbom`; `null` for a repository file |

A malware finding keeps its `vex` but stays open: VEX never ignores malware (a `MAL-` id, a title that says malware, malicious code, a malicious package or a malicious version, or a `MAL-` finding on the same package).
