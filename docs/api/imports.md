---
revision_date: 2026-11-05
---

# Imports

`POST /v1/imports` takes a SARIF 2.1.0 file from any tool, such as CodeQL or Semgrep, and stores its results as `sast` findings. It answers `202 Accepted` with the import's scan id and the number of results; the import then runs as a scan of type `import`.

Say where the results belong with query parameters:

| Parameter | Meaning |
|---|---|
| `path` | A folder under the scan root |
| `repo_id` | A [registered repository](repos.md); its default branch unless you add `ref` |
| `ref` | With `repo_id`: a branch name, a commit or `HEAD` |

Send the file as the body, with `Content-Type: application/sarif+json` or `application/json`:

```console
$ curl -s -H "$auth" -H 'Content-Type: application/sarif+json' --data-binary @results.sarif 'http://127.0.0.1:8080/v1/imports?path=demo'
{"id":10,"results":1,"status":"queued"}
```

The scan's `scanner` is the tool's name from the file. A later import from the same tool into the same place marks the results it no longer has as fixed; other tools' findings aren't touched. Locations outside the folder are dropped, and Berite never reads a file the SARIF names.

| Answer | Why |
|---|---|
| `400` | Invalid SARIF; the message says what is wrong |
| `408` | The upload took over 60 seconds |
| `413` | The file is over 20 MiB |
| `415 {"error":"Content-Type must be application/sarif+json or application/json"}` | Wrong content type |
| `429` with `Retry-After` | Another import is uploading; one at a time |

Behind a reverse proxy, let it pass 20 MiB bodies on `/v1/imports`. nginx allows 1 MiB by default: set `client_max_body_size 20m`.
