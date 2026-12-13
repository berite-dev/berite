---
revision_date: 2026-12-13
---

# Meta and outbound

## Meta

`GET /v1/meta` needs no token. It says which software this is and where its source code is, as the AGPL asks of network services:

```console
$ curl -s http://127.0.0.1:8080/v1/meta
{"ai":{"enabled":true,"model":"gemma4:e4b"},"license":"AGPL-3.0","name":"berite","source":"https://github.com/berite-dev/berite","version":"dev"}
```

If you run a modified Berite, set `BERITE_SOURCE_URL` to where your version's source is.

`ai` says whether [AI assist](findings.md#ai-assist) is on and which model it asks; `model` is `null` while it is off. The endpoint and its key are never shown.

## Outbound

`GET /v1/outbound` lists every host this install can reach outside your network with its current settings, and the feature that needs it. `internal: true` marks a host that never leaves the server, such as a DAST target.

```json
{
  "destinations": [
    {"host": "grype.anchore.io", "feature": "vulnerability data update (berite dbupdate)", "internal": false},
    {"host": "osv-vulnerabilities.storage.googleapis.com", "feature": "vulnerability data update (berite dbupdate)", "internal": false},
    {"host": "vuln.go.dev", "feature": "vulnerability data update (berite dbupdate)", "internal": false}
  ]
}
```

(Shortened.) [What leaves your network](../run/outbound.md) explains the full list. The app shows the same data under **Network**.

## Health

Two routes for load balancers and monitoring. Neither needs a token.

| Route | Answers |
|---|---|
| `GET /healthz` | `ok` while the process runs |
| `GET /readyz` | `ok` when the database answers; `503 db unreachable` when it doesn't |
