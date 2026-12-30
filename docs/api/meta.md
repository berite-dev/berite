---
revision_date: 2026-12-30
---

# Meta and outbound

## Meta

`GET /v1/meta` needs no token. It says which software this is and where its source code is, as the AGPL asks of network services:

```console
$ curl -s http://127.0.0.1:8080/v1/meta
{"accounts":true,"ai":{"enabled":true,"model":"gemma4:e4b"},"license":"AGPL-3.0","mcp":{"enabled":true},"name":"berite","source":"https://github.com/berite-dev/berite","version":"dev"}
```

If you run a modified Berite, set `BERITE_SOURCE_URL` to where your version's source is.

`accounts` is `false` until somebody has made the [first Admin](../use/accounts.md#make-the-first-admin). The sign-in page then shows the command for it.

`ai` says whether [AI assist](findings.md#ai-assist) is on and which model it asks; `model` is `null` while it is off. The endpoint and its key are never shown.

`mcp` says whether [MCP for coding agents](../use/mcp.md) is on. It doesn't say whether agents may only read or also make changes. Anyone who can reach Berite can see the same without this field: without a token, `/mcp` answers `404` while MCP is off and `401` while it is on.

## Outbound

With an Admin's token, `GET /v1/outbound` lists every host this install can reach outside your network with its current settings, and the feature that needs it. `internal: true` marks a host that never leaves the server, such as a DAST target.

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

## Chat

`GET /v1/chat` says whether [chat alerts and commands](../use/chatops/index.md) are on and how the last alert went. It needs an Admin's token. While `BERITE_CHAT` is empty:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/chat
{"server":null}
```

On, after a sent alert (a test install with Mattermost at `mm.berite.test:8065`):

```json
{"alerts":{"last":{"at":"2026-12-19T10:42:30.781702Z","error":null,"message":null,"scan_id":1,"status":"sent"},"on":true,"token_set":true},"commands":{"channels":1,"on":true,"users":1},"host":"mm.berite.test:8065","server":"mattermost"}
```

With Matrix (a test install with its homeserver at `matrix.example.org:8443`), the answer also has `sync`:

```json
{"alerts":{"last":{"at":"2026-12-19T14:18:40.125471Z","error":null,"message":null,"scan_id":1,"status":"sent"},"on":true,"token_set":true},"commands":{"channels":1,"on":true,"users":1},"host":"matrix.example.org:8443","server":"matrix","sync":{"at":"2026-12-19T14:29:20.919185Z","error":null,"message":null}}
```

| Field | Meaning |
|---|---|
| `server` | `mattermost`, `zulip`, `matrix`, or `null` while chat is off |
| `host` | `BERITE_CHAT_URL`'s host and port |
| `alerts.token_set` | Whether the worker has `BERITE_CHAT_ALERT_TOKEN`; `null` until a worker has started with chat on |
| `alerts.on` | `true` when `token_set` is; on Matrix, when the worker also has `BERITE_CHAT_ALERT_CHANNEL` |
| `alerts.last` | The last alert to this server, or `null` before the first: its `scan_id`, `status` (`sent` or `failed`), `error` (`chat_auth`, `chat_rejected`, `chat_cert`, `chat_unreachable` or `chat_error`, and on Matrix `chat_encrypted` or `chat_not_joined`; [what each means](../use/chatops/index.md#troubleshooting)), the chat server's `message` (at most 300 characters, the key hidden) and `at` |
| `commands.on` | Whether the api has `BERITE_CHAT_COMMAND_TOKEN`; on Matrix, whether the worker has the token and `BERITE_CHAT_CHANNELS` lists a room |
| `commands.channels`, `commands.users` | How many ids `BERITE_CHAT_CHANNELS` and `BERITE_CHAT_USERS` hold. The ids and tokens themselves are never shown. |
| `sync` | Matrix only: the worker's reading of the listed rooms. `at` is when the homeserver last answered it (`null` before the first answer); it answers at least every 30 seconds. `error` and `message` are why the worker isn't reading, or a listed room it can't read (`chat_encrypted`, `chat_not_joined`), with the same classes as `alerts.last.error`; `null` when all is well. |

## Registry

`GET /v1/registry` lists the [images Berite watches in a registry](../use/registries.md) and how the last scan of each ended. It needs the token of a Member or more. While `BERITE_SCAN_REGISTRY_URL` is empty, and always on Kubernetes:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/registry
{"host":null,"lines":[],"login_set":null}
```

On, after three scans (a test install):

```json
{
  "host": "harbor.example.com",
  "lines": [
    {
      "image": "harbor.example.com/tools/app:stable",
      "scan_id": 3,
      "status": "done",
      "error": null,
      "message": null,
      "finished_at": "2026-12-28T21:06:18.34683Z"
    },
    {
      "image": "harbor.example.com/tools/api:v2.*",
      "scan_id": 4,
      "status": "done",
      "error": null,
      "message": null,
      "finished_at": "2026-12-28T21:07:54.944277Z"
    },
    {
      "image": "harbor.example.com/tools/web:stable",
      "scan_id": 5,
      "status": "failed",
      "error": "image_missing",
      "message": "not in the registry, or a part of it is missing (HTTP 404): tools/web:stable",
      "finished_at": "2026-12-28T21:08:22.399235Z"
    }
  ],
  "login_set": true
}
```

| Field | Meaning |
|---|---|
| `host` | The registry's host, with the port unless it is 443. `null` while it is off |
| `login_set` | Whether the worker has the registry's login; `null` until a worker has started with the registry set. The login itself is never shown |
| `lines` | One entry per line of `BERITE_SCAN_REGISTRY_IMAGES`, in that order |
| `lines[].image` | The name to send to [`POST /v1/scans`](scans.md#images-from-a-registry) |
| `lines[].scan_id`, `status`, `finished_at` | The line's last scan that ended `done` or `failed`; `null` before the first |
| `lines[].error`, `message` | Why that scan failed: the [error](../use/registries.md#when-a-scan-fails) and the reason in words; else `null` |

## Health

Two routes for load balancers and monitoring. Neither needs a token. For numbers and alerts, see [Monitoring with Prometheus](../run/monitoring.md).

| Route | Answers |
|---|---|
| `GET /healthz` | `ok` while the process runs |
| `GET /readyz` | `ok` when the database answers; `503 db unreachable` when it doesn't |
