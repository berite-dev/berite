---
revision_date: 2026-12-19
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

## Chat

`GET /v1/chat` says whether [chat alerts and commands](../use/chatops.md) are on and how the last alert went. It needs the token. While `BERITE_CHAT` is empty:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/chat
{"server":null}
```

On, after a sent alert (a test install with Mattermost at `mm.berite.test:8065`):

```json
{"alerts":{"last":{"at":"2026-12-19T10:42:30.781702Z","error":null,"message":null,"scan_id":1,"status":"sent"},"on":true,"token_set":true},"commands":{"channels":1,"on":true,"users":1},"host":"mm.berite.test:8065","server":"mattermost"}
```

| Field | Meaning |
|---|---|
| `server` | `mattermost`, `zulip`, or `null` while chat is off |
| `host` | `BERITE_CHAT_URL`'s host and port |
| `alerts.token_set` | Whether the worker has `BERITE_CHAT_ALERT_TOKEN`; `null` until a worker has started with chat on |
| `alerts.on` | `true` when `token_set` is |
| `alerts.last` | The last alert, or `null` before the first: its `scan_id`, `status` (`sent` or `failed`), `error` (`chat_auth`, `chat_rejected`, `chat_cert`, `chat_unreachable` or `chat_error`; [what each means](../use/chatops.md#troubleshooting)), the chat server's `message` (at most 300 characters, the key hidden) and `at` |
| `commands.on` | Whether the api has `BERITE_CHAT_COMMAND_TOKEN` |
| `commands.channels`, `commands.users` | How many ids `BERITE_CHAT_CHANNELS` and `BERITE_CHAT_USERS` hold. The ids and tokens themselves are never shown. |

## Health

Two routes for load balancers and monitoring. Neither needs a token.

| Route | Answers |
|---|---|
| `GET /healthz` | `ok` while the process runs |
| `GET /readyz` | `ok` when the database answers; `503 db unreachable` when it doesn't |
