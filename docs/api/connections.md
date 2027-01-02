---
revision_date: 2027-01-02
---

# Git servers

The routes behind **Integrations** for GitHub, GitLab, Gitea and Forgejo. [Connect a Git server](../use/repositories/index.md#connect-a-git-server) explains what they are for.

No token opens these routes: they need [an Admin's session](accounts.md#sign-in). A token gets `403 {"error":"your role can't do this"}`. Only the webhook is open, and checks its own secret.

| Method and path | What it does |
|---|---|
| `GET /v1/connections` | [List the servers](#list-the-servers) |
| `POST /v1/connections` | [Add a server](#add-a-server) |
| `PUT /v1/connections/{id}` | [Change its address and login](#change-a-server) |
| `PATCH /v1/connections/{id}` | [Rename it](#change-a-server) |
| `DELETE /v1/connections/{id}` | [Delete it](#delete-a-server) |
| `POST /v1/connections/{id}/test` | [Test its login](#test-the-login) |
| `POST /v1/connections/{id}/hook` | [Make a webhook secret](#make-a-webhook-secret) |
| `POST /v1/hooks/c/{id}` | [Its webhook](webhooks.md) |

## List the servers

`GET /v1/connections`, by name. No answer ever holds a token. Shortened to one server:

```json
{
  "connections": [
    {"id": 5, "kind": "gitea", "name": "Gitea", "settings": {"address": "https://git.example.test", "ca": ""},
     "login_set": true, "saved_at": "2027-01-02T12:47:16.706536Z", "state": "works", "checked_at": "2027-01-02T12:47:46.406833Z",
     "testing": false, "created_at": "2027-01-02T12:44:20.567089Z", "webhook": false, "old_hook": false, "repos": 1}
  ],
  "env": [{"kind": "gitea", "state": "taken", "reason": null, "settings": ["BERITE_GITEA_TOKEN", "BERITE_GITEA_URL", "BERITE_GIT_CA_FILE"]}],
  "key_set": true,
  "old_key": 0
}
```

| Field | Meaning |
|---|---|
| `kind` | `github`, `gitlab` or `gitea`. Forgejo is `gitea` too |
| `login_set` | `false`: it reaches public repositories only |
| `saved_at` | When the address and login were last saved. `null` for github.com and gitlab.com as they come with Berite |
| `state`, `checked_at` | What the last test of this login found, and when. `null`: not tested yet |
| `testing` | Somebody asked for a test less than a minute ago, and there is no answer yet |
| `webhook` | It has a secret for `/v1/hooks/c/{id}` |
| `old_hook` | [The address from `.env`](webhooks.md#the-addresses-from-env) works for it too |
| `repos` | How many repositories use it |
| `key_set` | The worker has a [key](../run/connection-key.md), so logins can be saved |
| `old_key` | How many logins are still locked with the old key after [a change of the key](../run/connection-key.md#change-it) |
| `env` | The kinds that have lines in `.env`, with the names of those lines |

| `state` of a server | Meaning |
|---|---|
| `works` | The server knows the token |
| `refused` | The token is wrong, deleted or expired, or its user is blocked |
| `untrusted` | The server's certificate isn't trusted |
| `unreachable` | No clear answer from the server |
| `changed` | Somebody [changed it outside Berite](../run/troubleshooting.md#a-git-server-says-changed-outside-berite) |
| `lost` | Its login went with [a lost key](../run/connection-key.md#if-it-is-lost) |

| `state` in `env` | Meaning |
|---|---|
| `env` | There is no key, so the lines are in use |
| `taken` | Saved as a server. The lines are no longer used |
| `changed` | The same, and a line has changed since |
| `refused` | In use, because Berite can't save them here. `reason` says why |

## Add a server

`POST /v1/connections` with [your own password](accounts.md#your-password-again) as `confirm`:

```json
{"kind": "gitea", "name": "Build server", "settings": {"address": "https://code.example.org", "ca": ""}, "login": {"token": "…"}, "confirm": "…"}
```

It answers `201` with the server, as in the list. Berite stores the address in lower case and without port 443. It doesn't test the login by itself: [do that next](#test-the-login).

- **`settings`:** `address` and `ca` for `gitlab` and `gitea`. For `github` only `address`, always `https://github.com`. `ca` is the text of a PEM file with your own CA's certificates, or empty.
- **`login`:** `token`. Empty means public repositories only.

Send every field, also the empty ones. What Berite refuses:

```json
{"error":"settings must have these fields and no other, also the empty ones: address, ca"}
{"error":"address must be https://\u003chost\u003e or https://\u003chost\u003e:\u003cport\u003e, without a path or a login"}
{"error":"address leads to the machine Berite runs on, or to no server at all (localhost, 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16)"}
{"error":"address: Berite never connects to port 80, 3128 or 10250"}
```

These come with `400`. A name another server has gets `409 {"error":"this name is taken"}`. Without a key, the answer is also `409`:

```json
{"error":"a login can't be saved yet: set BERITE_CONNECTION_KEY (openssl rand -hex 32) and restart Berite"}
```

## Change a server

`PUT /v1/connections/{id}` with `settings`, `login` and `confirm` replaces all of them together. Berite can't read the old token, so send a token each time, also when only the address changes. An empty one removes the login.

With another `address`, the webhook's secret is deleted: [make a new one](#make-a-webhook-secret).

`PATCH /v1/connections/{id}` with `{"name": "Code"}` changes only the name and needs no password.

Both answer `200` with the server.

## Delete a server

`DELETE /v1/connections/{id}` answers `204 No Content`. Its login and its webhook secret are gone for good. Its repositories, scans and findings stay. A number that doesn't exist gets `404 {"error":"connection not found"}`, here as in the other routes.

## Test the login

`POST /v1/connections/{id}/test` answers `202` with the server and `"testing": true`. The worker then [asks the Git server](../run/outbound.md#the-token-check) whether it knows the token. Read the list again until `testing` is `false`: `state` has the answer.

Without a login: `409 {"error":"this connection has no login to test"}`.

## Make a webhook secret

`POST /v1/connections/{id}/hook` with `{"confirm": "…"}` answers `201`:

```json
{"secret": "…", "connection": {"id": 6, "kind": "gitea", "name": "Code", "webhook": true}}
```

(Shortened.) **The secret is only in this answer.** An older one stops working at once. Put it into the Git server together with the address `/v1/hooks/c/6`: see [Webhooks](webhooks.md#set-it-up).
