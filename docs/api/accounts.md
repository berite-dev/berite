---
revision_date: 2027-01-02
---

# Accounts, tokens and the log

The routes behind **My account**, **Users** and **Log** in the app. [Accounts, roles and tokens](../use/accounts.md) explains what they are for.

Except for `GET /v1/me`, no token opens these routes: they need a session, the cookie a browser gets when somebody signs in. A token gets `403 {"error":"your role can't do this"}`. So a leaked token can't make accounts or more tokens.

| Method and path | Who | What it does |
|---|---|---|
| `POST /v1/session` | Everybody | [Sign in](#sign-in) |
| `DELETE /v1/session` | Everybody signed in | Sign out |
| `DELETE /v1/sessions` | Everybody signed in | Sign out in every browser |
| `POST /v1/link` | Whoever has the link | [Choose a password](#choose-a-password) with a one-time link |
| `PUT /v1/me/password` | Everybody signed in | [Change your password](#choose-a-password) |
| `GET /v1/me` | Everybody signed in, also with a token | [Who am I](#who-am-i) |
| `GET /v1/tokens` | Everybody signed in | [List tokens](#tokens) |
| `POST /v1/tokens` | Everybody signed in | [Make a token](#tokens) |
| `DELETE /v1/tokens/{id}` | Everybody signed in | [Delete a token](#tokens) |
| `GET /v1/accounts` | Admin | [List accounts](#accounts) |
| `POST /v1/accounts` | Admin | [Make an account](#accounts) |
| `PATCH /v1/accounts/{id}` | Admin | [Change an account](#change-an-account) |
| `POST /v1/accounts/{id}/link` | Admin | [Make a link](#a-new-link) for a new password |
| `PUT /v1/shared-token` | Admin | Switch the [shared token](#the-shared-token) on or off |
| `GET /v1/audit` | Admin | [Read the log](#the-log) |

## Your password again

Some requests need your own password once more, in the field `confirm`, so a stolen session isn't enough for them: a new token, a new account, a new Admin, a link, switching the shared token on, and [the login of a Git server](connections.md). Without it, or with a wrong one:

```json
{"error":"this needs your own password again"}
{"error":"your password is wrong"}
```

Both come with `403`. After ten wrong ones the answer is `429`, with the seconds to wait in `Retry-After`.

## Sign in

`POST /v1/session` with a name and a password. The answer is the same as for [`GET /v1/me`](#who-am-i), plus the cookies. To do it in a shell on the server, run this line, type your password and press Enter. It stays out of the shell's history:

```sh
read -rs PASSWORD && export PASSWORD
```

Then sign in:

```sh
jq -n '{name: "yourname", password: env.PASSWORD}' |
  curl -s -c berite.jar -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' \
    --data-binary @- http://127.0.0.1:8080/v1/session
```

```json
{"admin":true,"id":1,"name":"yourname","read_only":false,"role":"viewer","shared_token":{"on":true,"last_used":"2026-12-30T18:46:25.226327Z"},"via":"session"}
```

Send `berite.jar` back with `curl -b berite.jar`, and delete it when you are done: whoever has the file is signed in as you. Send `Origin` with Berite's address: without it, the cookie is marked as "HTTPS only", and over plain HTTP many clients don't send it back.

A wrong password and a name nobody has get the same answer, `401 {"error":"name or password is wrong"}`.

The session ends after 7 days, or after 12 hours without a request. `DELETE /v1/session` ends it, `DELETE /v1/sessions` ends all of yours. Both answer `204`.

## Who am I

`GET /v1/me` says who is signed in, here with a token of an account for CI:

```json
{"admin":false,"id":3,"name":"build-server","read_only":true,"role":"member","via":"token"}
```

| Field | Meaning |
|---|---|
| `admin` | An Admin may do everything, whatever `role` says |
| `role` | `viewer`, `member` or `lead` (Team lead) |
| `read_only` | The token may only read |
| `via` | `session`, `token`, or `shared` for the shared token |
| `shared_token` | For Admins in a browser: whether the shared token is on, and its last use |

## Choose a password

With a one-time link, `POST /v1/link` takes the part after `#/link/` as `secret` and the new `password`, which needs 15 to 200 characters. It answers `204` and signs nobody in. A link that was used, is older than 24 hours or was replaced by a newer one gets `410 {"error":"this link was used or is too old"}`.

When you know your password, `PUT /v1/me/password` changes it: `{"old":"…","password":"…"}`. It answers `204` and ends all your other sessions. Your tokens keep working.

## Tokens

`GET /v1/tokens` lists your own tokens. An Admin can add `?account=3` for another account:

```json
{"tokens":[{"id":1,"name":"nightly","read_only":true,"expires_at":"2027-01-29T18:47:01.017751Z","last_used":"2026-12-30T18:47:01.38123Z","created_at":"2026-12-30T18:47:01.017751Z"}]}
```

`POST /v1/tokens` makes one. A script that makes tokens needs a session and `confirm`:

```sh
jq -n '{name: "nightly", days: 30, read_only: true, account_id: 3, confirm: env.PASSWORD}' |
  curl -s -b berite.jar -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8080/v1/tokens
```

```json
{"id":1,"name":"nightly","read_only":true,"expires_at":"2027-01-29T18:47:01.017751Z","last_used":null,"created_at":"2026-12-30T18:47:01.017751Z","token":"brt_…"}
```

`token` is in this answer only. Berite stores its hash.

| Field | Meaning |
|---|---|
| `name` | Required, 1 to 64 characters |
| `confirm` | Required: [your own password](#your-password-again) |
| `days` | 1 to 365, or 90 if you leave it out |
| `read_only` | `true`: the token may only read. `false` if you leave it out |
| `account_id` | For Admins: an account for CI. If you leave it out, the token is yours. Another person's account gets `409` |

`DELETE /v1/tokens/{id}` ends a token at once and answers `204`. An Admin can delete everybody's.

## Accounts

`GET /v1/accounts` lists all accounts by name:

```json
{"accounts":[{"id":2,"name":"ayse","admin":false,"role":"lead","active":true,"ci":false,"has_password":false,"last_sign_in":null,"tokens":0,"created_at":"2026-12-30T18:47:00.322647Z"}]}
```

`POST /v1/accounts` makes one:

```sh
jq -n '{name: "ayse", role: "lead", confirm: env.PASSWORD}' |
  curl -s -b berite.jar -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:8080/v1/accounts
```

```json
{"account":{"id":2,"name":"ayse","admin":false,"role":"lead","active":true,"ci":false,"has_password":false,"last_sign_in":null,"tokens":0,"created_at":"2026-12-30T18:47:00.322647Z"},"expires_at":"2026-12-31T18:47:00.322647Z","link":"http://berite.localhost:8080/app/#/link/<secret>"}
```

Send `admin: true` for an Admin, or `ci: true` for an account that has no password and no link, only tokens. An account can't be both. A name that is taken, also in other upper or lower case, gets `409 {"error":"this name is taken"}`.

### Change an account

`PATCH /v1/accounts/{id}` takes any of `role`, `admin` and `active`, and answers with the account. Making somebody an Admin also needs `confirm`.

```sh
curl -s -b berite.jar -X PATCH -H 'Content-Type: application/json' -d '{"role":"viewer"}' http://127.0.0.1:8080/v1/accounts/2
```

`{"active":false}` switches the account off: its sessions end and its tokens are deleted. For the only Admin left, the answer is `409 {"error":"this is the last Admin who can sign in"}`.

### A new link

`POST /v1/accounts/{id}/link` with `confirm` answers `201` with `link` and `expires_at`, and ends the link before it. An account for CI gets `409 {"error":"an account for CI has no password"}`.

## The shared token

`PUT /v1/shared-token` with `{"on":false}` switches off the token in `BERITE_API_TOKEN`, from the next request on. `{"on":true}` switches it on again and needs `confirm`. Both answer `204`. If `BERITE_API_TOKEN` isn't set, switching it on gets `409`. See [The shared token](../use/accounts.md#the-shared-token).

## The log

`GET /v1/audit` returns the [log](../use/accounts.md#the-log), newest line first:

```json
{"lines":[
  {"id":11,"at":"2026-12-30T18:47:02.795031Z","who":"yourname","via":"session","action":"shared_token.off","thing":"shared token","detail":{}},
  {"id":10,"at":"2026-12-30T18:47:02.412436Z","who":"yourname","via":"session","action":"link.new","thing":"ayse","detail":{}},
  {"id":9,"at":"2026-12-30T18:47:01.956123Z","who":"yourname","via":"session","action":"account.change","thing":"ayse","detail":{"role":"viewer"}}
]}
```

| Parameter | Meaning |
|---|---|
| `limit` | 1 to 100, default 100 |
| `before` | Only lines with a smaller `id`, for the next page |
| `account` | Only what the account with this id did |
| `action` | Only this action, see below |

A parameter it doesn't know gets `400`.

`via` says how somebody got in: `session` (a browser), `token <name>`, `shared token`, `MCP`, `chat`, `webhook`, `link` or `server` (the command `berite admin`, and what the worker does by itself). `who` is the account's name, or for example `webhook Gitea`, `chat`, `shared token`, `worker` or `server`. It is empty when nobody signed in, as with a wrong password.

| About | Actions |
|---|---|
| Signing in | `session.start`, `session.end`, `session.fail`, `password.set` |
| Accounts | `account.new`, `account.change`, `link.new` |
| Tokens | `token.new`, `token.delete`, `shared_token.on`, `shared_token.off` |
| Scans and imports | `scan.start`, `scan.cancel`, `import.add`; from a webhook, `hook.scan` and `hook.close` (a pull request was closed) |
| Findings | `finding.ignore`, `finding.restore`, `ticket.send`, `ai.ask` |
| VEX documents | `vex.add`, `vex.delete` |
| Repositories | `repo.add`, `repo.change` (it uses another login now), `repo.delete` |
| Git servers | `connection.add`, `connection.change`, `connection.rename`, `connection.test`, `connection.hook` (a new webhook secret), `connection.delete`; from the worker, `connection.blocked` (it was changed outside Berite) and `connection.lost` (its login went with a lost key) |
| Network | `address.new`: an address Berite connects to for the first time |
