---
revision_date: 2027-01-02
---

# Repositories

Register a GitHub, GitLab, Gitea or Forgejo repository before you scan it with `{"repo_id": …}`. See [Repositories and pull requests](../use/repositories/index.md) for the setup.

## Register a repository

`POST /v1/repos` with the repository's `https://` URL and an Admin's token. It answers `201 Created`, or `200 OK` with the same repository if it is already registered.

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/json' -d '{"url":"https://github.com/berite-dev/berite"}' http://127.0.0.1:8080/v1/repos
HTTP/1.1 201 Created
Content-Type: application/json
Location: /v1/repos/3

{"id":3,"provider":"github","url":"https://github.com/berite-dev/berite","full_name":"berite-dev/berite","connection":1,"created_at":"2026-11-05T05:05:48.57102Z"}
```

`connection` is the number of its [Git server](connections.md), or `null` if the server comes from `.env`. Send it too if one server has two logins: `{"url": …, "connection": 4}`. For a repository that is already registered, this changes the login it uses. Without it, a new repository gets the server's first login, and a registered one keeps its own.

The host must be github.com (`owner/repo`), a connected GitLab (`group/project`, with any subgroups) or a connected Gitea or Forgejo (`owner/repo`). A URL with `http://`, credentials, a query or a fragment is refused (the JSON escapes `<` and `>` as `\u003c` and `\u003e`):

```json
{"error":"url must be https://github.com/\u003cowner\u003e/\u003crepo\u003e or https://gitlab.com/\u003cgroup\u003e/\u003cproject\u003e, without credentials, query or fragment"}
```

So is a URL on a host or port that isn't connected. The message names every server you have, here on a test install with three more:

```json
{"error":"host must be forge.example.test:3000 or git.example.test or code.example.org or github.com or gitlab.com"}
```

For a server from `.env`, its setting stands behind the host, for example `gitea.berite.test:3000 (BERITE_GITEA_URL)`.

With a `connection` that doesn't exist or is for another host:

```json
{"error":"unknown connection"}
{"error":"connection 6 has another address"}
```

## List repositories

`GET /v1/repos` returns the repositories and, for each Git server, whether the worker has a token, what the server said about it, whether its webhook has a secret and since when the worker runs:

```json
{
  "providers": [
    {"name": "github", "host": "github.com", "token_set": false, "webhook": false, "since": "2026-12-28T18:32:07.514093Z", "checked_at": null, "check_error": null, "connection": 1, "title": "github.com", "saved_at": null},
    {"name": "gitlab", "host": "gitlab.com", "token_set": false, "webhook": false, "since": "2026-12-28T18:32:07.515377Z", "checked_at": null, "check_error": null, "connection": 2, "title": "gitlab.com", "saved_at": null}
  ],
  "repos": [
    {"id": 3, "provider": "github", "url": "https://github.com/berite-dev/berite", "full_name": "berite-dev/berite", "connection": 1, "created_at": "2026-11-05T05:05:48.57102Z"}
  ],
  "worker": "running"
}
```

`connection`, `title` and `saved_at` are the number, the name and the last login of a [connected server](connections.md). All three are `null` for a server from `.env`.

`since` is the worker's last start. The worker reads `.env` only then, also the settings for chat and cloud accounts, so whatever worked before says nothing about today's. `token_set` and `since` are `null` until a worker has started.

`checked_at` is when the worker last asked the Git server whether it knows the token: `null` without a token, or before the first answer. For a server from `.env`, only an answer since that start counts. The worker asks when somebody [tests the login](connections.md#test-the-login), as the app does after each save, and after each repository scan. It also asks for a token in `.env` when it starts ([the request](../run/outbound.md#the-token-check)).

| `check_error` | Meaning |
|---|---|
| `null` | With a `checked_at`: the server knows the token. That doesn't prove that the token may read every repository. |
| `refused` | The token is wrong, deleted or expired, or its user is blocked |
| `unreachable` | No clear answer: the server or `git-api-proxy` can't be reached, took over 10 seconds, or sent something else, such as a rate limit |
| `untrusted` | The server's certificate isn't trusted. Only for a saved login; with one from `.env` it is `unreachable` |
| `changed` | Somebody [changed the server outside Berite](../run/troubleshooting.md#a-git-server-says-changed-outside-berite). Only for a saved login |
| `lost` | The saved login went with [a lost key](../run/connection-key.md#if-it-is-lost) |

| `worker` | Meaning |
|---|---|
| `running` | A worker runs with today's settings |
| `starting` | The api started less than 2 minutes ago, and no worker has reported since |
| `stopped` | No worker has reported for 2 minutes: it can't start, or it stopped. Its log says why. |

A Gitea or Forgejo is listed as `gitea`, here one that an Admin connected on a test install:

```json
{"name":"gitea","host":"git.example.test","token_set":true,"webhook":false,"since":"2027-01-02T12:47:14.608286Z","checked_at":"2027-01-02T12:47:46.406833Z","check_error":null,"connection":5,"title":"Gitea","saved_at":"2027-01-02T12:47:16.706536Z"}
```

## Remove a repository

`DELETE /v1/repos/{id}` answers `204 No Content`, or `404 {"error":"not found"}` if there is no such repository. Its past scans and findings stay.
