---
revision_date: 2026-12-30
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

{"id":3,"provider":"github","url":"https://github.com/berite-dev/berite","full_name":"berite-dev/berite","created_at":"2026-11-05T05:05:48.57102Z"}
```

The host must be github.com (`owner/repo`), your GitLab host (`group/project`, with any subgroups) or your Gitea host (`owner/repo`). A URL with `http://`, credentials, a query or a fragment is refused (the JSON escapes `<` and `>` as `\u003c` and `\u003e`):

```json
{"error":"url must be https://github.com/\u003cowner\u003e/\u003crepo\u003e or https://gitlab.com/\u003cgroup\u003e/\u003cproject\u003e, without credentials, query or fragment"}
```

So is a URL on another host, or with a port other than the one in `BERITE_GITLAB_URL` or `BERITE_GITEA_URL`. With Gitea set up, both messages name it too. On a test install with `BERITE_GITEA_URL=https://gitea.berite.test:3000`:

```json
{"error":"url must be https://github.com/\u003cowner\u003e/\u003crepo\u003e or https://gitlab.com/\u003cgroup\u003e/\u003cproject\u003e or https://gitea.berite.test:3000/\u003cowner\u003e/\u003crepo\u003e, without credentials, query or fragment"}
{"error":"host must be github.com or gitlab.com (BERITE_GITLAB_URL) or gitea.berite.test:3000 (BERITE_GITEA_URL)"}
```

## List repositories

`GET /v1/repos` returns the repositories and, for each provider, whether the worker has a token, what the git server said about it, whether its webhook secret is set and since when its settings count:

```json
{
  "providers": [
    {"name": "github", "host": "github.com", "token_set": false, "webhook": false, "since": "2026-12-28T18:32:07.514093Z", "checked_at": null, "check_error": null},
    {"name": "gitlab", "host": "gitlab.com", "token_set": false, "webhook": false, "since": "2026-12-28T18:32:07.515377Z", "checked_at": null, "check_error": null}
  ],
  "repos": [
    {"id": 3, "provider": "github", "url": "https://github.com/berite-dev/berite", "full_name": "berite-dev/berite", "created_at": "2026-11-05T05:05:48.57102Z"}
  ],
  "worker": "running"
}
```

`since` is the worker's last start. The worker reads its settings only then, also those for chat and cloud accounts, so whatever worked before says nothing about today's. `token_set` and `since` are `null` until a worker has started.

`checked_at` is when the worker last asked the git server whether it knows the token, since that start: `null` without a token, or before the first answer. It asks when it starts and after each repository scan ([the request](../run/outbound.md#the-token-check)).

| `check_error` | Meaning |
|---|---|
| `null` | With a `checked_at`: the server knows the token. That doesn't prove that the token may read every repository. |
| `refused` | The token is wrong, deleted or expired, or its user is blocked |
| `unreachable` | No clear answer: the server or `git-api-proxy` can't be reached, took over 10 seconds, or sent something else, such as a rate limit |

| `worker` | Meaning |
|---|---|
| `running` | A worker runs with today's settings |
| `starting` | The api started less than 2 minutes ago, and no worker has reported since |
| `stopped` | No worker has reported for 2 minutes: it can't start, or it stopped. Its log says why. |

Gitea is listed only while `BERITE_GITEA_URL` is set. On a test install with a local Gitea and a token that may only clone:

```json
{"name":"gitea","host":"localhost:18861","token_set":true,"webhook":false,"since":"2026-12-29T01:40:44.692227+03:00","checked_at":"2026-12-29T01:40:44.738604+03:00","check_error":null}
```

## Remove a repository

`DELETE /v1/repos/{id}` answers `204 No Content`, or `404 {"error":"not found"}` if there is no such repository. Its past scans and findings stay.
