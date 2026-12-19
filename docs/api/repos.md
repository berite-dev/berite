---
revision_date: 2026-12-10
---

# Repositories

Register a GitHub, GitLab, Gitea or Forgejo repository before you scan it with `{"repo_id": …}`. See [Repositories and pull requests](../use/repositories/index.md) for the setup.

## Register a repository

`POST /v1/repos` with the repository's `https://` URL. It answers `201 Created`, or `200 OK` with the same repository if it is already registered.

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

`GET /v1/repos` returns the repositories and, for each provider, whether the worker has a token and whether its webhook secret is set:

```json
{
  "providers": [
    {"name": "github", "host": "github.com", "token_set": false, "webhook": false},
    {"name": "gitlab", "host": "gitlab.com", "token_set": false, "webhook": false}
  ],
  "repos": [
    {"id": 3, "provider": "github", "url": "https://github.com/berite-dev/berite", "full_name": "berite-dev/berite", "created_at": "2026-11-05T05:05:48.57102Z"}
  ]
}
```

`token_set` is `null` until a worker has started. Gitea is listed only while `BERITE_GITEA_URL` is set; on the test install:

```json
{"name":"gitea","host":"gitea.berite.test:3000","token_set":true,"webhook":true}
```

## Remove a repository

`DELETE /v1/repos/{id}` answers `204 No Content`, or `404 {"error":"not found"}` if there is no such repository. Its past scans and findings stay.
