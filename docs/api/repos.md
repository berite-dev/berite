---
revision_date: 2026-11-05
---

# Repositories

Register a GitHub or GitLab repository before you scan it with `{"repo_id": …}`. See [Repositories and pull requests](../use/repositories.md) for the setup.

## Register a repository

`POST /v1/repos` with the repository's `https://` URL. It answers `201 Created`, or `200 OK` with the same repository if it is already registered.

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/json' -d '{"url":"https://github.com/berite-dev/berite"}' http://127.0.0.1:8080/v1/repos
HTTP/1.1 201 Created
Content-Type: application/json
Location: /v1/repos/3

{"id":3,"provider":"github","url":"https://github.com/berite-dev/berite","full_name":"berite-dev/berite","created_at":"2026-11-05T05:05:48.57102Z"}
```

The host must be github.com (`owner/repo`) or your GitLab host (`group/project`, with any subgroups). A URL with `http://`, credentials, a port, a query or a fragment is refused:

```json
{"error":"url must be https://github.com/<owner>/<repo> or https://gitlab.com/<group>/<project>, without credentials, query or fragment"}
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

`token_set` is `null` until a worker has started.

## Remove a repository

`DELETE /v1/repos/{id}` answers `204 No Content`, or `404 {"error":"not found"}` if there is no such repository. Its past scans and findings stay.
