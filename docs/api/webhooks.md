---
revision_date: 2026-11-27
---

# Webhooks

GitHub and GitLab call these routes on every push and pull or merge request, and Berite queues a scan. They don't take the API token; each checks its own secret instead.

| Route | Checks | Secret setting |
|---|---|---|
| `POST /v1/hooks/github` | `X-Hub-Signature-256` (HMAC-SHA256 of the body) | `BERITE_GITHUB_WEBHOOK_SECRET` |
| `POST /v1/hooks/gitlab` | `X-Gitlab-Token` | `BERITE_GITLAB_WEBHOOK_SECRET` |

While a secret is unset, its route doesn't exist:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:8080/v1/hooks/github
{"error":"not found"}
```

## Set it up

1. Publish only the two webhook routes, through a TLS reverse proxy or a tunnel. Keep the app and the rest of the API on your network. A Caddy example:

    ```
    berite.example.org {
    	@hooks {
    		method POST
    		path /v1/hooks/github /v1/hooks/gitlab
    	}
    	handle @hooks {
    		reverse_proxy 127.0.0.1:8080
    	}
    	handle {
    		respond 404
    	}
    }
    ```

2. In `.env`, add the public hostname to `BERITE_ALLOWED_HOSTS`, set the secret (`openssl rand -hex 32`), and set `BERITE_PUBLIC_URL` to the address your team opens the app at, so checks link back to the scan. Then run `docker compose up -d`.
3. Add the webhook in the provider with the same secret.
    - **GitHub:** Payload URL `https://berite.example.org/v1/hooks/github`, content type `application/json`, events **Pushes** and **Pull requests**.
    - **GitLab:** URL `https://berite.example.org/v1/hooks/gitlab`, the secret token, triggers **Push events** and **Merge request events**.
4. [Register the repository](repos.md) in Berite. Events for other repositories are ignored.

## Answers

| Status | Meaning |
|---|---|
| `202 {"id": …}` | A scan is queued. A repeat of an event whose scan is still waiting gets that scan's id. |
| `202 {"id": …, "status": "duplicate"}` | Berite already got this delivery in the last 30 days |
| `202 {"status": "duplicate"}` | Berite already got this closed or merged pull or merge request delivery in the last 30 days, so it fixes nothing again |
| `204` | Nothing to do: another event, another branch, or a repository that isn't registered. Also the answer to a closed or merged pull or merge request |
| `400` | The body isn't JSON, or the event has no commit sha or pull request number, or an invalid target branch name, or (GitHub) the body took over 5 s to arrive |
| `401` | Wrong signature or token |
| `404` | The secret isn't set |
| `413` | The body is over 1 MiB |
| `429` | The repository already has 5 queued scans, or (GitHub, with `Retry-After`) 4 other GitHub deliveries were being read for the 5 seconds this one waited for its turn; GitHub signs the body, so Berite reads only a few unchecked ones at a time |

A push to the default branch scans that branch as it is when the scan starts, not the pushed commit. While that scan waits, later pushes use it instead of queueing another one. A pull or merge request is scanned on its own and gets a [check](../use/repositories.md#pull-and-merge-request-checks). A new commit on it cancels its scans of older commits that are still waiting or running, so they don't hold the 5 places or report after the newer commit. Changing its target branch (GitHub `edited`, GitLab `update`) scans it again, even while a scan of the same commit is still waiting. Closing or merging it (GitHub `closed`, GitLab `close` or `merge`) marks its open findings fixed, since it isn't scanned again.

!!! warning "Not verified yet"
    Only the `404` answer was run for these docs. A signed delivery from GitHub or GitLab hasn't been tested end to end here.
