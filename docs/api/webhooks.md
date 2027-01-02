---
revision_date: 2027-01-02
---

# Webhooks

GitHub, GitLab, Gitea and Forgejo call these routes on every push and pull or merge request, and Berite queues a scan. They take no API token; each checks its own secret instead.

| Route | Checks | Secret setting |
|---|---|---|
| `POST /v1/hooks/c/{id}` | What its server sends: GitHub, GitLab, Gitea or Forgejo, as below | Made in the app, for [this one server](#set-it-up) |
| `POST /v1/hooks/github` | `X-Hub-Signature-256` (HMAC-SHA256 of the body) | `BERITE_GITHUB_WEBHOOK_SECRET` |
| `POST /v1/hooks/gitlab` | `X-Gitlab-Token` | `BERITE_GITLAB_WEBHOOK_SECRET` |
| `POST /v1/hooks/gitea` (Gitea and Forgejo) | `X-Gitea-Signature`, or Forgejo's `X-Forgejo-Signature` (HMAC-SHA256 of the body, plain hex) | `BERITE_GITEA_WEBHOOK_SECRET` |

Each Git server an Admin [connected](../use/repositories/index.md#connect-a-git-server) has an address of its own, with its number in place of `{id}`. Its webhook can start, cancel and close scans of that server's repositories only. The other three are [the addresses from `.env`](#the-addresses-from-env).

While a secret is unset, its route doesn't exist:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:8080/v1/hooks/github
{"error":"not found"}
```

A delivery signed with another secret is refused:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -H 'X-Gitea-Event: push' -H 'X-Gitea-Signature: 00' -d '{}' http://127.0.0.1:8080/v1/hooks/gitea
{"error":"bad signature"}
```

GitLab sends the secret as it is, not a signature, and a wrong one gets:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -H 'X-Gitlab-Event: Push Hook' -H 'X-Gitlab-Token: 00' -d '{}' http://127.0.0.1:8080/v1/hooks/gitlab
{"error":"bad token"}
```

## Set it up

1. Publish only the webhook routes, through a TLS reverse proxy or a tunnel. Keep the app and the rest of the API on your network. A Caddy example:

    ```
    berite.example.org {
    	@hooks {
    		method POST
    		path /v1/hooks/c/* /v1/hooks/github /v1/hooks/gitlab /v1/hooks/gitea
    	}
    	handle @hooks {
    		reverse_proxy 127.0.0.1:8080
    	}
    	handle {
    		respond 404
    	}
    }
    ```

2. In `.env`, add the public hostname to `BERITE_ALLOWED_HOSTS`, and set `BERITE_PUBLIC_URL` to the address your team opens the app at, so checks link back to the scan. Then run `docker compose up -d`.
3. In the app, open **Integrations** and the server, and select **Set up** beside **Webhook**. Type your own password and select **Make the secret**. Copy the address and the secret: Berite shows the secret only this once. If you opened Berite at `localhost`, put the public name in front of the address: `https://berite.example.org/v1/hooks/c/3`.
4. Add the webhook in the provider, with that address and secret.
    - **GitHub:** as Payload URL, content type `application/json`, events **Pushes** and **Pull requests**.
    - **GitLab:** in each project, as URL, the secret in **Secret token (not recommended)**, not in **Signing token**, triggers **Push events** and **Merge request events**. See [GitLab](../use/repositories/gitlab.md#4-the-webhook).
    - **Gitea:** a system or organization webhook of type Gitea, as Target URL, `POST`, `application/json`, the secret, custom events **Push**, **Pull Request** and **Pull Request Synchronized**. See [Gitea](../use/repositories/gitea.md#4-the-webhook) for where to add it, and why not per repository.
    - **Forgejo:** as for Gitea, with a webhook of type Forgejo and custom events **Push**, and **Modification** and **Synchronized** under pull request events. See [Forgejo](../use/repositories/forgejo.md).
5. [Register the repository](repos.md) in Berite. Events for other repositories are ignored.

**A new secret:** select **Show** beside **Webhook**, then **Make a new secret**. The old one stops working at once, so put the new one into the provider too.

**If you change the server's address in Berite,** its webhook stops and answers `404`, because the old server must not start scans on the new one. Make a new secret and put it into the new server. A new token or certificate changes nothing for the webhook.

**If you delete the server and save it again,** it has a new number, and so a new webhook address.

## The addresses from `.env`

`/v1/hooks/github`, `/v1/hooks/gitlab` and `/v1/hooks/gitea` belong to the one server of each kind that `.env` names. Their secrets are `BERITE_GITHUB_WEBHOOK_SECRET`, `BERITE_GITLAB_WEBHOOK_SECRET` and `BERITE_GITEA_WEBHOOK_SECRET`.

**They go on working** after the worker has [saved that login](../run/upgrading.md#upgrade-to-saved-logins), as long as the secret stays in `.env`. You don't have to change a webhook. To move one to the new kind of address, make a secret in the app, put both into the provider, and only then delete the line from `.env`.

If you delete that server in the app, or change its address, the old webhook address answers `204` and starts nothing.

## Answers

| Status | Meaning |
|---|---|
| `202 {"id": …, "status": "queued"}` | A scan is queued. A repeat of an event whose scan is still waiting gets that scan's id. |
| `202 {"id": …, "status": "duplicate"}` | Berite already got this delivery in the last 30 days |
| `202 {"status": "duplicate"}` | Berite already got this closed or merged pull or merge request delivery in the last 30 days, so it fixes nothing again |
| `204` | Nothing to do: another event, another branch, or a repository that isn't registered. Also the answer to a closed or merged pull or merge request |
| `400` | The body isn't JSON, or the event has no commit sha or pull request number, or an invalid target branch name, or (GitHub, Gitea) the body took over 5 s to arrive |
| `401` | Wrong signature or token |
| `404` | This address has no secret: none was made or set, or the server was deleted or got another address |
| `413` | The body is over 1 MiB |
| `429` | The repository already has 20 queued pull or merge request scans, for a pull or merge request event, or 5 other queued scans (pushes, chat commands, the API), for a push. GitHub doesn't send a refused event again: use **Redeliver** in the webhook's recent deliveries, or push to the pull request. Or (GitHub, Gitea, with `Retry-After`) 4 other GitHub or Gitea deliveries were being read for the 5 seconds this one waited for its turn; both sign the body, so Berite reads only a few unchecked ones at a time |

A push to the default branch scans that branch as it is when the scan starts, not the pushed commit. While that scan waits, later pushes use it instead of queueing another one. A pull or merge request is scanned on its own and gets a [check](../use/repositories/index.md#pull-and-merge-request-checks). A new commit on it (GitHub `synchronize`, Gitea `synchronized`) cancels its scans of older commits that are still waiting or running, so they don't hold the 20 places of pull and merge request scans or report after the newer commit. Changing its target branch (GitHub and Gitea `edited`, GitLab `update`) scans it again, even while a scan of the same commit is still waiting. Closing or merging it (GitHub and Gitea `closed`, GitLab `close` or `merge`) cancels its scans that are still waiting or running, and marks its open findings fixed, since it isn't scanned again. They are deleted 90 days later.

Gitea and Forgejo also send the signature as `X-Hub-Signature-256` with a `sha256=` prefix; Berite checks only `X-Gitea-Signature`, or `X-Forgejo-Signature` when a delivery has no `X-Gitea-Signature`, and reads the event from `X-Gitea-Event` or `X-Forgejo-Event` the same way. For Gitea and Forgejo, Berite finds the repository from `repository.full_name` on your `BERITE_GITEA_URL` host, because they build the event's repository URL from the address the change came in on.

## Chat commands

Mattermost and Zulip post [chat commands](../use/chatops/index.md#commands) to two more routes. They take no API token either. Matrix has no route: the worker fetches its commands from the homeserver, and with `BERITE_CHAT=matrix` both routes answer `404 {"error":"not found"}`.

| Route | Checks | Token setting |
|---|---|---|
| `POST /v1/hooks/mattermost` | `Authorization: Token <token>`, then the `trigger_id` Mattermost signs, against `BERITE_CHAT_SIGNING_KEY`: same user and channel, less than a minute old | `BERITE_CHAT_COMMAND_TOKEN` |
| `POST /v1/hooks/zulip` | The `token` field of the JSON body. Zulip signs nothing, so [only your Zulip's address may reach it](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook). | `BERITE_CHAT_COMMAND_TOKEN` |

Each exists only while `BERITE_CHAT` names its server and `BERITE_CHAT_COMMAND_TOKEN` is set. With `BERITE_CHAT=mattermost`:

```console
$ curl -s -X POST -d 'text=help' http://127.0.0.1:8080/v1/hooks/zulip
{"error":"not found"}
$ curl -s -X POST -H 'Authorization: Token 00' -d 'text=help' http://127.0.0.1:8080/v1/hooks/mattermost
{"error":"bad token"}
$ curl -s -X POST -H "Authorization: Token $BERITE_CHAT_COMMAND_TOKEN" -d 'user_id=x&channel_id=y&text=help' http://127.0.0.1:8080/v1/hooks/mattermost
{"error":"bad trigger"}
```

With `BERITE_CHAT=zulip`:

```console
$ curl -s -X POST -H 'Content-Type: application/json' -d '{"token":"00","data":"help","message":{"id":1,"sender_id":9}}' http://127.0.0.1:8080/v1/hooks/zulip
{"error":"bad token"}
```

| Status | Meaning |
|---|---|
| `200 {"response_type":"ephemeral","text":…}` | Mattermost: every command's answer, refusals too, shown only to the person who ran it |
| `200 {"content":…}` | Zulip: the answer the bot posts in the same topic |
| `200 {"response_not_required":true}` | Zulip: Berite already got this `scan` message; it queues nothing |
| `400` | The body isn't a form (Mattermost) or JSON (Zulip), or (Zulip) the message has no id or sender |
| `401 {"error":"bad token"}` | Wrong token |
| `401 {"error":"bad trigger"}` | Mattermost: the `trigger_id` isn't signed by the key in `BERITE_CHAT_SIGNING_KEY` for this user and channel, or is over a minute old |
| `404` | That server's commands are off |
| `413` | The body is over 1 MiB |
| `429` | Zulip, with `Retry-After`: 4 other Zulip or signed-webhook bodies were being read for the 5 seconds this one waited |

Add the chat hooks to your reverse proxy as in [Only the chat server may reach the hook](../use/chatops/index.md#only-the-chat-server-may-reach-the-hook), each with its own matcher, not in the `@hooks` list above.

!!! warning "How we tested this"
    For GitHub, push and pull request events from a private github.com repository reached `/v1/hooks/github` through GitHub's own `gh webhook forward`, not a public URL, and got `202`. An unsigned or wrongly signed event got `401`, and a repeated delivery `duplicate`. For GitLab, a local GitLab CE 19.6.3 container delivered push and merge request events to `/v1/hooks/gitlab` and got `202` and `204`, and `401 {"error":"bad token"}` with a wrong secret token. For Gitea, a local Gitea 28.4 container delivered push and pull request events to `/v1/hooks/gitea` and got `202` and `204`, and the `401` above was run. For Forgejo, a local Forgejo 17.0.2 container did the same, and a delivery signed with only the `X-Forgejo-*` headers got `204`.
