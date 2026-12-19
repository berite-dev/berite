---
revision_date: 2026-12-19
---

# GitHub

Berite clones repositories from github.com. With a webhook, it scans every push and pull request, and sets a commit status and a comment on each pull request. [Repositories and pull requests](index.md) says what the check and the comment show.

!!! warning "Not verified yet"
    The commit status and the comment need a real repository with a token and a public webhook URL. We haven't run that end to end for these docs. Of the webhook, only the `404` answer was run; a signed delivery from GitHub hasn't been tested end to end here. AI hints in the comment were run against a fake GitHub API and a fake model only.

## 1. A token for Berite

Public repositories need no token. For private ones and for pull request checks, create a token for Berite only (`BERITE_GITHUB_TOKEN`), with the least access that works: a fine-grained personal access token, for selected repositories only, with an expiry. Contents: read. For pull request checks, also Commit statuses: write and Pull requests: write. Never a classic token: its `repo` scope covers every repository you can reach.

The token stays on the worker; see [Tokens](index.md#tokens).

## 2. Settings

In `.env`, with the token and a new secret from `openssl rand -hex 32`:

```sh
COMPOSE_PROFILES=git
BERITE_GITHUB_TOKEN=<the token>
BERITE_GITHUB_WEBHOOK_SECRET=<the secret>
```

Then run `docker compose up -d`. See [Configuration](../../run/configuration.md#repositories-and-pull-requests) for the rules of each setting.

## 3. Register the repository

Paste its URL, for example `https://github.com/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://github.com/owner/repo"}`; see [Repositories](../../api/repos.md#register-a-repository).

## 4. The webhook

1. Publish `/v1/hooks/github` as described in [Webhooks](../../api/webhooks.md#set-it-up). If GitHub's deliveries come in through a reverse proxy, let it read each request body whole before it passes it on; see [Reverse proxy](../../run/security.md#reverse-proxy).
2. Add the webhook in GitHub:
    - **Payload URL:** `https://berite.example.org/v1/hooks/github`
    - **Content type:** `application/json`
    - **Secret:** the value of `BERITE_GITHUB_WEBHOOK_SECRET`
    - **Events:** **Pushes** and **Pull requests**

Berite checks each delivery's `X-Hub-Signature-256`. See [Answers](../../api/webhooks.md#answers) for what it answers.

## On a pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment up to date, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks). When a code scanner's results are missing from the scan, the status is `error`.

## Troubleshooting

| What you see | What to do |
|---|---|
| A scan fails with `clone_failed` and `remote: Forbidden` | A private repository without a token, or a token that lacks the repository scope. See [1. A token for Berite](#1-a-token-for-berite). |
| A scan fails with `clone_failed` and a certificate error | Something between Berite and github.com intercepts TLS. github.com never trusts `BERITE_GIT_CA_FILE`, so it can't help: find what intercepts the connection. |
| Deliveries get `401` | The secrets differ. Put the value of `BERITE_GITHUB_WEBHOOK_SECRET` in the webhook's **Secret**. |
| Deliveries get `404` | `BERITE_GITHUB_WEBHOOK_SECRET` is empty, so `/v1/hooks/github` doesn't exist. Set it, then run `docker compose up -d`. |
| Deliveries get `429` with `Retry-After` | 4 other GitHub or Gitea deliveries were being read for the 5 seconds this one waited for its turn. See [Answers](../../api/webhooks.md#answers). |

Other errors: [Troubleshooting](../../run/troubleshooting.md#a-scan-failed).
