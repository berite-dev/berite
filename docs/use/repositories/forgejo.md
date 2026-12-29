---
revision_date: 2026-12-29
---

# Forgejo

Berite clones repositories from your Forgejo. With a webhook, it scans every push and pull request, and sets a commit status and a comment on each pull request. [Repositories and pull requests](index.md) says what the check and the comment show.

Forgejo, a fork of Gitea, connects through Berite's Gitea settings and webhook route. **Repositories** lists it as Gitea. One Berite connects to one Gitea or one Forgejo, not both.

Forgejo must serve HTTPS. If its certificate comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](index.md#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local Forgejo only"
    We ran every step below on a local Forgejo 17.0.2 container whose certificate came from a throwaway private CA: the token page, the system webhook, the deliveries, and a pull request with its commit status and comment. Not tested: other Forgejo versions, Forgejo behind a reverse proxy, and pull requests from forks.

## 1. A user and a token for Berite

1. Make a Forgejo user for Berite, not an admin, and give it **Write** access to each repository Berite scans: as a collaborator, or through an organization team.
2. Signed in as that user, open **Settings → Applications** and select **New access token**:
    - **Token name:** `berite`.
    - **Repository and organization access:** **All** if any of the repositories is private, else **Public only**.
    - **repository:** **Read and write**, **issue:** **Read and write**, **user:** **Read**. Without pull request checks: **repository:** **Read** only.

    Select **Generate token** and copy it: Forgejo shows it once.

<a href="../../assets/screens/forgejo-token-light.webp"><img src="../../assets/screens/forgejo-token-light.webp#only-light" alt="Forgejo's new access token form: name berite, access All, issue and repository set to Read and write, user set to Read, every other permission No access"></a>
<a href="../../assets/screens/forgejo-token-dark.webp"><img src="../../assets/screens/forgejo-token-dark.webp#only-dark" alt="Forgejo's new access token form: name berite, access All, issue and repository set to Read and write, user set to Read, every other permission No access"></a>

A Forgejo token takes the same scopes as a [Gitea](gitea.md#1-a-user-and-a-token-for-berite) one. To clone only, `read:repository` is enough. For pull request checks: `write:repository` (for the commit status), `write:issue` (for the comment) and `read:user` (so Berite finds its own comment). `write:repository` also lets the token push, so give it only if you want the checks. The token stays on the worker; see [Tokens](index.md#tokens).

## 2. Settings

In `.env`, with your Forgejo's address (`https://host[:port]`, no path) and a new secret from `openssl rand -hex 32`:

```sh
COMPOSE_PROFILES=git
BERITE_GITEA_URL=https://forgejo.example.org
BERITE_GITEA_TOKEN=<the token>
BERITE_GITEA_WEBHOOK_SECRET=<the secret>
```

Then run `docker compose up -d`. **Repositories** now shows Gitea as connected once your Forgejo has accepted the token, with its webhook secret set. See [Configuration](../../run/configuration.md#repositories-and-pull-requests) for the rules of each setting. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](index.md#a-private-certificate-authority).

## 3. Register the repository

Paste its URL, for example `https://forgejo.example.org/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://forgejo.example.org/owner/repo"}`; see [Repositories](../../api/repos.md#register-a-repository).

## 4. The webhook

Add one **system webhook**, or one webhook per organization, not one per repository. Everyone who can see a webhook can read its secret, and with Berite's secret a repository admin could send fake events for every other registered repository.

1. Publish `/v1/hooks/gitea` as described in [Webhooks](../../api/webhooks.md#set-it-up). Forgejo uses the Gitea route.
2. As a Forgejo admin: **Site administration → Integrations → Webhooks**, then under **System webhooks**, **Add webhook → Forgejo**. For an organization instead: the organization's **Settings → Webhooks → Add webhook → Forgejo**.
3. Fill in:
    - **Target URL:** `https://berite.example.org/v1/hooks/gitea`
    - **HTTP method:** `POST`, **POST content type:** `application/json`
    - **Secret:** the value of `BERITE_GITEA_WEBHOOK_SECRET`
    - **Trigger on:** **Custom events…**, then **Push**, and under **Pull request events**, **Modification** and **Synchronized** (new commits on a pull request)
4. Select **Add webhook**.

<a href="../../assets/screens/forgejo-webhook-light.webp"><img src="../../assets/screens/forgejo-webhook-light.webp#only-light" alt="Forgejo's Add system webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push checked, and Modification and Synchronized checked under pull request events"></a>
<a href="../../assets/screens/forgejo-webhook-dark.webp"><img src="../../assets/screens/forgejo-webhook-dark.webp#only-dark" alt="Forgejo's Add system webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push checked, and Modification and Synchronized checked under pull request events"></a>

Forgejo refuses to deliver to private addresses by default. If Berite's webhook URL resolves to a LAN address, add Berite's IP address or network (CIDR), or `private`, to `ALLOWED_HOST_LIST` in the `[webhook]` section of Forgejo's `app.ini`. Our test Forgejo used `ALLOWED_HOST_LIST = private`.

The webhook's page lists each delivery under **Recent deliveries**, with Berite's answer on the **Response** tab: `202` and the scan's id when a scan is queued, `204` when there is nothing to do, and `401 {"error":"bad signature"}` when the secrets differ. See [Answers](../../api/webhooks.md#answers). Forgejo sends its signature and event in `X-Forgejo-Signature` and `X-Forgejo-Event` and copies them to the `X-Gitea-*` headers; Berite reads either.

<a href="../../assets/screens/forgejo-deliveries-light.webp"><img src="../../assets/screens/forgejo-deliveries-light.webp#only-light" alt="Forgejo's Recent deliveries with the newest open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:3,&quot;status&quot;:&quot;queued&quot;}"></a>
<a href="../../assets/screens/forgejo-deliveries-dark.webp"><img src="../../assets/screens/forgejo-deliveries-dark.webp#only-dark" alt="Forgejo's Recent deliveries with the newest open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:3,&quot;status&quot;:&quot;queued&quot;}"></a>

## On a pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment by Berite's user up to date, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks). After each new commit, Berite edits the same comment for the newest commit.

<a href="../../assets/screens/forgejo-pr-light.webp"><img src="../../assets/screens/forgejo-pr-light.webp#only-light" alt="A Forgejo pull request with two commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some checks failed, with berite: 2 new (2 critical/high), 375 open"></a>
<a href="../../assets/screens/forgejo-pr-dark.webp"><img src="../../assets/screens/forgejo-pr-dark.webp#only-dark" alt="A Forgejo pull request with two commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some checks failed, with berite: 2 new (2 critical/high), 375 open"></a>

When a code scanner's results are missing from the scan, the status is `error`, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks).

## Troubleshooting

| What you see | What to do |
|---|---|
| Every scan fails with `git_cert`, and no check is posted | Give Berite your CA: [A private certificate authority](index.md#a-private-certificate-authority). Then scan again. |
| Forgejo doesn't deliver to Berite's LAN address | Add it to `ALLOWED_HOST_LIST`, as in [4. The webhook](#4-the-webhook). |
| **Recent deliveries** show `401 {"error":"bad signature"}` | The secrets differ. Put the value of `BERITE_GITEA_WEBHOOK_SECRET` in the webhook's **Secret**. |
| **Recent deliveries** show `404` | `BERITE_GITEA_WEBHOOK_SECRET` is empty, so `/v1/hooks/gitea` doesn't exist. Set it, then run `docker compose up -d`. |
| A scan fails with `clone_failed` | `remote: Forbidden`: a private repository without a token, or a token that lacks the repository scope; see [1. A user and a token for Berite](#1-a-user-and-a-token-for-berite). `CONNECT tunnel failed, response 500`: git-proxy couldn't reach the host; check the host name in `BERITE_GITEA_URL`, DNS, and git-proxy's log. |
| The api or worker stops with a `BERITE_GITEA_URL`, `BERITE_GITEA_TOKEN` or `BERITE_GIT_CA_FILE` message | See [The worker or api doesn't start](../../run/troubleshooting.md#the-worker-or-api-doesnt-start). |

Other errors: [Troubleshooting](../../run/troubleshooting.md#a-scan-failed).
