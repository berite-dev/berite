---
revision_date: 2027-01-02
---

# Gitea

Berite clones repositories from your Gitea. With a webhook, it scans every push and pull request, and sets a commit status and a comment on each pull request. [Repositories and pull requests](index.md) says what the check and the comment show. For Forgejo, see [Forgejo](forgejo.md).

Gitea must serve HTTPS. If its certificate comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](index.md#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local Gitea only"
    We tested Gitea against a local Gitea 28.4 container, never a Gitea on the internet. For these docs we ran every step below on it: the token page, the system webhook, the deliveries, a pull request with its commit status and comment, and the settings checks. Its certificate came from a throwaway private CA, then was self-signed. Not tested: other Gitea versions, Gitea behind a reverse proxy, and pull requests from forks.

## 1. A user and a token for Berite

1. Make a Gitea user for Berite, not an admin, and give it **Write** access to each repository Berite scans: as a collaborator, or through an organization team.
2. Signed in as that user, open **Settings → Applications** and fill in **Generate New Token**:
    - **Token Name:** `berite`.
    - **Repository and Organization Access:** **All** if any of the repositories is private, else **Public only**.
    - **repository:** **Read and Write**, **issue:** **Read and Write**, **user:** **Read**. Without pull request checks: **repository:** **Read** only.

    Select **Generate Token** and copy it: Gitea shows it once.

<a href="../../assets/screens/gitea-token-light.webp"><img src="../../assets/screens/gitea-token-light.webp#only-light" alt="Gitea's Generate New Token form: name berite, access All, issue and repository set to Read and Write, user set to Read, every other permission No Access"></a>
<a href="../../assets/screens/gitea-token-dark.webp"><img src="../../assets/screens/gitea-token-dark.webp#only-dark" alt="Gitea's Generate New Token form: name berite, access All, issue and repository set to Read and Write, user set to Read, every other permission No Access"></a>

To clone only, `read:repository` is enough. For pull request checks: `write:repository` (for the commit status), `write:issue` (for the comment) and `read:user` (so Berite finds its own comment). `write:repository` also lets the token push, so give it only if you want the checks. Only the worker can use the token; see [Tokens](index.md#tokens).

## 2. Save it in Berite

=== "In the browser"

    As an Admin, open **Integrations** and select **Set up** on the Gitea card. Type your Gitea's address, for example `https://gitea.example.org`. Paste the token, type your own password and select **Save and test**. After a few seconds it says **Connected, token accepted**. [Connect a Git server](index.md#connect-a-git-server) explains every field.

=== "In `.env`"

    For installs [without a key for saved logins](index.md#without-the-browser). With your Gitea's address (`https://host[:port]`, no path), the token and a new secret from `openssl rand -hex 32`:

    ```sh
    BERITE_GITEA_URL=https://gitea.example.org
    BERITE_GITEA_TOKEN=<the token>
    BERITE_GITEA_WEBHOOK_SECRET=<the secret>
    ```

    Then run `docker compose up -d`. See [Configuration](../../run/configuration.md#repositories-and-pull-requests) for the rules of each setting. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](index.md#a-private-certificate-authority).

## 3. Register the repository

Paste its URL, for example `https://gitea.example.org/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://gitea.example.org/owner/repo"}`; see [Repositories](../../api/repos.md#register-a-repository).

## 4. The webhook

Add one **system webhook**, or one webhook per organization, not one per repository. Everyone who can see a webhook can read its secret, and with Berite's secret a repository admin could send fake events for every other registered repository.

1. Under **Integrations**, open the server and select **Set up** beside **Webhook**. Type your own password and select **Make the secret**. Copy the address and the secret: Berite shows the secret only this once.
2. Publish this address as described in [Webhooks](../../api/webhooks.md#set-it-up). If you opened Berite at `localhost`, put its public name in front, for example `https://berite.example.org/v1/hooks/c/3`.
3. As a Gitea admin: **Site Administration → Integrations → Webhooks**, then under **System Webhooks**, **Add Webhook → Gitea**. For an organization instead: the organization's **Settings → Webhooks → Add Webhook → Gitea**.
4. Fill in:
    - **Target URL:** the address
    - **HTTP Method:** `POST`, **POST Content Type:** `application/json`
    - **Secret:** the secret
    - **Trigger On:** **Custom Events…**, then **Push**, **Pull Request** and **Pull Request Synchronized** (new commits on a pull request)
5. Select **Add Webhook**.

**With the login in `.env`,** or with a webhook you added before 0.18.0, the address is `https://berite.example.org/v1/hooks/gitea` and the secret is the value of `BERITE_GITEA_WEBHOOK_SECRET`. It [goes on working](../../api/webhooks.md#the-addresses-from-env).

The picture has the address of an install with `.env`.

<a href="../../assets/screens/gitea-webhook-light.webp"><img src="../../assets/screens/gitea-webhook-light.webp#only-light" alt="Gitea's Add System Webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push, Pull Request and Pull Request Synchronized checked"></a>
<a href="../../assets/screens/gitea-webhook-dark.webp"><img src="../../assets/screens/gitea-webhook-dark.webp#only-dark" alt="Gitea's Add System Webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push, Pull Request and Pull Request Synchronized checked"></a>

Gitea refuses to deliver to private addresses by default. If Berite's webhook URL resolves to a LAN address, add Berite's IP address or network (CIDR), or `private`, to `ALLOWED_HOST_LIST` in the `[security]` section of Gitea's `app.ini` (`[webhook]` before Gitea 28). A host name isn't enough for a private address. Our test Gitea used `ALLOWED_HOST_LIST = private`.

The webhook's page lists each delivery under **Recent Deliveries**, with Berite's answer on the **Response** tab: `202` and the scan's id when a scan is queued, `204` when there is nothing to do, for example a push to another branch, and `401 {"error":"bad signature"}` when the secrets differ. See [Answers](../../api/webhooks.md#answers).

<a href="../../assets/screens/gitea-deliveries-light.webp"><img src="../../assets/screens/gitea-deliveries-light.webp#only-light" alt="Gitea's Recent Deliveries with one delivery open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:4,&quot;status&quot;:&quot;queued&quot;}"></a>
<a href="../../assets/screens/gitea-deliveries-dark.webp"><img src="../../assets/screens/gitea-deliveries-dark.webp#only-dark" alt="Gitea's Recent Deliveries with one delivery open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:4,&quot;status&quot;:&quot;queued&quot;}"></a>

## On a pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment by Berite's user up to date, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks). Here the pull request adds a route that passes a query parameter to `eval`: the check failed with 2 new high findings. After each new commit, Berite edited the same comment for the newest commit.

<a href="../../assets/screens/gitea-pr-light.webp"><img src="../../assets/screens/gitea-pr-light.webp#only-light" alt="A Gitea pull request with three commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some required checks failed, with berite: 2 new (2 critical/high), 375 open"></a>
<a href="../../assets/screens/gitea-pr-dark.webp"><img src="../../assets/screens/gitea-pr-dark.webp#only-dark" alt="A Gitea pull request with three commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some required checks failed, with berite: 2 new (2 critical/high), 375 open"></a>

In Berite, the scan's heading ends with the pull request's number. Its **New in this scan** compares with the pull request's last scan, not with the default branch, so it can be 0 while the check counts 2 new.

<a href="../../assets/screens/scan-pr-light.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/scan-pr-mobile-light.webp 1.5x"><img src="../../assets/screens/scan-pr-light.webp#only-light" alt="Berite's scan page: Scan 5 of demo/NodeGoat@51caa43 #1, done, 375 open findings, 0 new in this scan, 0 fixed by this scan"></picture></a>
<a href="../../assets/screens/scan-pr-dark.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/scan-pr-mobile-dark.webp 1.5x"><img src="../../assets/screens/scan-pr-dark.webp#only-dark" alt="Berite's scan page: Scan 5 of demo/NodeGoat@51caa43 #1, done, 375 open findings, 0 new in this scan, 0 fixed by this scan"></picture></a>

When a code scanner's results are missing from the scan, the status is `error`, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks).

## Troubleshooting

| What you see | What to do |
|---|---|
| Every scan fails with `git_cert`, and no check is posted | Give Berite your CA: [A private certificate authority](index.md#a-private-certificate-authority). Then scan again. |
| Gitea doesn't deliver to Berite's LAN address | Add it to `ALLOWED_HOST_LIST`, as in [4. The webhook](#4-the-webhook). |
| **Recent Deliveries** show `401 {"error":"bad signature"}` | The secrets differ. [Make a new one](#4-the-webhook) and put it in the webhook's **Secret**. |
| **Recent Deliveries** show `404` | This address has no secret: the server was deleted or got another address, or its secret was never made. [Make one](#4-the-webhook), and compare the address. |
| A scan fails with `clone_failed` | `remote: Forbidden`: a private repository without a token, or a token that lacks the repository scope; see [1. A user and a token for Berite](#1-a-user-and-a-token-for-berite). `CONNECT tunnel failed, response 500`: git-proxy couldn't reach the host; check the server's address, DNS, and git-proxy's log. |
| The api or worker stops with a `BERITE_GITEA_URL`, `BERITE_GITEA_TOKEN` or `BERITE_GIT_CA_FILE` message | See [The worker or api doesn't start](../../run/troubleshooting.md#the-worker-or-api-doesnt-start). |

Other errors: [Troubleshooting](../../run/troubleshooting.md#a-scan-failed).
