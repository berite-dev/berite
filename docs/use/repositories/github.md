---
revision_date: 2027-01-02
---

# GitHub

Berite clones repositories from github.com. With a webhook, it scans every push and pull request, and sets a commit status and a comment on each pull request. [Repositories and pull requests](index.md) says what the check and the comment show.

!!! warning "Tested without a public webhook URL"
    We ran the token, the webhook's signed push and pull request events, the commit status and the comment on a private github.com repository, with Berite on Kubernetes. GitHub's own command-line tool relayed the events (`gh webhook forward`), so a delivery to a public URL through a reverse proxy isn't tested. Neither are pull requests from forks. AI hints in the comment were run against a fake GitHub API and a fake model only.

## 1. A token for Berite

Public repositories need no token. For private ones and for pull request checks, create a token for Berite only, with the least access that works: a fine-grained personal access token, for selected repositories only, with an expiry. Contents: read. For pull request checks, also Commit statuses: write and Pull requests: write. Never a classic token: its `repo` scope covers every repository you can reach.

Only the worker can use the token; see [Tokens](index.md#tokens).

## 2. Save it in Berite

=== "In the browser"

    As an Admin, open **Integrations** and select **Set up** on the GitHub card. Paste the token, type your own password and select **Save and test**. After a few seconds it says **Connected, token accepted**. [Connect a Git server](index.md#connect-a-git-server) explains every field.

=== "In `.env`"

    For installs [without a key for saved logins](index.md#without-the-browser). With the token and a new secret from `openssl rand -hex 32`:

    ```sh
    BERITE_GITHUB_TOKEN=<the token>
    BERITE_GITHUB_WEBHOOK_SECRET=<the secret>
    ```

    Then run `docker compose up -d`. See [Configuration](../../run/configuration.md#repositories-and-pull-requests) for the rules of each setting.

## 3. Register the repository

Paste its URL, for example `https://github.com/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://github.com/owner/repo"}`; see [Repositories](../../api/repos.md#register-a-repository).

## 4. The webhook

1. Under **Integrations**, open the server and select **Set up** beside **Webhook**. Type your own password and select **Make the secret**. Copy the address and the secret: Berite shows the secret only this once.
2. Publish this address as described in [Webhooks](../../api/webhooks.md#set-it-up). If you opened Berite at `localhost`, put its public name in front, for example `https://berite.example.org/v1/hooks/c/3`.
    If GitHub's deliveries come in through a reverse proxy, let it read each request body whole before it passes it on; see [Reverse proxy](../../run/security.md#reverse-proxy).
3. Add the webhook in GitHub:
    - **Payload URL:** the address
    - **Content type:** `application/json`
    - **Secret:** the secret
    - **Events:** **Pushes** and **Pull requests**

**With the login in `.env`,** or with a webhook you added before 0.18.0, the address is `https://berite.example.org/v1/hooks/github` and the secret is the value of `BERITE_GITHUB_WEBHOOK_SECRET`. It [goes on working](../../api/webhooks.md#the-addresses-from-env).

Berite checks each delivery's `X-Hub-Signature-256`. See [Answers](../../api/webhooks.md#answers) for what it answers.

## On a pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment up to date, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks). When a code scanner's results are missing from the scan, the status is `error`.

## Troubleshooting

| What you see | What to do |
|---|---|
| A scan fails with `clone_failed` and `remote: Forbidden` | A private repository without a token, or a token that lacks the repository scope. See [1. A token for Berite](#1-a-token-for-berite). |
| A scan fails with `clone_failed` and a certificate error | Something between Berite and github.com intercepts TLS. github.com never trusts a CA you add, so that can't help: find what intercepts the connection. |
| Deliveries get `401` | The secrets differ. [Make a new one](#4-the-webhook) and put it in the webhook's **Secret**. |
| Deliveries get `404` | This address has no secret: the server was deleted or got another address, or its secret was never made. [Make one](#4-the-webhook), and compare the address. |
| Deliveries get `429` with `Retry-After` | 4 other GitHub or Gitea deliveries were being read for the 5 seconds this one waited for its turn. See [Answers](../../api/webhooks.md#answers). |

Other errors: [Troubleshooting](../../run/troubleshooting.md#a-scan-failed).
