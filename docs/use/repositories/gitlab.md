---
revision_date: 2027-01-02
---

# GitLab

Berite clones repositories from gitlab.com or your own GitLab. With a webhook, it scans every push and merge request, and sets a commit status and a comment on each merge request. [Repositories and pull requests](index.md) says what the check and the comment show.

If the certificate of your own GitLab comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](index.md#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local GitLab only"
    We ran every step below on a local GitLab CE 19.6.3 container whose certificate came from a throwaway private CA: the project access token, the webhook and its recent events, the outbound allowlist, and a merge request with its commit status and comment, with a project access token and then a group access token. Not tested: other GitLab versions, GitLab behind a reverse proxy, and merge requests from forks.

## 1. A token for Berite

1. In the project, open **Settings → Access tokens** and select **Add new token**:
    - **Token name:** `berite`. GitLab makes a bot user with that name for the token, and Berite's comment shows it as the author.
    - **Expiration date:** GitLab proposes a date 30 days ahead.
    - **Select a role:** **Developer**.
    - **Select scopes:** **api**. It also clones. Without merge request checks, **read_repository** with the role **Reporter** is enough.

    Select **Create project access token** and copy it: GitLab shows it once.

For several projects in one group, a group access token with the same role and scope works too. A deploy token doesn't: it needs its own user name, which Berite can't send.

<a href="../../assets/screens/gitlab-token-light.webp"><img src="../../assets/screens/gitlab-token-light.webp#only-light" alt="GitLab's project access token form: name berite, an expiration date, role Developer, and only the api scope checked"></a>
<a href="../../assets/screens/gitlab-token-dark.webp"><img src="../../assets/screens/gitlab-token-dark.webp#only-dark" alt="GitLab's project access token form: name berite, an expiration date, role Developer, and only the api scope checked"></a>

To clone only, `read_repository` with the Reporter role or higher is enough. For merge request checks, use `api` with the Developer role: the Reporter role can't set the commit status. `api` also lets the token push through the API, so give it only if you want the checks. Never a personal access token. Only the worker can use the token; see [Tokens](index.md#tokens).

## 2. Save it in Berite

=== "In the browser"

    As an Admin, open **Integrations** and select **Set up** on the GitLab card. Type your GitLab's address, for example `https://gitlab.example.org`, or leave `https://gitlab.com`. Paste the token, type your own password and select **Save and test**. After a few seconds it says **Connected, token accepted**. [Connect a Git server](index.md#connect-a-git-server) explains every field.

=== "In `.env`"

    For installs [without a key for saved logins](index.md#without-the-browser). With your GitLab's address (`https://host[:port]`, no path), the token and a new secret from `openssl rand -hex 32`. For gitlab.com, leave the address out:

    ```sh
    BERITE_GITLAB_URL=https://gitlab.example.org
    BERITE_GITLAB_TOKEN=<the token>
    BERITE_GITLAB_WEBHOOK_SECRET=<the secret>
    ```

    Then run `docker compose up -d`. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](index.md#a-private-certificate-authority).

## 3. Register the repository

Register the repository with its URL, for example `https://gitlab.example.org/group/project`, in **Repositories**, or with `POST /v1/repos`; see [Repositories](../../api/repos.md#register-a-repository).

## 4. The webhook

Add a webhook to each project Berite scans. GitLab doesn't show a saved secret token again, not even to the project's maintainers. Our GitLab CE had no group webhooks.

1. Under **Integrations**, open the server and select **Set up** beside **Webhook**. Type your own password and select **Make the secret**. Copy the address and the secret: Berite shows the secret only this once.
2. Publish this address as described in [Webhooks](../../api/webhooks.md#set-it-up). If you opened Berite at `localhost`, put its public name in front, for example `https://berite.example.org/v1/hooks/c/3`.
3. In the project: **Settings → Webhooks → Add new webhook**.
4. Fill in:
    - **URL:** the address
    - **Secret token (not recommended):** the secret. GitLab sends it as `X-Gitlab-Token`, which is what Berite checks. Berite doesn't check the **Signing token** yet, so leave that empty, and ignore GitLab's advice to switch to it.
    - **Trigger:** **Push events** (all branches) and **Merge request events**.
5. Select **Add webhook**.

**With the login in `.env`,** or with a webhook you added before 0.18.0, the address is `https://berite.example.org/v1/hooks/gitlab` and the secret is the value of `BERITE_GITLAB_WEBHOOK_SECRET`. It [goes on working](../../api/webhooks.md#the-addresses-from-env).

The picture has the address of an install with `.env`.

<a href="../../assets/screens/gitlab-webhook-light.webp"><img src="../../assets/screens/gitlab-webhook-light.webp#only-light" alt="GitLab's webhook form: URL https://berite.example.org/v1/hooks/gitlab, no signing token, an empty secret token field, and the triggers Push events for all branches and Merge request events checked"></a>
<a href="../../assets/screens/gitlab-webhook-dark.webp"><img src="../../assets/screens/gitlab-webhook-dark.webp#only-dark" alt="GitLab's webhook form: URL https://berite.example.org/v1/hooks/gitlab, no signing token, an empty secret token field, and the triggers Push events for all branches and Merge request events checked"></a>

GitLab refuses webhooks to private addresses by default. If Berite's webhook URL resolves to a LAN address, saving it fails with `Invalid url given`. A GitLab admin then opens **Admin area → Settings → Network → Outbound requests** and adds Berite's host name or IP address to **Local IP addresses and domain names that hooks and integrations can access**, or checks **Allow requests to the local network from webhooks and integrations**, and selects **Save changes**. Our test GitLab allowed the host name of its Berite. GitLab takes up to a minute to apply the change to deliveries: a push in that minute shows `URL is blocked: Requests to the local network are not allowed`.

The webhook's edit page lists each delivery under **Recent events**: `202` when a scan is queued, `204` when there is nothing to do, for example a push to another branch, `401` when the secret tokens differ, and `Error` when GitLab didn't send it. **View details** shows the request, Berite's answer such as `{"id":1,"status":"queued"}`, or GitLab's reason; **Resend Request** sends it again. See [Answers](../../api/webhooks.md#answers).

<a href="../../assets/screens/gitlab-deliveries-light.webp"><img src="../../assets/screens/gitlab-deliveries-light.webp#only-light" alt="GitLab's Recent events for the webhook: push and merge request hooks answered 202, 204 and 401, and one push hook that ended in Error"></a>
<a href="../../assets/screens/gitlab-deliveries-dark.webp"><img src="../../assets/screens/gitlab-deliveries-dark.webp#only-dark" alt="GitLab's Recent events for the webhook: push and merge request hooks answered 202, 204 and 401, and one push hook that ended in Error"></a>

## On a merge request

Each scan of a merge request sets the commit status `berite` and keeps one comment by the token's bot user up to date, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks). GitLab shows the status as a pipeline: here **Pipeline #5 failed**, with the job `berite` in the stage **external**. To block the merge until Berite's check passes, turn on **Settings → Merge requests → Pipelines must succeed**: the merge request then says **Merge blocked: 1 check failed**.

<a href="../../assets/screens/gitlab-mr-light.webp"><img src="../../assets/screens/gitlab-mr-light.webp#only-light" alt="A GitLab merge request. Pipeline #5 failed, its stage list open on the failed job berite in stage external, and Merge blocked: 1 check failed, Pipeline must succeed. Below, Berite's comment, edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js"></a>
<a href="../../assets/screens/gitlab-mr-dark.webp"><img src="../../assets/screens/gitlab-mr-dark.webp#only-dark" alt="A GitLab merge request. Pipeline #5 failed, its stage list open on the failed job berite in stage external, and Merge blocked: 1 check failed, Pipeline must succeed. Below, Berite's comment, edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js"></a>

If you switch to a token of another bot user, for example from a project to a group access token, Berite starts a new comment and leaves the old one as it was.

When a code scanner's results are missing from the scan, the status is `failed`, as described in [Pull and merge request checks](index.md#pull-and-merge-request-checks).

## Troubleshooting

| What you see | What to do |
|---|---|
| Every scan fails with `git_cert`, and no check is posted | Give Berite your CA: [A private certificate authority](index.md#a-private-certificate-authority). Then scan again. |
| Saving the webhook fails with `Invalid url given`, or a push shows `URL is blocked: Requests to the local network are not allowed` | Let GitLab call Berite's LAN address, as in [4. The webhook](#4-the-webhook). GitLab takes up to a minute to apply the change. |
| **Recent events** show `401` | The secrets differ. [Make a new one](#4-the-webhook) and put it in **Secret token (not recommended)**. |
| **Recent events** show `404` | This address has no secret: the server was deleted or got another address, or its secret was never made. [Make one](#4-the-webhook), and compare the address. |
| A scan fails with `clone_failed` and `remote: Forbidden` | A private repository without a token, or a token that lacks the repository scope. See [1. A token for Berite](#1-a-token-for-berite). |
| Each push also starts pipeline jobs that stay pending | See below. |

If Auto DevOps is on and GitLab has no runner, each push also starts an Auto DevOps pipeline whose jobs stay pending, and Berite's status joins it. These jobs aren't Berite's. A GitLab admin turns Auto DevOps off for every project in **Admin area → Settings → CI/CD → Continuous Integration and Deployment** by clearing **Default to Auto DevOps pipeline for all projects**.

Other errors: [Troubleshooting](../../run/troubleshooting.md#a-scan-failed).
