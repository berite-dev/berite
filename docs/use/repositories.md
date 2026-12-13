---
revision_date: 2026-12-13
---

# Repositories and pull requests

Berite can clone a GitHub, GitLab, Gitea or Forgejo repository and scan any branch, tag or commit. With a webhook, it scans every push and every pull or merge request, and reports back on it.

Repository scans are off until your administrator turns on the `git` profile (`COMPOSE_PROFILES=git`). Without it, you can register a repository but its scans fail with `clone_failed`.

## Register and scan

1. In **Repositories**, paste the URL, for example `https://github.com/owner/repo`, and select **Add repository**. Only `https://` URLs on github.com, your GitLab host or your Gitea or Forgejo host are accepted.
2. In **Scans**, pick **Repository**, choose it, and type a branch, a tag or a commit. A commit must be its full 40-character sha; for a branch or tag whose name looks like a short sha, type `refs/heads/<name>` or `refs/tags/<name>`. Leave it empty for the default branch. If a name is both a branch and a tag, Berite scans the branch.

<a href="../assets/screens/repos-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/repos-mobile-light.webp 1.5x"><img src="../assets/screens/repos-light.webp#only-light" alt="The Repositories page: GitHub and GitLab not connected, Gitea connected with webhooks on, and three registered repositories: juice-shop/juice-shop and OWASP/NodeGoat on GitHub, not scanned yet, and demo/NodeGoat on Gitea, whose last scan 5 of pull request #1 is done"></picture></a>
<a href="../assets/screens/repos-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/repos-mobile-dark.webp 1.5x"><img src="../assets/screens/repos-dark.webp#only-dark" alt="The Repositories page: GitHub and GitLab not connected, Gitea connected with webhooks on, and three registered repositories: juice-shop/juice-shop and OWASP/NodeGoat on GitHub, not scanned yet, and demo/NodeGoat on Gitea, whose last scan 5 of pull request #1 is done"></picture></a>

With the API: `POST /v1/repos {"url":"https://github.com/owner/repo"}`, then `POST /v1/scans {"repo_id":1,"ref":"main"}`. Public repositories need no token.

Each branch, tag or pull request keeps its own findings, so a scan of one never fixes or reopens another's. Removing a repository keeps its past scans and findings.

## Pull and merge request checks

When a webhook reports a pull request (GitHub, Gitea) or merge request (GitLab), Berite scans it and, if it has a token for that provider:

- sets one commit status named `berite`: failed when the change brings a new critical or high finding that the default branch doesn't have, passed otherwise;
- keeps one summary comment up to date with the open and new findings by severity, and the top 5 new ones.

New findings that the repository's `.beriteignore` ignored are counted in both and listed in the comment, but don't fail the check. The file comes from the branch the pull request targets, checked against the default branch's; see [Triage](triage.md#pull-requests-use-the-target-branchs-file). New findings that [VEX](vex.md#pull-requests-use-the-target-branchs-files) ignored are counted the same way, with VEX files also from the target branch.

A new commit cancels the request's scans of older commits that are still waiting or running; each of those commits gets the status for a canceled scan, and the request's comment keeps showing the newest commit's scan. Once the request is closed or merged, its open findings are marked fixed.

If a code scanner's results are missing from the scan (its report went over a limit, see [Coverage gaps](coverage-gaps.md#kinds-of-gap), Opengrep didn't finish, or gosec could load none of the Go code), Berite can't vouch for the change. The status is then an error (GitHub and Gitea `error`, GitLab `failed`), which blocks a required check like a failed scan does. Its description names the tool first, for example `Bandit's results are missing (report had over 20000 findings); 0 new (0 critical/high), 0 open`, and the comment lists each such tool under **Not checked**. With the API, that tool is `null` in the scan's `sast_not_reported.by_tool`.

To set this up, your administrator publishes the webhook routes, sets a webhook secret and adds the webhook in GitHub, GitLab, Gitea or Forgejo. See [Webhooks](../api/webhooks.md), and [GitLab on your own server](#gitlab-on-your-own-server), [Gitea](#gitea) and [Forgejo](#forgejo) below.

!!! warning "Not verified yet"
    For GitHub, the commit status and the comment need a real repository with a token and a public webhook URL. We haven't run that end to end for these docs. For GitLab, Gitea and Forgejo we ran it against a local GitLab, Gitea and Forgejo; see [On a GitLab merge request](#on-a-gitlab-merge-request), [On a Gitea pull request](#on-a-gitea-pull-request) and [On a Forgejo pull request](#on-a-forgejo-pull-request).

### AI hints in the comment

With `BERITE_AI_PR_NOTES=on` (off by default, see [Configuration](../run/configuration.md#ai-assist)), each of the top 5 new findings in the comment gets an **AI hint**: the [triage hint](ai-assist.md#the-three-buttons) of the model your administrator set up for AI assist. It is a column of the **New findings** table, for example `AI (gemma4:e4b): likely a false positive. Only test data.`, and the line under the table says `AI hints are suggestions from gemma4:e4b; they don't change the check.`

- The status and the comment are posted first, as without hints. The worker then asks the model about each finding, one at a time, and edits the comment once the last answer is in.
- The hints never change the status: it depends on the findings only.
- A newer commit's scan replaces the comment as usual. Hints that arrive for an older commit are dropped.
- An answer the model already gave for the same finding, as last scanned, and the same model is reused without asking again.
- A failed or invalid answer shows `AI hint unavailable`. Once the [monthly cap](ai-assist.md#the-monthly-cap) is reached, the line under the table says the hints are paused this month.

Here a pull request adds a route with 6 new code findings to a repository in which the scan also found secrets, so no code went to the model and each of the 5 hints is "unsure":

=== "Gitea"

    <a href="../assets/screens/gitea-pr-ai-light.webp"><img src="../assets/screens/gitea-pr-ai-light.webp#only-light" alt="Berite's comment on a Gitea pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../assets/screens/gitea-pr-ai-dark.webp"><img src="../assets/screens/gitea-pr-ai-dark.webp#only-dark" alt="Berite's comment on a Gitea pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

=== "Forgejo"

    <a href="../assets/screens/forgejo-pr-ai-light.webp"><img src="../assets/screens/forgejo-pr-ai-light.webp#only-light" alt="Berite's comment on a Forgejo pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../assets/screens/forgejo-pr-ai-dark.webp"><img src="../assets/screens/forgejo-pr-ai-dark.webp#only-dark" alt="Berite's comment on a Forgejo pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

=== "GitLab"

    <a href="../assets/screens/gitlab-mr-ai-light.webp"><img src="../assets/screens/gitlab-mr-ai-light.webp#only-light" alt="Berite's note on a GitLab merge request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../assets/screens/gitlab-mr-ai-dark.webp"><img src="../assets/screens/gitlab-mr-ai-dark.webp#only-dark" alt="Berite's note on a GitLab merge request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

Each hint is plain text of about 120 characters at most. Berite removes links, images, HTML, `@` mentions and `#` and `!` references from it and escapes the rest, so a pull request whose code steers the model can't make the comment ping anyone, link anywhere or break its layout. It can still make the model say the wrong thing: read the code before you trust a hint, see [Answers are suggestions](ai-assist.md#answers-are-suggestions).

What leaves is what the **Triage hint** button sends, for up to 5 findings of every scanned pull or merge request, without anyone selecting a button. That is why it has its own switch. See [What leaves your machine](ai-assist.md#what-leaves-your-machine).

A pull request scan keeps no files, so the model gets the finding's facts and, for a code finding, its stored snippet, which was redacted when it was stored. If the scan also found a secret, no code is sent at all: the snippet could repeat the secret's value where no masking rule recognises it. A secret or IaC finding sends no code, so its hint is often "unsure".

!!! warning "Not verified yet"
    For GitHub we ran this against a fake GitHub API and a fake model only. For GitLab, Gitea and Forgejo we ran it on a local GitLab, Gitea and Forgejo with a fake model, and on Forgejo with a local model.


## Tokens

Create a token for Berite only, with the least access that works:

- **GitHub** (`BERITE_GITHUB_TOKEN`): a fine-grained personal access token, for selected repositories only, with an expiry. Contents: read. For pull request checks, also Commit statuses: write and Pull requests: write. Never a classic token: its `repo` scope covers every repository you can reach.
- **GitLab** (`BERITE_GITLAB_TOKEN`): a project access token (or group access token) with an expiry. To clone only: `read_repository`, with the Reporter role or higher. For merge request checks: `api` with the Developer role, which also clones; the Reporter role can't set the commit status. `api` also lets the token push through the API, so give it only if you want the checks. Never a personal access token. See [GitLab on your own server](#gitlab-on-your-own-server).
- **Gitea** (`BERITE_GITEA_TOKEN`): an access token of a user made for Berite, not an admin. `read:repository` to clone. For pull request checks: `write:repository` (for the commit status), `write:issue` (for the comment) and `read:user` (so Berite finds its own comment). `write:repository` also lets the token push, so give it only if you want the checks. See [Gitea](#gitea). A Forgejo token takes the same scopes; see [Forgejo](#forgejo).

The token stays on the worker. git reads it from a short-lived file next to the clone; it never shows up in URLs, logs, the API or the database.

## GitLab on your own server

Berite uses gitlab.com until you name your own GitLab. If its certificate comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local GitLab only"
    We ran every step below on a local GitLab CE 19.6.3 container whose certificate came from a throwaway private CA: the project access token, the webhook and its recent events, the outbound allowlist, and a merge request with its commit status and comment, with a project access token and then a group access token. Not tested: other GitLab versions, GitLab behind a reverse proxy, and merge requests from forks.

### 1. A token for Berite

1. In the project, open **Settings → Access tokens** and select **Add new token**:
    - **Token name:** `berite`. GitLab makes a bot user with that name for the token, and Berite's comment shows it as the author.
    - **Expiration date:** GitLab proposes a date 30 days ahead.
    - **Select a role:** **Developer**.
    - **Select scopes:** **api**. It also clones. Without merge request checks, **read_repository** with the role **Reporter** is enough.

    Select **Create project access token** and copy it: GitLab shows it once.

For several projects in one group, a group access token with the same role and scope works too.

<a href="../assets/screens/gitlab-token-light.webp"><img src="../assets/screens/gitlab-token-light.webp#only-light" alt="GitLab's project access token form: name berite, an expiration date, role Developer, and only the api scope checked"></a>
<a href="../assets/screens/gitlab-token-dark.webp"><img src="../assets/screens/gitlab-token-dark.webp#only-dark" alt="GitLab's project access token form: name berite, an expiration date, role Developer, and only the api scope checked"></a>

### 2. GitLab settings

In `.env`, with your GitLab's address (`https://host[:port]`, no path), the token and a new secret from `openssl rand -hex 32`:

```sh
COMPOSE_PROFILES=git
BERITE_GITLAB_URL=https://gitlab.example.org
BERITE_GITLAB_TOKEN=<the token>
BERITE_GITLAB_WEBHOOK_SECRET=<the secret>
```

Then run `docker compose up -d`. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](#a-private-certificate-authority).

Register the repository with its URL, for example `https://gitlab.example.org/group/project`, in **Repositories**, or with `POST /v1/repos`; see [Repositories](../api/repos.md#register-a-repository).

### 3. The GitLab webhook

Add a webhook to each project Berite scans. GitLab doesn't show a saved secret token again, not even to the project's maintainers. Our GitLab CE had no group webhooks.

1. Publish `/v1/hooks/gitlab` as described in [Webhooks](../api/webhooks.md#set-it-up).
2. In the project: **Settings → Webhooks → Add new webhook**.
3. Fill in:
    - **URL:** `https://berite.example.org/v1/hooks/gitlab`
    - **Secret token (not recommended):** the value of `BERITE_GITLAB_WEBHOOK_SECRET`. GitLab sends it as `X-Gitlab-Token`, which is what Berite checks. Berite doesn't check the **Signing token** yet, so leave that empty, and ignore GitLab's advice to switch to it.
    - **Trigger:** **Push events** (all branches) and **Merge request events**.
4. Select **Add webhook**.

<a href="../assets/screens/gitlab-webhook-light.webp"><img src="../assets/screens/gitlab-webhook-light.webp#only-light" alt="GitLab's webhook form: URL https://berite.example.org/v1/hooks/gitlab, no signing token, an empty secret token field, and the triggers Push events for all branches and Merge request events checked"></a>
<a href="../assets/screens/gitlab-webhook-dark.webp"><img src="../assets/screens/gitlab-webhook-dark.webp#only-dark" alt="GitLab's webhook form: URL https://berite.example.org/v1/hooks/gitlab, no signing token, an empty secret token field, and the triggers Push events for all branches and Merge request events checked"></a>

GitLab refuses webhooks to private addresses by default. If Berite's webhook URL resolves to a LAN address, saving it fails with `Invalid url given`. A GitLab admin then opens **Admin area → Settings → Network → Outbound requests** and adds Berite's host name or IP address to **Local IP addresses and domain names that hooks and integrations can access**, or checks **Allow requests to the local network from webhooks and integrations**, and selects **Save changes**. Our test GitLab allowed the host name of its Berite. GitLab takes up to a minute to apply the change to deliveries: a push in that minute shows `URL is blocked: Requests to the local network are not allowed`.

The webhook's edit page lists each delivery under **Recent events**: `202` when a scan is queued, `204` when there is nothing to do, for example a push to another branch, `401` when the secret tokens differ, and `Error` when GitLab didn't send it. **View details** shows the request, Berite's answer such as `{"id":1,"status":"queued"}`, or GitLab's reason; **Resend Request** sends it again. See [Answers](../api/webhooks.md#answers).

<a href="../assets/screens/gitlab-deliveries-light.webp"><img src="../assets/screens/gitlab-deliveries-light.webp#only-light" alt="GitLab's Recent events for the webhook: push and merge request hooks answered 202, 204 and 401, and one push hook that ended in Error"></a>
<a href="../assets/screens/gitlab-deliveries-dark.webp"><img src="../assets/screens/gitlab-deliveries-dark.webp#only-dark" alt="GitLab's Recent events for the webhook: push and merge request hooks answered 202, 204 and 401, and one push hook that ended in Error"></a>

### On a GitLab merge request

Each scan of a merge request sets the commit status `berite` and keeps one comment by the token's bot user up to date, as described in [Pull and merge request checks](#pull-and-merge-request-checks). GitLab shows the status as a pipeline: here **Pipeline #5 failed**, with the job `berite` in the stage **external**. To block the merge until Berite's check passes, turn on **Settings → Merge requests → Pipelines must succeed**: the merge request then says **Merge blocked: 1 check failed**.

<a href="../assets/screens/gitlab-mr-light.webp"><img src="../assets/screens/gitlab-mr-light.webp#only-light" alt="A GitLab merge request. Pipeline #5 failed, its stage list open on the failed job berite in stage external, and Merge blocked: 1 check failed, Pipeline must succeed. Below, Berite's comment, edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js"></a>
<a href="../assets/screens/gitlab-mr-dark.webp"><img src="../assets/screens/gitlab-mr-dark.webp#only-dark" alt="A GitLab merge request. Pipeline #5 failed, its stage list open on the failed job berite in stage external, and Merge blocked: 1 check failed, Pipeline must succeed. Below, Berite's comment, edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js"></a>

If you switch to a token of another bot user, for example from a project to a group access token, Berite starts a new comment and leaves the old one as it was.

If Auto DevOps is on and GitLab has no runner, each push also starts an Auto DevOps pipeline whose jobs stay pending, and Berite's status joins it. These jobs aren't Berite's. A GitLab admin turns Auto DevOps off for every project in **Admin area → Settings → CI/CD → Continuous Integration and Deployment** by clearing **Default to Auto DevOps pipeline for all projects**.

## Gitea

Gitea must serve HTTPS. If its certificate comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local Gitea only"
    We tested Gitea against a local Gitea 28.4 container, never a Gitea on the internet. For these docs we ran every step below on it: the token page, the system webhook, the deliveries, a pull request with its commit status and comment, and the settings checks. Its certificate came from a throwaway private CA, then was self-signed. Not tested: other Gitea versions, Gitea behind a reverse proxy, and pull requests from forks.

### 1. A user and a token for Berite

1. Make a Gitea user for Berite, not an admin, and give it **Write** access to each repository Berite scans: as a collaborator, or through an organization team.
2. Signed in as that user, open **Settings → Applications** and fill in **Generate New Token**:
    - **Token Name:** `berite`.
    - **Repository and Organization Access:** **All** if any of the repositories is private, else **Public only**.
    - **repository:** **Read and Write**, **issue:** **Read and Write**, **user:** **Read**. Without pull request checks: **repository:** **Read** only.

    Select **Generate Token** and copy it: Gitea shows it once.

<a href="../assets/screens/gitea-token-light.webp"><img src="../assets/screens/gitea-token-light.webp#only-light" alt="Gitea's Generate New Token form: name berite, access All, issue and repository set to Read and Write, user set to Read, every other permission No Access"></a>
<a href="../assets/screens/gitea-token-dark.webp"><img src="../assets/screens/gitea-token-dark.webp#only-dark" alt="Gitea's Generate New Token form: name berite, access All, issue and repository set to Read and Write, user set to Read, every other permission No Access"></a>

### 2. Settings

In `.env`, with your Gitea's address (`https://host[:port]`, no path) and a new secret from `openssl rand -hex 32`:

```sh
COMPOSE_PROFILES=git
BERITE_GITEA_URL=https://gitea.example.org
BERITE_GITEA_TOKEN=<the token>
BERITE_GITEA_WEBHOOK_SECRET=<the secret>
```

Then run `docker compose up -d`. **Repositories** now lists Gitea as connected, with webhooks on. See [Configuration](../run/configuration.md#repositories-and-pull-requests) for the rules of each setting. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](#a-private-certificate-authority).

### 3. Register the repository

Paste its URL, for example `https://gitea.example.org/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://gitea.example.org/owner/repo"}`; see [Repositories](../api/repos.md#register-a-repository).

### 4. The webhook

Add one **system webhook**, or one webhook per organization, not one per repository. Everyone who can see a webhook can read its secret, and with Berite's secret a repository admin could send fake events for every other registered repository.

1. Publish `/v1/hooks/gitea` as described in [Webhooks](../api/webhooks.md#set-it-up).
2. As a Gitea admin: **Site Administration → Integrations → Webhooks**, then under **System Webhooks**, **Add Webhook → Gitea**. For an organization instead: the organization's **Settings → Webhooks → Add Webhook → Gitea**.
3. Fill in:
    - **Target URL:** `https://berite.example.org/v1/hooks/gitea`
    - **HTTP Method:** `POST`, **POST Content Type:** `application/json`
    - **Secret:** the value of `BERITE_GITEA_WEBHOOK_SECRET`
    - **Trigger On:** **Custom Events…**, then **Push**, **Pull Request** and **Pull Request Synchronized** (new commits on a pull request)
4. Select **Add Webhook**.

<a href="../assets/screens/gitea-webhook-light.webp"><img src="../assets/screens/gitea-webhook-light.webp#only-light" alt="Gitea's Add System Webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push, Pull Request and Pull Request Synchronized checked"></a>
<a href="../assets/screens/gitea-webhook-dark.webp"><img src="../assets/screens/gitea-webhook-dark.webp#only-dark" alt="Gitea's Add System Webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push, Pull Request and Pull Request Synchronized checked"></a>

Gitea refuses to deliver to private addresses by default. If Berite's webhook URL resolves to a LAN address, add Berite's IP address or network (CIDR), or `private`, to `ALLOWED_HOST_LIST` in the `[security]` section of Gitea's `app.ini` (`[webhook]` before Gitea 28). A host name isn't enough for a private address. Our test Gitea used `ALLOWED_HOST_LIST = private`.

The webhook's page lists each delivery under **Recent Deliveries**, with Berite's answer on the **Response** tab: `202` and the scan's id when a scan is queued, `204` when there is nothing to do, for example a push to another branch, and `401 {"error":"bad signature"}` when the secrets differ. See [Answers](../api/webhooks.md#answers).

<a href="../assets/screens/gitea-deliveries-light.webp"><img src="../assets/screens/gitea-deliveries-light.webp#only-light" alt="Gitea's Recent Deliveries with one delivery open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:4,&quot;status&quot;:&quot;queued&quot;}"></a>
<a href="../assets/screens/gitea-deliveries-dark.webp"><img src="../assets/screens/gitea-deliveries-dark.webp#only-dark" alt="Gitea's Recent Deliveries with one delivery open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:4,&quot;status&quot;:&quot;queued&quot;}"></a>

### On a Gitea pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment by Berite's user up to date, as described in [Pull and merge request checks](#pull-and-merge-request-checks). Here the pull request adds a route that passes a query parameter to `eval`: the check failed with 2 new high findings. After each new commit, Berite edited the same comment for the newest commit.

<a href="../assets/screens/gitea-pr-light.webp"><img src="../assets/screens/gitea-pr-light.webp#only-light" alt="A Gitea pull request with three commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some required checks failed, with berite: 2 new (2 critical/high), 375 open"></a>
<a href="../assets/screens/gitea-pr-dark.webp"><img src="../assets/screens/gitea-pr-dark.webp#only-dark" alt="A Gitea pull request with three commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some required checks failed, with berite: 2 new (2 critical/high), 375 open"></a>

In Berite, the scan's heading ends with the pull request's number. Its **New in this scan** compares with the pull request's last scan, not with the default branch, so it can be 0 while the check counts 2 new.

<a href="../assets/screens/scan-pr-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-pr-mobile-light.webp 1.5x"><img src="../assets/screens/scan-pr-light.webp#only-light" alt="Berite's scan page: Scan 5 of demo/NodeGoat@51caa43 #1, done, 375 open findings, 0 new in this scan, 0 fixed by this scan"></picture></a>
<a href="../assets/screens/scan-pr-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-pr-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-pr-dark.webp#only-dark" alt="Berite's scan page: Scan 5 of demo/NodeGoat@51caa43 #1, done, 375 open findings, 0 new in this scan, 0 fixed by this scan"></picture></a>

## Forgejo

Forgejo, a fork of Gitea, connects through Berite's Gitea settings and webhook route. **Repositories** lists it as Gitea. One Berite connects to one Gitea or one Forgejo, not both.

Forgejo must serve HTTPS. If its certificate comes from your own certificate authority (CA) or is self-signed, follow [A private certificate authority](#a-private-certificate-authority) too. Without that, every scan fails with `git_cert` and no check is posted.

!!! warning "Tested against a local Forgejo only"
    We ran every step below on a local Forgejo 17.0.2 container whose certificate came from a throwaway private CA: the token page, the system webhook, the deliveries, and a pull request with its commit status and comment. Not tested: other Forgejo versions, Forgejo behind a reverse proxy, and pull requests from forks.

### 1. A user and a token for Berite

1. Make a Forgejo user for Berite, not an admin, and give it **Write** access to each repository Berite scans: as a collaborator, or through an organization team.
2. Signed in as that user, open **Settings → Applications** and select **New access token**:
    - **Token name:** `berite`.
    - **Repository and organization access:** **All** if any of the repositories is private, else **Public only**.
    - **repository:** **Read and write**, **issue:** **Read and write**, **user:** **Read**. Without pull request checks: **repository:** **Read** only.

    Select **Generate token** and copy it: Forgejo shows it once.

<a href="../assets/screens/forgejo-token-light.webp"><img src="../assets/screens/forgejo-token-light.webp#only-light" alt="Forgejo's new access token form: name berite, access All, issue and repository set to Read and write, user set to Read, every other permission No access"></a>
<a href="../assets/screens/forgejo-token-dark.webp"><img src="../assets/screens/forgejo-token-dark.webp#only-dark" alt="Forgejo's new access token form: name berite, access All, issue and repository set to Read and write, user set to Read, every other permission No access"></a>

### 2. Settings

In `.env`, with your Forgejo's address (`https://host[:port]`, no path) and a new secret from `openssl rand -hex 32`:

```sh
COMPOSE_PROFILES=git
BERITE_GITEA_URL=https://forgejo.example.org
BERITE_GITEA_TOKEN=<the token>
BERITE_GITEA_WEBHOOK_SECRET=<the secret>
```

Then run `docker compose up -d`. **Repositories** now lists Gitea as connected, with webhooks on. See [Configuration](../run/configuration.md#repositories-and-pull-requests) for the rules of each setting. With a certificate from your own CA, add `BERITE_GIT_CA_FILE` as in [A private certificate authority](#a-private-certificate-authority).

### 3. Register the repository

Paste its URL, for example `https://forgejo.example.org/owner/repo`, in **Repositories**. With the API: `POST /v1/repos {"url":"https://forgejo.example.org/owner/repo"}`; see [Repositories](../api/repos.md#register-a-repository).

### 4. The webhook

Add one **system webhook**, or one webhook per organization, not one per repository. Everyone who can see a webhook can read its secret, and with Berite's secret a repository admin could send fake events for every other registered repository.

1. Publish `/v1/hooks/gitea` as described in [Webhooks](../api/webhooks.md#set-it-up). Forgejo uses the Gitea route.
2. As a Forgejo admin: **Site administration → Integrations → Webhooks**, then under **System webhooks**, **Add webhook → Forgejo**. For an organization instead: the organization's **Settings → Webhooks → Add webhook → Forgejo**.
3. Fill in:
    - **Target URL:** `https://berite.example.org/v1/hooks/gitea`
    - **HTTP method:** `POST`, **POST content type:** `application/json`
    - **Secret:** the value of `BERITE_GITEA_WEBHOOK_SECRET`
    - **Trigger on:** **Custom events…**, then **Push**, and under **Pull request events**, **Modification** and **Synchronized** (new commits on a pull request)
4. Select **Add webhook**.

<a href="../assets/screens/forgejo-webhook-light.webp"><img src="../assets/screens/forgejo-webhook-light.webp#only-light" alt="Forgejo's Add system webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push checked, and Modification and Synchronized checked under pull request events"></a>
<a href="../assets/screens/forgejo-webhook-dark.webp"><img src="../assets/screens/forgejo-webhook-dark.webp#only-dark" alt="Forgejo's Add system webhook form: target URL https://berite.example.org/v1/hooks/gitea, POST, application/json, an empty secret field, and custom events with Push checked, and Modification and Synchronized checked under pull request events"></a>

Forgejo refuses to deliver to private addresses by default. If Berite's webhook URL resolves to a LAN address, add Berite's IP address or network (CIDR), or `private`, to `ALLOWED_HOST_LIST` in the `[webhook]` section of Forgejo's `app.ini`. Our test Forgejo used `ALLOWED_HOST_LIST = private`.

The webhook's page lists each delivery under **Recent deliveries**, with Berite's answer on the **Response** tab: `202` and the scan's id when a scan is queued, `204` when there is nothing to do, and `401 {"error":"bad signature"}` when the secrets differ. See [Answers](../api/webhooks.md#answers). Forgejo sends its signature and event in `X-Forgejo-Signature` and `X-Forgejo-Event` and copies them to the `X-Gitea-*` headers; Berite reads either.

<a href="../assets/screens/forgejo-deliveries-light.webp"><img src="../assets/screens/forgejo-deliveries-light.webp#only-light" alt="Forgejo's Recent deliveries with the newest open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:3,&quot;status&quot;:&quot;queued&quot;}"></a>
<a href="../assets/screens/forgejo-deliveries-dark.webp"><img src="../assets/screens/forgejo-deliveries-dark.webp#only-dark" alt="Forgejo's Recent deliveries with the newest open on the Response tab: status 202, Berite's response headers, and the body {&quot;id&quot;:3,&quot;status&quot;:&quot;queued&quot;}"></a>

### On a Forgejo pull request

Each scan of a pull request sets the commit status `berite` and keeps one comment by Berite's user up to date, as described in [Pull and merge request checks](#pull-and-merge-request-checks). After each new commit, Berite edits the same comment for the newest commit.

<a href="../assets/screens/forgejo-pr-light.webp"><img src="../assets/screens/forgejo-pr-light.webp#only-light" alt="A Forgejo pull request with two commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some checks failed, with berite: 2 new (2 critical/high), 375 open"></a>
<a href="../assets/screens/forgejo-pr-dark.webp"><img src="../assets/screens/forgejo-pr-dark.webp#only-dark" alt="A Forgejo pull request with two commits. Berite's comment, marked edited, says it scanned the newest commit: 375 open findings, 2 new, both high, with a table by severity and the 2 new code findings in app/routes/calc.js. The checks box says Some checks failed, with berite: 2 new (2 critical/high), 375 open"></a>

## A private certificate authority

If your GitLab, Gitea or Forgejo has an HTTPS certificate from your own certificate authority (CA), or a self-signed one, Berite refuses it until you give it that CA. Until then, every scan of it fails with `git_cert` and no check is posted. Your administrator sets this up once:

1. Get the CA certificate as a PEM file, a text file that starts with `-----BEGIN CERTIFICATE-----`, from whoever issued the server's certificate. For a self-signed certificate, use the certificate itself. If the server doesn't send its intermediate certificates, add them to the same file. With both a GitLab and a Gitea or Forgejo on different CAs, put both CAs in the file. Put certificates only in it, never the CA's private key: Berite refuses a file that holds a key, and some PKI tools write the key and the certificate into one `.pem` file.
2. Copy it to the Berite server, for example to `/etc/berite/git-ca.pem`, and make it readable: `chmod 644 /etc/berite/git-ca.pem`. A CA certificate is public, so that is safe. Write the path plainly, without `..` or `.` in it: Berite refuses any other path at startup.
3. Check it against your server from the Berite server:

    ```sh
    curl -sS -o /dev/null -w '%{http_code}\n' --cacert /etc/berite/git-ca.pem https://gitea.example.org/
    ```

    It prints a status such as `200`, or `302` from a GitLab, which sends you to its sign-in page. With the wrong CA, curl says `curl: (60) SSL certificate OpenSSL verify result: unable to get local issuer certificate (20)`.

4. In `.env`, add `BERITE_GIT_CA_FILE=/etc/berite/git-ca.pem`, then run `docker compose up -d`. Compose recreates `docker-guard` and `worker`. If you later change the file but not its path, run `docker compose restart worker`.
5. Scan the repository again: a scan that failed with `git_cert` isn't retried.

Berite trusts this CA only for the hosts in `BERITE_GITLAB_URL` and `BERITE_GITEA_URL`, next to the public CAs, so a GitLab with a public certificate and a Gitea with a private one work together. github.com, the vulnerability data update and cloud scans never trust it. For gitlab.com, leave `BERITE_GITLAB_URL` empty: set to `https://gitlab.com`, gitlab.com would trust your CA too. See [Configuration](../run/configuration.md#repositories-and-pull-requests) for the setting's rules, and [Troubleshooting](../run/troubleshooting.md#the-worker-or-api-doesnt-start) if the worker doesn't start.

## Limits

A clone stops after 5 minutes (`clone_timeout`). A tree over 2 GiB or 300,000 files at that ref fails with `repo_too_large` before anything is checked out. Your administrator can raise both size limits.
