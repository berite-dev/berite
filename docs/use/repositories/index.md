---
revision_date: 2026-12-31
---

# Repositories and pull requests

Berite can clone a GitHub, GitLab, Gitea or Forgejo repository and scan any branch, tag or commit. With a webhook, it scans every push and every pull or merge request, and reports back on it.

This page covers what every provider shares. Each provider's page has its token, settings, webhook and troubleshooting: [GitHub](github.md), [GitLab](gitlab.md), [Gitea](gitea.md) and [Forgejo](forgejo.md).

Repository scans are off until your administrator turns on the `git` profile (`COMPOSE_PROFILES=git`). Without it, you can register a repository but its scans fail with `proxy_not_ready`.

## Register and scan

1. As an [Admin](../accounts.md#what-each-role-may-do), open **Repositories**, paste the URL, for example `https://github.com/owner/repo`, and select **Add repository**. Only `https://` URLs on github.com, your GitLab host or your Gitea or Forgejo host are accepted.
2. As a Member or more, open **Scans**, pick **Repository**, choose it, and type a branch, a tag or a commit. A commit must be its full 40-character sha; for a branch or tag whose name looks like a short sha, type `refs/heads/<name>` or `refs/tags/<name>`. Leave it empty for the default branch. If a name is both a branch and a tag, Berite scans the branch.

<a href="../../assets/screens/repos-light.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/repos-mobile-light.webp 1.5x"><img src="../../assets/screens/repos-light.webp#only-light" alt="The Repositories page: GitHub and GitLab not set up, Gitea connected because it accepts the token, with its webhook secret set, and three registered repositories: juice-shop/juice-shop and OWASP/NodeGoat on GitHub, not scanned yet, and demo/NodeGoat on Gitea, whose last scan 5 of pull request #1 is done"></picture></a>
<a href="../../assets/screens/repos-dark.webp"><picture><source media="(max-width: 600px)" srcset="../../assets/screens/repos-mobile-dark.webp 1.5x"><img src="../../assets/screens/repos-dark.webp#only-dark" alt="The Repositories page: GitHub and GitLab not set up, Gitea connected because it accepts the token, with its webhook secret set, and three registered repositories: juice-shop/juice-shop and OWASP/NodeGoat on GitHub, not scanned yet, and demo/NodeGoat on Gitea, whose last scan 5 of pull request #1 is done"></picture></a>

With the API: `POST /v1/repos {"url":"https://github.com/owner/repo"}`, then `POST /v1/scans {"repo_id":1,"ref":"main"}`. Public repositories need no token.

Each branch, tag or pull request keeps its own findings, so a scan of one never fixes or reopens another's. Removing a repository keeps its past scans and findings.

## Pull and merge request checks

When a webhook reports a pull request (GitHub, Gitea) or merge request (GitLab), Berite scans it and, if it has a token for that provider:

- sets one commit status named `berite`: pending while the scan runs (GitLab: running), then failed when the change brings a new critical or high finding that the default branch doesn't have, passed otherwise;
- keeps one summary comment up to date with the open and new findings by severity, and the top 5 new ones. A dependency finding starts with its advisory, for example `CVE-2021-23337`.

If posting them fails, for example because the provider can't be reached or its rate limit is used up, Berite tries again up to 7 times over about an hour: 30 s later, then after twice as long each time. A token the provider refuses (401 or 403) is not retried.

The comment also names what the change leaves unchecked, such as a broken lockfile or a file renamed to `*.min.js`, when the default branch has no such gap. That doesn't change the status; see [Coverage gaps](../coverage-gaps.md#pull-and-merge-requests).

New findings that the repository's `.beriteignore` ignored are counted in both and listed in the comment, but don't fail the check. The file comes from the branch the pull request targets, checked against the default branch's; see [Triage](../triage.md#pull-requests-use-the-target-branchs-file). New findings that [VEX](../vex.md#pull-requests-use-the-target-branchs-files) ignored are counted the same way, with VEX files also from the target branch.

A new commit cancels the request's scans of older commits that are still waiting or running; each of those commits gets the status for a canceled scan, and the request's comment keeps showing the newest commit's scan. Once the request is closed or merged, its scans that are still waiting or running are canceled and its open findings are marked fixed. Berite deletes the request's fixed findings 90 days after they were fixed, with their AI answers and tracker links; the issue in your tracker stays.

If a code scanner's results are missing from the scan (its report went over a limit, see [Coverage gaps](../coverage-gaps.md#code-not-checked), Opengrep didn't finish, or gosec could load none of the Go code), Berite can't vouch for the change. The status is then an error (GitHub and Gitea `error`, GitLab `failed`), which blocks a required check like a failed scan does. Its description names the tool first, for example `Bandit's results are missing (report had over 20000 findings); 0 new (0 critical/high), 0 open`, and the comment lists each such tool under **Not checked**. With the API, that tool is `null` in the scan's `sast_not_reported.by_tool`.

To set this up, your administrator publishes the webhook routes, sets a webhook secret and adds the webhook in GitHub, GitLab, Gitea or Forgejo. See [Webhooks](../../api/webhooks.md), and the page of your provider: [GitHub](github.md#4-the-webhook), [GitLab](gitlab.md#4-the-webhook), [Gitea](gitea.md#4-the-webhook) or [Forgejo](forgejo.md#4-the-webhook).

!!! warning "How we tested this"
    For GitHub, we ran it on a private github.com repository, with GitHub's command-line tool relaying the events instead of a public webhook URL; see [GitHub](github.md). For GitLab, Gitea and Forgejo we ran it against a local GitLab, Gitea and Forgejo; see [GitLab](gitlab.md#on-a-merge-request), [Gitea](gitea.md#on-a-pull-request) and [Forgejo](forgejo.md#on-a-pull-request).

### AI hints in the comment

With `BERITE_AI_PR_NOTES=on` (off by default, see [Configuration](../../run/configuration.md#ai-assist)), each of the top 5 new findings in the comment gets an **AI hint**: the [triage hint](../ai-assist.md#the-three-buttons) of the model your administrator set up for AI assist. It is a column of the **New findings** table, for example `AI (gemma4:e4b): likely a false positive. Only test data.`, and the line under the table says `AI hints are suggestions from gemma4:e4b; they don't change the check.`

- The status and the comment are posted first, as without hints. The worker then asks the model about each finding, one at a time, and edits the comment once the last answer is in.
- The hints never change the status: it depends on the findings only.
- A newer commit's scan replaces the comment as usual. Hints that arrive for an older commit are dropped.
- An answer the model already gave for the same finding, as last scanned, and the same model is reused without asking again.
- A failed or invalid answer shows `AI hint unavailable`. Once the [monthly cap](../ai-assist.md#the-monthly-cap) is reached, the line under the table says the hints are paused this month.

Here a pull request adds a route with 6 new code findings to a repository in which the scan also found secrets, so no code went to the model and each of the 5 hints is "unsure":

=== "Gitea"

    <a href="../../assets/screens/gitea-pr-ai-light.webp"><img src="../../assets/screens/gitea-pr-ai-light.webp#only-light" alt="Berite's comment on a Gitea pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../../assets/screens/gitea-pr-ai-dark.webp"><img src="../../assets/screens/gitea-pr-ai-dark.webp#only-dark" alt="Berite's comment on a Gitea pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

=== "Forgejo"

    <a href="../../assets/screens/forgejo-pr-ai-light.webp"><img src="../../assets/screens/forgejo-pr-ai-light.webp#only-light" alt="Berite's comment on a Forgejo pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../../assets/screens/forgejo-pr-ai-dark.webp"><img src="../../assets/screens/forgejo-pr-ai-dark.webp#only-dark" alt="Berite's comment on a Forgejo pull request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

=== "GitLab"

    <a href="../../assets/screens/gitlab-mr-ai-light.webp"><img src="../../assets/screens/gitlab-mr-ai-light.webp#only-light" alt="Berite's note on a GitLab merge request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>
    <a href="../../assets/screens/gitlab-mr-ai-dark.webp"><img src="../../assets/screens/gitlab-mr-ai-dark.webp#only-dark" alt="Berite's note on a GitLab merge request: 392 open findings, 6 new. The New findings table, top 5 of 6, lists 4 high and 1 medium code findings in app/routes/tools.js with an AI hint column. Each hint starts with AI (gemma4:e4b): unsure, and says the code from that line wasn't provided. Under the table: AI hints are suggestions from gemma4:e4b; they don't change the check."></a>

Each hint is plain text of about 120 characters at most. Berite removes links, images, HTML, `@` mentions and `#` and `!` references from it and escapes the rest, so a pull request whose code steers the model can't make the comment ping anyone, link anywhere or break its layout. It can still make the model say the wrong thing: read the code before you trust a hint, see [Answers are suggestions](../ai-assist.md#answers-are-suggestions).

What leaves is what the **Triage hint** button sends, for up to 5 findings of every scanned pull or merge request, without anyone selecting a button. That is why it has its own switch. See [What leaves your machine](../ai-assist.md#what-leaves-your-machine).

A pull request scan keeps no files, so the model gets the finding's facts and, for a code finding, its stored snippet, which was redacted when it was stored. If the scan also found a secret, no code is sent at all: the snippet could repeat the secret's value where no masking rule recognises it. A secret or IaC finding sends no code, so its hint is often "unsure".

!!! warning "Not verified yet"
    For GitHub we ran this against a fake GitHub API and a fake model only. For GitLab, Gitea and Forgejo we ran it on a local GitLab, Gitea and Forgejo with a fake model, and on Forgejo with a local model.

## Tokens

Create a token for Berite only, with the least access that works:

- **GitHub** (`BERITE_GITHUB_TOKEN`): a fine-grained personal access token, for selected repositories only, with an expiry. Contents: read. For pull request checks, also Commit statuses: write and Pull requests: write. Never a classic token: its `repo` scope covers every repository you can reach. See [GitHub](github.md#1-a-token-for-berite).
- **GitLab** (`BERITE_GITLAB_TOKEN`): a project access token (or group access token) with an expiry. To clone only: `read_repository`, with the Reporter role or higher. For merge request checks: `api` with the Developer role, which also clones; the Reporter role can't set the commit status. `api` also lets the token push through the API, so give it only if you want the checks. Never a personal access token. See [GitLab](gitlab.md#1-a-token-for-berite).
- **Gitea** (`BERITE_GITEA_TOKEN`): an access token of a user made for Berite, not an admin. `read:repository` to clone. For pull request checks: `write:repository` (for the commit status), `write:issue` (for the comment) and `read:user` (so Berite finds its own comment). `write:repository` also lets the token push, so give it only if you want the checks. See [Gitea](gitea.md#1-a-user-and-a-token-for-berite). A Forgejo token takes the same scopes; see [Forgejo](forgejo.md#1-a-user-and-a-token-for-berite).

The token stays on the worker. git reads it from a short-lived file next to the clone; it never shows up in URLs, logs, the API or the database.

When the worker starts, and after each repository scan, it asks the provider whether it knows the token. Without `BERITE_GITLAB_URL`, it asks gitlab.com only once a repository there is registered. **Repositories** and [Integrations](../integrations.md) show the answer:

| State | Meaning |
|---|---|
| **Connected** | The provider accepts the token. That doesn't prove that the token may read every repository: only a scan of a private one does. |
| **Needs attention** | The token is wrong, deleted or expired, or its user is blocked. Create a new one, put it in the setting named above and run `docker compose up -d`. Or the last clone of a repository failed. |
| **Not checked** | No clear answer yet. Check that `git` is in `COMPOSE_PROFILES`. |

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

Berite trusts this CA only for the hosts in `BERITE_GITLAB_URL` and `BERITE_GITEA_URL`, next to the public CAs, so a GitLab with a public certificate and a Gitea with a private one work together. github.com, the vulnerability data update and cloud scans never trust it. For gitlab.com, leave `BERITE_GITLAB_URL` empty: set to `https://gitlab.com`, gitlab.com would trust your CA too. See [Configuration](../../run/configuration.md#repositories-and-pull-requests) for the setting's rules, and [Troubleshooting](../../run/troubleshooting.md#the-worker-or-api-doesnt-start) if the worker doesn't start.

## Limits

A clone stops after 5 minutes (`clone_timeout`). A tree over 2 GiB or 300,000 files at that ref fails with `repo_too_large` before anything is checked out. Your administrator can raise both size limits.
