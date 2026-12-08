---
revision_date: 2026-12-03
---

# Repositories and pull requests

Berite can clone a GitHub or GitLab repository and scan any branch, tag or commit. With a webhook, it scans every push and every pull or merge request, and reports back on it.

Repository scans are off until your administrator turns on the `git` profile (`COMPOSE_PROFILES=git`). Without it, you can register a repository but its scans fail with `clone_failed`.

## Register and scan

1. In **Repositories**, paste the URL, for example `https://github.com/owner/repo`, and select **Add repository**. Only `https://` URLs on github.com or your GitLab host are accepted.
2. In **Scans**, pick **Repository**, choose it, and type a branch or commit. Leave it empty for the default branch. If a name is both a branch and a tag, Berite scans the branch.

<a href="../assets/screens/repos-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/repos-mobile-light.webp 1.5x"><img src="../assets/screens/repos-light.webp#only-light" alt="The Repositories page: the GitHub and GitLab providers with their token and webhook state, and two registered GitHub repositories, juice-shop and NodeGoat"></picture></a>
<a href="../assets/screens/repos-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/repos-mobile-dark.webp 1.5x"><img src="../assets/screens/repos-dark.webp#only-dark" alt="The Repositories page: the GitHub and GitLab providers with their token and webhook state, and two registered GitHub repositories, juice-shop and NodeGoat"></picture></a>

With the API: `POST /v1/repos {"url":"https://github.com/owner/repo"}`, then `POST /v1/scans {"repo_id":1,"ref":"main"}`. Public repositories need no token.

Each branch, tag or pull request keeps its own findings, so a scan of one never fixes or reopens another's. Removing a repository keeps its past scans and findings.

## Pull and merge request checks

When a webhook reports a pull request (GitHub) or merge request (GitLab), Berite scans it and, if it has a token for that provider:

- sets one commit status named `berite`: failed when the change brings a new critical or high finding that the default branch doesn't have, passed otherwise;
- keeps one summary comment up to date with the open and new findings by severity, and the top 5 new ones.

New findings that the repository's `.beriteignore` ignored are counted in both and listed in the comment, but don't fail the check. The file comes from the branch the pull request targets, checked against the default branch's; see [Triage](triage.md#pull-requests-use-the-target-branchs-file). New findings that [VEX](vex.md#pull-requests-use-the-target-branchs-files) ignored are counted the same way, with VEX files also from the target branch.

A new commit cancels the request's scans of older commits that are still waiting or running; each of those commits gets the status for a canceled scan, and the request's comment keeps showing the newest commit's scan. Once the request is closed or merged, its open findings are marked fixed.

If a code scanner's results are missing from the scan (its report went over a limit, see [Coverage gaps](coverage-gaps.md#kinds-of-gap), Opengrep didn't finish, or gosec could load none of the Go code), Berite can't vouch for the change. The status is then an error (GitHub `error`, GitLab `failed`), which blocks a required check like a failed scan does. Its description names the tool first, for example `Bandit's results are missing (report had over 20000 findings); 0 new (0 critical/high), 0 open`, and the comment lists each such tool under **Not checked**. With the API, that tool is `null` in the scan's `sast_not_reported.by_tool`.

To set this up, your administrator publishes the two webhook routes, sets a webhook secret and adds the webhook in GitHub or GitLab. See [Webhooks](../api/webhooks.md).

!!! warning "Not verified yet"
    The commit status and the comment need a real GitHub or GitLab repository with a token and a public webhook URL. We haven't run that end to end for these docs.

## Tokens

Create a token for Berite only, with the least access that works:

- **GitHub** (`BERITE_GITHUB_TOKEN`): a fine-grained personal access token, for selected repositories only, with an expiry. Contents: read. For pull request checks, also Commit statuses: write and Pull requests: write. Never a classic token: its `repo` scope covers every repository you can reach.
- **GitLab** (`BERITE_GITLAB_TOKEN`): a project access token (or group access token) with the Developer role and an expiry. `read_repository` to clone; add `api` only for merge request checks. Never a personal access token.

The token stays on the worker. git reads it from a short-lived file next to the clone; it never shows up in URLs, logs, the API or the database.

## Limits

A clone stops after 5 minutes (`clone_timeout`). A tree over 2 GiB or 300,000 files at that ref fails with `repo_too_large` before anything is checked out. Your administrator can raise both size limits.
