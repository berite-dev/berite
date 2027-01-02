---
revision_date: 2027-01-02
---

# Use Berite

Berite's web app lives at `/app/` on your install, for example <http://berite.localhost:8080/app/>. An Admin sends you a link that works once: open it, choose a password, then sign in with your name and that password. [Accounts, roles and tokens](accounts.md) says what each role may do.

The app has these pages. The last four are for Admins only:

- **[Dashboard](dashboard.md):** the first page: what needs you, how much is open and where it is worst.
- **Findings:** one row per problem and the places it is in, with filters for asset, kind, severity, status and reachability.
- **Scans:** start a scan and see every past one.
- **Repositories:** the GitHub, GitLab, Gitea and Forgejo repositories Berite may clone.
- **Network:** every host your install can reach outside your network, and why.
- **[Integrations](integrations.md):** the tools Berite works with, such as your git server, board or chat, and whether each login works.
- **[Users](accounts.md#add-somebody):** who has an account, and which role.
- **[Log](accounts.md#the-log):** who signed in and who changed what.

**My account** is for everybody: your password, your [tokens](accounts.md#tokens-for-scripts-and-agents) and **Sign out everywhere**.

<a href="../assets/screens/dashboard-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/dashboard-mobile-light.webp 1.5x"><img src="../assets/screens/dashboard-light.webp#only-light" alt="The dashboard: 2 known exploited problems, 1 failed scan and Taiga need you, with the five checks below. 14 problems are open, 5 of them critical. A chart of the last 30 days: 113 findings fixed, 152 new. No scan is running or waiting, and the last four scans. A table of the five worst places, with web-portal (SBOM) on top"></picture></a>
<a href="../assets/screens/dashboard-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/dashboard-mobile-dark.webp 1.5x"><img src="../assets/screens/dashboard-dark.webp#only-dark" alt="The dashboard: 2 known exploited problems, 1 failed scan and Taiga need you, with the five checks below. 14 problems are open, 5 of them critical. A chart of the last 30 days: 113 findings fixed, 152 new. No scan is running or waiting, and the last four scans. A table of the five worst places, with web-portal (SBOM) on top"></picture></a>

## The menu

The menu is on the left. It has the pages and, under **Findings by kind**, a link to each kind of finding, such as **Secrets** or **Cloud**. Admins also have **Settings**, with **Integrations**, **Users** and **Log**. **Docs**, the theme, **My account** and **Sign out** are at the bottom.

<a href="../assets/screens/integrations-light.webp"><img src="../assets/screens/integrations-light.webp#only-light" alt="The open menu beside the Integrations page: Dashboard, Findings 15, Scans, Repositories 3 and Network, then Findings by kind with Dependencies 8, Code 2, Secrets 3, IaC 2, Cloud, DAST, Licenses and Crypto, then Settings with Integrations, where one tool needs attention, Users and Log, and at the bottom Docs, Theme, My account, Sign out and Fold menu"></a>
<a href="../assets/screens/integrations-dark.webp"><img src="../assets/screens/integrations-dark.webp#only-dark" alt="The open menu beside the Integrations page: Dashboard, Findings 15, Scans, Repositories 3 and Network, then Findings by kind with Dependencies 8, Code 2, Secrets 3, IaC 2, Cloud, DAST, Licenses and Crypto, then Settings with Integrations, where one tool needs attention, Users and Log, and at the bottom Docs, Theme, My account, Sign out and Fold menu"></a>

**What the numbers mean:**

- **Findings** and each kind: the open problems, not the places they are in. A vulnerable package in three repositories is one problem, so it counts once.
- **Scans:** how many are running or waiting now, for example **2 active**.
- **Repositories:** how many are registered.
- **Integrations:** how many tools need attention.

An entry without a number has nothing to count, or its number couldn't be loaded. When a scan ends, the numbers change by themselves, and so does the [dashboard](dashboard.md). An open list of findings doesn't: select **Findings** again to load it.

**Fold it:** select **Fold menu** at the bottom for more room, and **Open menu** to bring it back. Folded, it shows only the icons, without names and numbers: point at one to see its name. The menu starts open in a window at least 1300 pixels wide, and folded in a narrower one. Once you choose, this browser remembers it.

**On a phone,** a bar at the bottom has **Dashboard**, **Findings**, **Scans** and **Repositories**. **More** opens the whole menu, with the kinds, **My account**, **Sign out** and an Admin's other pages.

## Your first scan

Scanning a folder for the first time needs an Admin. After that, a Member can scan it again.

1. Ask your administrator where the scan root is. That is the only folder Berite may read code from.
2. Put your project in a folder under it, for example `myrepo`.
3. In **Scans**, pick **Directory**, type `myrepo` and select **Start scan**.
4. A small project is done in under a minute. Open the scan to see what it found, what it couldn't check and its exports.

From then on, the [dashboard](dashboard.md) shows what is open.

Everything you can do in the app, you can also do with the [API](../api/index.md).

## Pages in this section

- [Accounts, roles and tokens](accounts.md): who may do what, tokens for scripts, and the log.
- [The dashboard](dashboard.md): its five parts, and what its numbers count.
- [Scans](scans.md): what you can scan and what a scan reports.
- [What Berite checks](checks.md): the scanners and what each one looks for.
- [Findings](findings.md), [Triage](triage.md) and [Coverage gaps](coverage-gaps.md): reading and working through the results.
- [AI assist](ai-assist.md): ask a model you choose to explain a finding, suggest a fix or give a triage hint.
- [Integrations](integrations.md): what each state means, and how to get a tool to **Connected**.
- Project management: [Send to OpenProject](openproject.md) turns a finding into a work package in an OpenProject project, and [Send to Taiga](taiga.md) into an issue in a Taiga project.
- [Chat alerts and commands](chatops/index.md): an alert in Mattermost, Zulip or Matrix when a scan finds new critical or high findings, and scan status from chat.
- [Exports](exports.md): SBOM, SARIF and CSV files.
- [Repositories and pull requests](repositories/index.md) ([GitHub](repositories/github.md), [GitLab](repositories/gitlab.md), [Gitea](repositories/gitea.md), [Forgejo](repositories/forgejo.md)), [Web apps](web-apps.md), [Cloud accounts](cloud-accounts.md), [Container images](container-images.md), [Images from a container registry](registries.md) and [Scheduled rescans](rescans.md).
- [VMs](vms.md): check your Linux and Windows servers, which report to Berite themselves.
- [Import an SBOM](sbom-import.md): check the components of software you can't scan yourself.
- [Crypto findings](crypto.md): private keys, weak keys and expiring certificates in a container image.
- [VEX](vex.md): apply a vendor's or your own statements on which vulnerabilities affect you.
- [Connect a coding agent (MCP)](mcp.md): let Claude Code, Codex or another agent read and fix your findings.
