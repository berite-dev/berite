---
revision_date: 2026-12-28
---

# Use Berite

Berite's web app lives at `/app/` on your install, for example <http://127.0.0.1:8080/app/>. Sign in with the API token your administrator gave you (`BERITE_API_TOKEN`). The token stays in that browser tab and is gone when you close it.

The app has four pages:

- **Scans:** start a scan and see every past one.
- **Findings:** one row per problem and the places it is in, with filters for asset, kind, severity, status and reachability.
- **Repositories:** the GitHub, GitLab, Gitea and Forgejo repositories Berite may clone.
- **Network:** every host your install can reach outside your network, and why.

<a href="../assets/screens/hero-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/hero-mobile-light.webp 1.5x"><img src="../assets/screens/hero-light.webp#only-light" alt="The Findings page of the app: the page menu, open problems counted by severity, the Filters button, the list of problems and the places of the selected one"></picture></a>
<a href="../assets/screens/hero-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/hero-mobile-dark.webp 1.5x"><img src="../assets/screens/hero-dark.webp#only-dark" alt="The Findings page of the app: the page menu, open problems counted by severity, the Filters button, the list of problems and the places of the selected one"></picture></a>

## Your first scan

1. Ask your administrator where the scan root is. That is the only folder Berite may read code from.
2. Put your project in a folder under it, for example `myrepo`.
3. In **Scans**, pick **Directory**, type `myrepo` and select **Start scan**.
4. A small project is done in under a minute. Open the scan to see what it found, what it couldn't check and its exports.

Everything you can do in the app, you can also do with the [API](../api/index.md).

## Pages in this section

- [Scans](scans.md): what you can scan and what a scan reports.
- [What Berite checks](checks.md): the scanners and what each one looks for.
- [Findings](findings.md), [Triage](triage.md) and [Coverage gaps](coverage-gaps.md): reading and working through the results.
- [AI assist](ai-assist.md): ask a model you choose to explain a finding, suggest a fix or give a triage hint.
- Project management: [Send to OpenProject](openproject.md) turns a finding into a work package in an OpenProject project, and [Send to Taiga](taiga.md) into an issue in a Taiga project.
- [Chat alerts and commands](chatops/index.md): an alert in Mattermost, Zulip or Matrix when a scan finds new critical or high findings, and scan status from chat.
- [Exports](exports.md): SBOM, SARIF and CSV files.
- [Repositories and pull requests](repositories/index.md) ([GitHub](repositories/github.md), [GitLab](repositories/gitlab.md), [Gitea](repositories/gitea.md), [Forgejo](repositories/forgejo.md)), [Web apps](web-apps.md), [Cloud accounts](cloud-accounts.md), [Container images](container-images.md) and [Scheduled rescans](rescans.md).
- [Import an SBOM](sbom-import.md): check the components of software you can't scan yourself.
- [Crypto findings](crypto.md): private keys, weak keys and expiring certificates in a container image.
- [VEX](vex.md): apply a vendor's or your own statements on which vulnerabilities affect you.
- [Connect a coding agent (MCP)](mcp.md): let Claude Code, Codex or another agent read and fix your findings.
