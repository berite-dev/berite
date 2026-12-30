---
revision_date: 2026-12-30
---

# What is Berite?

Berite runs open-source security scanners for you, on your own server, and merges their reports into one list.

You point it at a folder of code, a Git repository, a container image, a web app or a cloud account. Berite starts the scanners that fit, each one in its own locked-down container, and collects what they report. When two scanners find the same problem, you see one finding that names both of them. When you scan again, Berite tells you what is new, what you fixed and what came back.

<a href="assets/screens/hero-light.webp"><picture><source media="(max-width: 600px)" srcset="assets/screens/hero-mobile-light.webp 1.5x"><img src="assets/screens/hero-light.webp#only-light" alt="The Berite app: open problems counted by severity, the Filters button, the list of problems with how many places each is in, and the places of a vulnerable package, grouped by CVE"></picture></a>
<a href="assets/screens/hero-dark.webp"><picture><source media="(max-width: 600px)" srcset="assets/screens/hero-mobile-dark.webp 1.5x"><img src="assets/screens/hero-dark.webp#only-dark" alt="The Berite app: open problems counted by severity, the Filters button, the list of problems with how many places each is in, and the places of a vulnerable package, grouped by CVE"></picture></a>

!!! info "Status"
    Berite is at version 0.17.0. It's early, so expect rough edges and breaking changes before 1.0. Features that don't exist yet are marked **Planned** or **Coming soon**. <!-- x-release-please-version -->

## Choose your path

<div class="grid cards" markdown>

-   **Run it**

    Install Berite on your own server with Docker Compose, or on a Kubernetes cluster with Helm.

    [Run Berite](run/index.md)

-   **Use it**

    Scan your code and work through the findings.

    [Your first scan](use/index.md)

-   **API**

    Start scans and read findings from your own tools.

    [Getting started with the API](api/index.md)

-   **Contribute**

    Set up a development environment and learn how the code fits together.

    [Development setup](contribute/index.md)

</div>

## Why run it yourself?

Security scanners are free, but wiring a dozen of them into every project is not. Each one has its own install, its own output format and its own idea of severity. Berite does that wiring once, on a machine you control.

Your code, your findings and your cloud credentials stay on your servers. By default the only thing that leaves your network is the daily download of vulnerability data, and you can turn even that off and copy the data in by hand. Berite has no telemetry. [What leaves your network](run/outbound.md) lists every destination it can reach.

## How it works

1. You start a scan. In the web app or through the API, you pick what to scan: a folder under the scan root, a registered GitHub, GitLab, Gitea or Forgejo repository, an image on the host's Docker or in your Harbor, Gitea or Forgejo registry, an allow-listed web app or a cloud account.
2. Scanners run in sandboxes. The worker starts each scanner in a container with a read-only file system, no Linux capabilities, a memory cap and, for code scans, no network at all. The scanners read a read-only copy of what you scan and the vulnerability data you downloaded earlier.
3. Berite merges the reports. It turns every report into findings, matches the same vulnerability across scanners (a CVE and its GitHub advisory are one finding), and tracks each finding over time: open, fixed, reopened or ignored.
4. You read one list and export it. The app and the API show one list of findings. You can export the software bill of materials (CycloneDX or SPDX) and the findings (SARIF), for example into DefectDojo or GitHub code scanning.

[What Berite checks](use/checks.md) lists the scanners and what each one looks for.

## Self-hosted

Berite is free and self-hosted: you run it on your own server, and the community helps when you get stuck. All of it is under the [GNU Affero General Public License v3.0](https://www.gnu.org/licenses/agpl-3.0.html), with no closed or paid-only features.
