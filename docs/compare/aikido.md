---
revision_date: 2026-12-19
---

# Aikido

[Aikido Security](https://www.aikido.dev/) is a security platform for code, cloud and running apps, offered as a hosted service and, as [Aikido Machine](https://www.aikido.dev/attack/aikido-machine), on a server in your own data center. You connect your repositories and cloud accounts, and Aikido scans them for [vulnerable dependencies](https://www.aikido.dev/code/open-source-dependency-scanning-sca), [risky code](https://www.aikido.dev/code/static-code-analysis-sast), secrets and infrastructure-as-code problems. It also checks [cloud setups and containers](https://www.aikido.dev/platform/cloud), [tests web apps from the outside](https://www.aikido.dev/attack/surface-monitoring-dast) and offers an in-app firewall, [Zen](https://www.aikido.dev/protect/zen).

## Key Features and Strengths

- **One Platform for Code, Cloud and Runtime:** dependency scanning, SAST, secrets, IaC, license risk, container and virtual machine scanning, cloud posture checks and DAST are in one product, as the [pricing page](https://www.aikido.dev/pricing) lists them.
- **Free Plan:** the Developer plan is free, with 2 users, 10 repositories, 2 container images, 1 domain and 1 cloud account ([pricing](https://www.aikido.dev/pricing)).
- **Noise Reduction:** a [reachability engine](https://help.aikido.dev/getting-started/reachability-analysis/reachability-engine-to-remove-false-positives) downgrades vulnerabilities your code never calls and dependencies used only in tests or tooling.
- **AutoFix Pull Requests:** [AutoFix](https://help.aikido.dev/autofix-and-remediation/scope/autofix-for-open-source-dependencies) opens pull requests that upgrade vulnerable dependencies to the smallest version that fixes them.
- **Pull Request Gating:** from the Basic plan, [PR gating](https://help.aikido.dev/pr-and-release-gating/aikido-ci-gating-functionality) checks the changes in a branch on GitHub, GitLab, Bitbucket and Azure, and can block new issues.
- **On-Prem Option:** [Aikido Machine](https://www.aikido.dev/attack/aikido-machine) is a 4U server with 4 or 8 GPUs that runs most of the Aikido platform, its AI pentesting and the AI models behind them in your data center. It needs no internet connection: updates come through one allowed domain or from a separate device.
- **Local Scanner:** the [Local Scanner](https://www.aikido.dev/code/local-scanner) runs Aikido's scans on your own machines or CI, so your code stays in your network and only the findings go to Aikido.
- **SBOM and VEX Export:** Aikido [exports SBOMs](https://help.aikido.dev/compliance-and-reporting/licenses-and-sbom-overview/sbom-and-vex-export) as CycloneDX 1.6, SPDX 2.3 or CSV, with optional VEX statements in CycloneDX.

## Considerations

- **Hosted by Default:** the hosted platform runs at Aikido. For a connected repository, Aikido [clones the code into a short-lived container](https://help.aikido.dev/getting-started/setting-up-your-account/aikido-never-stores-your-code) and deletes it after the analysis. AutoFix diffs and the call trees of auto-triaged SAST findings are kept.
- **On-Prem Means Hardware and a Quote:** Aikido Machine needs a GPU server that you buy to Aikido's spec from your own supplier, set up on site by an Aikido engineer, plus one annual software fee. Aikido publishes no price for it and sizes it with you in a technical briefing ([Aikido Machine](https://www.aikido.dev/attack/aikido-machine)).
- **Uploads Are Kept:** a repository you [upload as a zip](https://help.aikido.dev/code-scanning/connect-your-source-code/upload-a-repository-as-a-zip) is stored by Aikido until you delete it.
- **Local Scanning Is a Paid Feature:** on-prem scanning is listed from the Pro plan on the [pricing page](https://www.aikido.dev/pricing). With it, the results are still [uploaded to the Aikido platform](https://help.aikido.dev/code-scanning/local-code-scanning/linux-setup-for-local-code-scanning), and local scan accounts have [no AutoFix in the web app](https://help.aikido.dev/autofix-and-remediation/scope/autofix-for-open-source-dependencies).
- **Plan Limits:** each plan caps repositories, container images, domains and cloud accounts, and the free plan rescans every 3 days. Advanced AI features use monthly credits ([pricing](https://www.aikido.dev/pricing)).

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Runs on Your Server:** your code, findings and cloud credentials stay on machines you control. Berite has no telemetry, and [What leaves your network](../run/outbound.md) lists every destination it can reach.
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **Air-Gapped Installs:** scanners use vulnerability data downloaded ahead of time. You can stop the download and [copy the data in by hand](../run/vulnerability-data.md#air-gapped-installs).
- **One List From Many Scanners:** Berite runs [well-known open-source scanners](../use/checks.md) and keeps one finding when several report the same problem, with every scanner listed as a [source](../use/findings.md).
- **Coverage Gaps:** each scan lists the files and services it [couldn't fully check](../use/coverage-gaps.md), so "0 findings" doesn't hide a scan that checked nothing.
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). Aikido connects to GitHub, GitLab, Bitbucket and Azure DevOps ([connectors](https://help.aikido.dev/code-scanning/connect-your-source-code)), and its [CI client](https://github.com/AikidoSec/ci-api-client) also runs in any CI, Gitea and Forgejo Actions included.
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features.

## Using Berite with Aikido

Both read and write standard SBOM formats, so an inventory can move between them:

- **Aikido SBOM into Berite:** export a CycloneDX 1.6 or SPDX 2.3 SBOM from Aikido's **Licenses & SBOM** report or its [Export SBOM API](https://help.aikido.dev/compliance-and-reporting/licenses-and-sbom-overview/sbom-and-vex-export), then [import it into Berite](../use/sbom-import.md). Berite checks the components for known vulnerabilities and licenses on your server.
- **Berite SBOM into Aikido:** Aikido's [Upload Container SBOM API](https://apidocs.aikido.dev/reference/uploadcontainersbom) accepts CycloneDX and SPDX JSON. Berite's [image scan exports](../use/exports.md) are in both formats.

## Comparison Summary

### Scope and Coverage

- **Aikido** covers code, dependencies, secrets, IaC, containers, virtual machines, cloud posture, DAST and runtime protection in its hosted platform, and runs most of these on [Aikido Machine](https://www.aikido.dev/attack/aikido-machine).
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)).

### Setup and Maintenance

- **Aikido** hosted needs no infrastructure: you sign up and connect a Git provider or cloud account. The Local Scanner runs in your CI or on your machines. [Aikido Machine](https://www.aikido.dev/attack/aikido-machine) is a GPU server in your data center that an Aikido engineer sets up on site.
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **Aikido** clones connected repositories into short-lived containers on its side and deletes the code after the analysis. With the Local Scanner, the code stays with you and the findings go to Aikido. On [Aikido Machine](https://www.aikido.dev/attack/aikido-machine), code and findings stay in your network, air-gapped if you choose.
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off.

### Customization and Flexibility

- **Aikido** lists custom SAST rules, PR gating settings and integrations with issue trackers and compliance tools on its [pricing page](https://www.aikido.dev/pricing).
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **Aikido** has a free plan. Paid plans are a monthly fee with 10 users included, from $350 a month for Basic, and an Enterprise plan is quoted ([pricing](https://www.aikido.dev/pricing)). Aikido Machine is one annual software fee plus the server you buy, with no published price ([Aikido Machine](https://www.aikido.dev/attack/aikido-machine)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

Aikido fits teams that want one platform covering code, cloud and runtime: hosted, with little to install and a free plan to start, or on Aikido Machine, on GPU hardware in their own data center.

Berite fits teams that want free scanning on an ordinary server of their own, with no special hardware, where code and findings stay in their own network, air-gapped ones included, and that are ready to run and update it themselves.

The two can share SBOMs in CycloneDX and SPDX.
