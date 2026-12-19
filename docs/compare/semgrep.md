---
revision_date: 2026-12-19
---

# Semgrep

Semgrep comes in [two offerings](https://docs.semgrep.dev/semgrep-pro-vs-oss). Semgrep Community Edition (CE) is an open-source code scanner that you run from the command line, with rules you choose. The Semgrep AppSec Platform is a proprietary service built on it: Semgrep Code scans code, Semgrep Supply Chain scans dependencies and Semgrep Secrets finds secrets, with a web app for triage, policies and reports.

## Key Features and Strengths

- **Open-Source Engine:** the Semgrep CE engine is [licensed under LGPL 2.1](https://docs.semgrep.dev/licensing). It runs on your machine with `semgrep scan`, without an account ([CLI reference](https://docs.semgrep.dev/cli-reference)).
- **Your Own Rules:** both offerings let you write your own rules. On the platform, an [editor](https://docs.semgrep.dev/semgrep-pro-vs-oss) saves them and shares them across your organization.
- **Cross-File Analysis:** Semgrep Code [follows tainted data across functions and files](https://docs.semgrep.dev/semgrep-code/semgrep-pro-engine-intro) and runs Pro rules, which Semgrep's research team writes and maintains.
- **Dependencies and Secrets:** Semgrep Supply Chain checks whether your code reaches a vulnerable dependency and enforces license policies, and Semgrep Secrets checks whether a leaked secret is still active ([comparison](https://docs.semgrep.dev/semgrep-pro-vs-oss)).
- **Code Stays in Your CI:** when Semgrep runs on your machine or in your CI pipeline, your source code stays there, and only metadata about the runs goes to Semgrep's service ([pricing FAQ](https://semgrep.dev/pricing/)).
- **Where Developers Work:** Semgrep has VS Code and IntelliJ extensions and `pre-commit` support. The platform comments on pull and merge requests in GitHub, GitLab, Bitbucket and Azure DevOps, opens Jira tickets, and notifies Slack, email and webhooks ([comparison](https://docs.semgrep.dev/semgrep-pro-vs-oss)).
- **Free Tier:** the platform's Code and Supply Chain products are free for up to 10 contributors and 10 repositories ([pricing](https://semgrep.dev/pricing/)).

## Considerations

- **Features Split by Offering:** Semgrep CE has no triage, tuning or reporting features, and you write and configure the CI job for each repository yourself. Cross-file analysis, Supply Chain, Secrets, triage and reports are in the platform ([comparison](https://docs.semgrep.dev/semgrep-pro-vs-oss)).
- **Rules License:** the rules in the `semgrep-rules` repository, Community and Pro rules alike, are under the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license/). It allows use for your own internal business purposes only, and doesn't allow distributing the rules or offering them to others as a service ([licensing](https://docs.semgrep.dev/licensing)).
- **Priced per Contributor:** the Teams plan starts at $30 a month per contributor for Code or Supply Chain and $15 for Secrets. A contributor is anyone who committed to a scanned private repository in the last 90 days ([pricing](https://semgrep.dev/pricing/)).
- **Hosted Platform:** the platform keeps your findings and their triage in Semgrep's service. If you opt in, the AI features send part of a file with a finding to a model, and Managed Scans clone your repository on Semgrep's side for each scan and delete the clone afterwards ([pricing FAQ](https://semgrep.dev/pricing/)).

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Runs on Your Server:** your code, findings and their triage stay on machines you control. Berite has no telemetry, and [What leaves your network](../run/outbound.md) lists every destination it can reach.
- **More Than Code in One Scan:** a folder or repository scan also checks dependencies, licenses, secrets and IaC files, and Berite scans container images, web apps on an internal network and cloud accounts ([What Berite checks](../use/checks.md)).
- **Triage Built In:** you can ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file and apply [VEX](../use/vex.md) statements, and Berite tracks each finding across scans.
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **Coverage Gaps:** each scan lists the files and services it [couldn't fully check](../use/coverage-gaps.md), so "0 findings" doesn't hide a scan that checked nothing.
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). Semgrep AppSec Platform connects to GitHub, GitLab, Bitbucket and Azure DevOps ([supported SCMs](https://docs.semgrep.dev/getting-started/scm-support)), and `semgrep ci` also runs in any CI, Gitea and Forgejo Actions included ([other CI providers](https://docs.semgrep.dev/deployment/add-semgrep-to-other-ci-providers)).
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers or Seat Counts:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features and nothing counted per developer.

## Using Berite with Semgrep

Berite's code scanner and Semgrep CE share a rule syntax, and Berite reads Semgrep's output:

- **Same Rule Syntax:** Berite's code scans run [Opengrep](../use/checks.md), a fork of Semgrep CE v1.100.0 under LGPL 2.1 that is [compatible with Semgrep rules](https://github.com/opengrep/opengrep). Berite runs only its own rules, written from scratch, and you can [add your own](../contribute/rules.md).
- **Semgrep results into Berite:** `semgrep scan --config <rules> --sarif-output=semgrep.sarif` writes the results as [SARIF](https://docs.semgrep.dev/cli-reference). [Import the file](../api/imports.md#sarif) with `POST /v1/imports`, and Berite lists the results next to its own scanners' findings. Berite files every imported SARIF result as a code (`sast`) finding, and a later import from the same tool marks the results it no longer has as fixed.
- **Semgrep SBOM into Berite:** Semgrep Supply Chain exports an [SBOM in CycloneDX 1.4 to 1.7](https://docs.semgrep.dev/semgrep-supply-chain/sbom). Download the JSON one and [import it into Berite](../use/sbom-import.md).

## Comparison Summary

### Scope and Coverage

- **Semgrep CE** checks code with the rules you give it. **The Semgrep AppSec Platform** covers code, dependencies (with reachability and license policies) and secrets ([comparison](https://docs.semgrep.dev/semgrep-pro-vs-oss)).
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)).

### Setup and Maintenance

- **Semgrep CE** is a command-line tool you add to each CI job yourself. **The platform** needs no infrastructure: you sign up, connect your source code manager and add Semgrep to your pipelines, or let Managed Scans clone your repositories ([comparison](https://docs.semgrep.dev/semgrep-pro-vs-oss)).
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **Semgrep** scans in your CI pipeline or on your machine, so code leaves it only with Managed Scans or the AI features ([pricing FAQ](https://semgrep.dev/pricing/)). The platform stores findings in Semgrep's service. Semgrep CE sends pseudonymous usage metrics by default when it pulls rules from the Semgrep Registry ([CLI reference](https://docs.semgrep.dev/cli-reference)).
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off.

### Customization and Flexibility

- **Semgrep** lets you write your own rules in both offerings. On the platform, [policies](https://docs.semgrep.dev/semgrep-pro-vs-oss) decide which rules only monitor, which comment on a pull request and which block it.
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **Semgrep CE** is free. **The platform** is free for up to 10 contributors, the Teams plan starts at $30 a month per contributor, and Enterprise is quoted by sales ([pricing](https://semgrep.dev/pricing/)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

Semgrep fits teams that want a code scanner with rules they write themselves, as an open-source CLI or as a hosted platform with cross-file analysis, dependency and secret scanning, and triage.

Berite fits teams that want code, dependency, secret, image and cloud scans on their own server, with triage and history built in, and that are ready to run and update it themselves.

Berite reads Semgrep's SARIF results and SBOMs, and its code scanner reads rules in Semgrep's syntax.
