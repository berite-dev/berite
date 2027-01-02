---
revision_date: 2027-01-02
---

# Snyk

[Snyk](https://snyk.io/) is a developer security platform, offered as a service. [Snyk Open Source](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-open-source), [Snyk Code](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code), [Snyk Container](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-container) and [Snyk IaC](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-iac) scan dependencies, code, container images and infrastructure as code, and [Snyk API & Web](https://snyk.io/product/dast-api-web/) tests running apps and APIs. Developers use it from their IDE, the CLI and their Git provider.

## Key Features and Strengths

- **Four Scanners on Every Plan:** the Free plan includes SCA, SAST, IaC and container scanning, within monthly test limits ([plans](https://snyk.io/plans/)).
- **Where Developers Work:** Snyk has [plugins](https://docs.snyk.io/developer-tools/integrations/snyk-ide-plugins-and-extensions) for VS Code, JetBrains IDEs, Visual Studio and Eclipse, a CLI, and integrations with Git providers that test pull requests.
- **Fix Pull Requests:** Snyk [opens pull or merge requests](https://docs.snyk.io/scan-fix-and-prevent/fix/snyk-pull-or-merge-requests) that upgrade vulnerable dependencies, by hand from the web UI or automatically for projects imported from a Git provider.
- **Own Vulnerability Database:** the [Snyk Vulnerability Database](https://security.snyk.io/) covers open-source vulnerabilities, malicious packages and cloud misconfigurations, and the IDE plugins use it too.
- **Regional Hosting:** Snyk hosts data in the [US, the EU (Frankfurt) or Australia](https://docs.snyk.io/snyk-data-and-governance/regional-hosting-and-data-residency), and offers a single-tenant [Private Cloud](https://snyk.io/platform/deployment-options/).
- **Snyk Broker:** the open-source [Broker](https://docs.snyk.io/platform-administration/snyk-broker/snyk-broker) runs in your network and connects Snyk to private repositories and registries, so your Git tokens stay behind your firewall.
- **DAST With a Free Tier:** Snyk API & Web has a [free plan](https://snyk.io/product/dast-api-web/) for scanning one app a month.

## Considerations

- **Cloud Deployment:** Snyk runs as multi-tenant SaaS or as Private Cloud, an isolated instance that Snyk runs on AWS and lists as limited availability ([deployment options](https://snyk.io/platform/deployment-options/)). Private Cloud and EU or Australian data residency are Enterprise-only.
- **Code Is Analyzed at Snyk:** Snyk Code [reads your repository code for a one-time analysis and caches it](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data) for the cloud provider's shortest storage period, about 24 to 48 hours. Snyk is [not onboarding new deployments](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/snyk-code-local-engine) of its Code Local Engine.
- **Priced per Developer:** Snyk counts a contributing developer as anyone who committed to a monitored private repository in the last 90 days. The Team plan is for up to 10 developers, and Enterprise is billed in credits, per active contributor per day for Code, Open Source, IaC and Secrets ([plans](https://snyk.io/plans/)).
- **Enterprise-Only Features:** the [`snyk sbom`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom) and [`snyk sbom test`](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test) commands, [Snyk Essentials](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-essentials) and the [API](https://docs.snyk.io/getting-started-guides/getting-started) need an Enterprise plan.

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Runs on Your Server:** your code, findings and cloud credentials stay on machines you control. Berite has no telemetry, and [What leaves your network](../run/outbound.md) lists every destination it can reach.
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **Air-Gapped Installs:** scanners use vulnerability data downloaded ahead of time. You can stop the download and [copy the data in by hand](../run/vulnerability-data.md#air-gapped-installs).
- **One List From Many Scanners:** Berite runs [well-known open-source scanners](../use/checks.md) and keeps one finding when several report the same problem, with every scanner listed as a [source](../use/findings.md).
- **AI With Your Own Model:** [AI assist](../use/ai-assist.md) explains findings and suggests fixes with any OpenAI-compatible endpoint or the Claude API, including a model server on your own network. It is off until your administrator turns it on.
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). Snyk connects to GitHub, GitLab, Bitbucket and Azure Repos ([SCM integrations](https://docs.snyk.io/developer-tools/integrations/scm-integrations/organization-level-integrations)), and the Snyk CLI also runs in any CI, Gitea and Forgejo Actions included ([CI/CD](https://docs.snyk.io/developer-tools/snyk-ci-cd-integrations)).
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers or Seat Counts:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features and nothing counted per developer.

## Using Berite with Snyk

Snyk writes SARIF and SBOMs, and Berite reads both:

- **Snyk results into Berite:** `snyk code test --sarif-file-output=snyk-code.sarif` saves Snyk Code's results as [SARIF](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test). [Import the file](../api/imports.md#sarif) with `POST /v1/imports`, and Berite lists the results next to its own scanners' findings. Berite files every imported SARIF result as a code (`sast`) finding, and a later import from the same tool marks the results it no longer has as fixed.
- **Snyk SBOM into Berite:** on an Enterprise plan, `snyk sbom --format=cyclonedx1.6+json` writes a [CycloneDX SBOM](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom) that you can [import into Berite](../use/sbom-import.md).
- **Berite SBOM into Snyk:** `snyk sbom test` reads [CycloneDX 1.4 to 1.6 or SPDX 2.3](https://docs.snyk.io/developer-tools/snyk-cli/commands/sbom-test). Berite's scan SBOM is CycloneDX 1.7, so give Snyk the [SPDX 2.3 export](../use/exports.md).

## Comparison Summary

### Scope and Coverage

- **Snyk** covers dependencies, code, containers, infrastructure as code, secrets and, with Snyk API & Web, running web apps and APIs.
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)).

### Setup and Maintenance

- **Snyk** needs no infrastructure: you sign up and connect a Git provider, or run the CLI or an IDE plugin. Snyk Broker is the one part you run yourself, for private repositories.
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **Snyk** stores your results, and for Snyk Code caches your source code for a short time, in the region your account uses. The Broker keeps Git credentials in your network.
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off.

### Customization and Flexibility

- **Snyk** lets you set when tests on pull requests fail in your [integration settings](https://docs.snyk.io/getting-started-guides/getting-started), and on Enterprise, Snyk Essentials policies tag assets and trigger actions.
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **Snyk** has a free plan. The Team plan starts at $25 a month for up to 10 developers, and Enterprise is credit-based and quoted by sales ([plans](https://snyk.io/plans/)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

Snyk fits development teams that want security checks inside their IDE and Git provider, run as a service, with fix pull requests and a vulnerability database of its own.

Berite fits teams that want scanning on their own server, where code and findings stay in their own network, air-gapped ones included, and that are ready to run and update it themselves.

The two can exchange SARIF results and SBOMs.
