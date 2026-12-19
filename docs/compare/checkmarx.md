---
revision_date: 2026-12-19
---

# Checkmarx One

[Checkmarx One](https://docs.checkmarx.com/en/34965-322308-checkmarx-one-scanners.html) is Checkmarx's application security platform. It runs a set of scanners on each project: [SAST](https://docs.checkmarx.com/en/34965-324470-sast-scanner.html), SCA, IaC Security, Container Security, API Security, Secret Detection, Repository Health and AI Supply Chain Security, with DAST as part of some [packages](https://checkmarx.com/pricing). Teams use it from the web app, the CLI, CI plugins and IDEs, and buy it [as a service or self-hosted](https://checkmarx.com/pricing).

## Key Features and Strengths

- **Many Scanners in One Platform:** the [scanner list](https://docs.checkmarx.com/en/34965-322308-checkmarx-one-scanners.html) covers code, dependencies, infrastructure as code, containers, APIs, secrets and repository health, with shared triage, policies and integrations.
- **SAST Without a Build:** the SAST scanner [reads source code directly](https://docs.checkmarx.com/en/34965-324470-sast-scanner.html), so the project doesn't need to build or compile, and it ships hundreds of queries per language.
- **Your Own Queries:** the [Query Editor](https://docs.checkmarx.com/en/34965-123869-query-editor.html) lets you change Checkmarx's queries or write new ones, for the whole tenant, one application or one project.
- **Exploitable Path:** an SCA option [checks whether vulnerable dependencies are reachable](https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/i20w1fceb1l15-run-a-scan) from your source code, using a recent SAST scan.
- **Open-Source IaC Engine:** the IaC Security scanner is [based on KICS](https://docs.checkmarx.com/en/34965-324501-iac-security-scanner.html), which Checkmarx publishes under the [Apache 2.0 license](https://github.com/Checkmarx/kics).
- **Results From Other Tools:** [Bring Your Own Results](https://docs.checkmarx.com/en/34965-230340-bring-your-own-results--byor-.html) imports SARIF 2.1.0 from third-party scanners into a project.
- **Deployment Choices:** Checkmarx offers SaaS, self-hosted and air-gapped installs ([pricing](https://checkmarx.com/pricing)), and single-tenant environments that can [use your own KMS key](https://docs.checkmarx.com/en/34965-506116-set-up-a-single-tenant-environment-with-your-kms-key.html).

## Considerations

- **Quote-Based Pricing:** there is no list price. A quote depends on the modules, the deployment model and the number of developers in scope ([pricing](https://checkmarx.com/pricing)).
- **Licensed per Contributing Developer:** a contributing developer is any person, bot or AI agent who committed to a scanned private repository in the last 90 days, and each license includes up to 15 million lines of code scanned per 90 days ([license types](https://checkmarx.com/legal/checkmarx-one-license-types-and-restrictions)).
- **Modules by Package:** which scanners you get depends on the package and the add-ons you buy, and AI features such as Triage Assist and Remediation Assist use prepaid credits ([pricing](https://checkmarx.com/pricing)).
- **Code Is Sent to the Platform:** in the SaaS, a scan runs on a [ZIP archive or a Git repository](https://checkmarx.stoplight.io/docs/checkmarx-one-api-reference-guide/i20w1fceb1l15-run-a-scan) that Checkmarx One reads. [SCA Resolver](https://docs.checkmarx.com/en/34965-19196-checkmarx-sca-resolver.html) avoids sending source code for dependency scans, and sends file names, checksums and manifest files instead.

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Self-Service Install:** Berite runs with Docker Compose on [one Linux server](../run/prerequisites.md) with 2 cores and 2 GB of memory, or on Kubernetes with its [Helm chart](../run/helm/index.md). You [install it yourself](../run/install.md), with no license key.
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **Air-Gapped Installs:** scanners use vulnerability data downloaded ahead of time. You can stop the download and [copy the data in by hand](../run/vulnerability-data.md#air-gapped-installs).
- **One List From Many Scanners:** Berite runs [well-known open-source scanners](../use/checks.md) and keeps one finding when several report the same problem, with every scanner listed as a [source](../use/findings.md).
- **Coverage Gaps:** each scan lists the files and services it [couldn't fully check](../use/coverage-gaps.md), so "0 findings" doesn't hide a scan that checked nothing.
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). Checkmarx One connects to GitHub, GitLab, Azure DevOps and Bitbucket ([code repositories](https://docs.checkmarx.com/en/34965-691561-code-repository-integration-usage---results.html)), and its CLI also runs in any CI, Gitea and Forgejo Actions included ([integrations](https://docs.checkmarx.com/en/34965-68614-checkmarx-one-integrations.html)).
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers or Seat Counts:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features, no line-of-code limits and nothing counted per developer.

## Using Berite with Checkmarx One

Both sides read and write SARIF and SBOMs, so results can go either way:

- **Checkmarx results into Berite:** `cx results show --scan-id <id> --report-format sarif` writes [a SARIF report](https://docs.checkmarx.com/en/34965-68640-results.html). [Import it into Berite](../api/imports.md#sarif) with `POST /v1/imports`. Berite files every imported SARIF result as a code (`sast`) finding.
- **Checkmarx SBOM into Berite:** `--report-format sbom --report-sbom-format CycloneDxJson` writes a CycloneDX SBOM of the packages the SCA scanner found, which you can [import into Berite](../use/sbom-import.md).
- **Berite results into Checkmarx One:** download a scan's [SARIF export](../use/exports.md) and import it with `cx utils import --project-name <project> --import-file-path findings.sarif`, the [Bring Your Own Results](https://docs.checkmarx.com/en/34965-230340-bring-your-own-results--byor-.html) command.
- **Berite SBOM into Checkmarx One:** a `cx scan create` with [`--sbom-only`](https://docs.checkmarx.com/en/34965-350124-running-scans-via-the-cli.html) scans a CycloneDX 1.0 to 1.7 or SPDX 2.3 file, so it reads both of Berite's SBOM exports.

## Comparison Summary

### Scope and Coverage

- **Checkmarx One** covers code, dependencies, infrastructure as code, containers, APIs, secrets, repository health and AI supply chain, with DAST in some packages.
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)).

### Setup and Maintenance

- **Checkmarx One** as a service needs no infrastructure; you connect repositories or run the CLI in your pipelines. Self-hosted and air-gapped installs are arranged with Checkmarx.
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **Checkmarx One** reads your code in its cloud for SaaS scans, offers single-tenant environments with your own encryption key, and offers self-hosted and air-gapped installs.
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off.

### Customization and Flexibility

- **Checkmarx One** lets you write and override SAST and IaC queries, build presets, and set scanner options per project in a [config-as-code file](https://docs.checkmarx.com/en/34965-68549-configuring-projects-using-config-as-code-files.html).
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **Checkmarx One** is quoted per package and licensed per contributing developer, with AI features on prepaid credits ([pricing](https://checkmarx.com/pricing)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

Checkmarx One fits organizations that want a vendor-supported platform with many scanners, deep SAST query customization and a choice between SaaS and self-hosted installs.

Berite fits teams that want a free platform on their own server, where code and findings stay in their own network, air-gapped ones included, and that are ready to run and update it themselves.

The two can exchange SARIF results and SBOMs in both directions.
