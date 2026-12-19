---
revision_date: 2026-12-19
---

# SonarQube

[SonarQube](https://github.com/SonarSource/sonarqube) is Sonar's platform for code quality and code security. It comes as [SonarQube Server](https://www.sonarsource.com/plans-and-pricing/sonarqube/), which you host yourself, in the free, open-source Community Build or the paid Developer, Enterprise and Data Center editions, and as [SonarQube Cloud](https://www.sonarsource.com/plans-and-pricing/), a hosted service. It analyzes source code for bugs, vulnerabilities and maintainability issues, and in the paid editions checks every pull request against a quality gate.

## Key Features and Strengths

- **Self-Hosted Option:** SonarQube Server runs on your own Linux, Windows or macOS machine, from a Docker image, a Helm chart or a ZIP file ([host requirements](https://docs.sonarsource.com/sonarqube-server/server-installation/server-host-requirements)), so code and results can stay in your network.
- **Open-Source Community Build:** the Community Build is free, and its source is [under the LGPL 3.0](https://github.com/SonarSource/sonarqube).
- **Quality and Security Together:** SonarQube reports bugs, vulnerabilities, security hotspots, maintainability issues and test coverage on new code, and a [quality gate](https://github.com/SonarSource/sonarqube) fails a pull request or pipeline that doesn't meet your standard.
- **Taint Analysis Across Files:** the paid Server editions follow tainted data across functions and files in Java, C#, JavaScript, TypeScript, Python, PHP, Kotlin, Go and VB.NET ([Server plans](https://www.sonarsource.com/plans-and-pricing/sonarqube/)).
- **Results From Other Tools:** SonarQube [imports SARIF 2.1.0 reports](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/importing-external-issues/importing-issues-from-sarif-reports) from other tools as external issues, in the [Community Build](https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/importing-external-issues/importing-issues-from-sarif-reports) too.
- **Where Developers Work:** SonarQube for IDE has extensions for VS Code, Visual Studio, IntelliJ, Eclipse and other editors, and the paid editions show the quality gate result in GitHub, GitLab, Bitbucket and Azure DevOps pull requests ([Server plans](https://www.sonarsource.com/plans-and-pricing/sonarqube/)).
- **Dependencies on Enterprise:** the Advanced Security add-on for Enterprise adds dependency scanning, with vulnerabilities, malicious packages and license policies ([plans](https://www.sonarsource.com/plans-and-pricing/)), and [SBOM export](https://docs.sonarsource.com/sonarqube-server/advanced-security/viewing-dependencies) in CycloneDX and SPDX.

## Considerations

- **Main Branch Only on the Free Editions:** the Community Build analyzes only the main branch and has no pull request analysis. SonarQube Cloud's Free plan also analyzes only the main branch, and only pull requests that target it. Other branches and all pull requests need SonarQube Server's paid editions or a paid Cloud plan ([feature comparison](https://docs.sonarsource.com/sonarqube-community-build/feature-comparison-table)).
- **Edition Decides the Features:** the Community Build checks secrets and IaC files for Azure Resource Manager, CloudFormation, Docker, Kubernetes and Terraform, but supports a subset of the languages ([supported languages](https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/overview)). Taint analysis and more languages are in the commercial editions ([SonarQube on GitHub](https://github.com/SonarSource/sonarqube)), and dependency scanning needs the Advanced Security add-on ([plans](https://www.sonarsource.com/plans-and-pricing/)).
- **Priced by Lines of Code:** the Server editions are priced per instance per year by lines of code, with prices from sales. An instance that reaches its license limit rejects new analyses that would go over it ([Server plans](https://www.sonarsource.com/plans-and-pricing/sonarqube/)).
- **Database and Search Engine:** a Server instance needs a database, PostgreSQL, Oracle or Microsoft SQL Server in production ([database](https://docs.sonarsource.com/sonarqube-server/server-installation/installing-the-database)), and runs three Java processes, one of them Elasticsearch, whose Linux prerequisites the host must meet ([host requirements](https://docs.sonarsource.com/sonarqube-server/server-installation/server-host-requirements)).
- **Telemetry On by Default:** SonarQube Server sends usage data to Sonar every 24 hours until you set `sonar.telemetry.enable` to `false` ([telemetry](https://docs.sonarsource.com/sonarqube-server/instance-administration/system-functions/telemetry)).

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Self-Service Install:** Berite runs with Docker Compose on [one Linux server](../run/prerequisites.md) with 2 cores and 2 GB of memory, or on Kubernetes with its [Helm chart](../run/helm/index.md). You [install it yourself](../run/install.md), with no license key.
- **Security Checks Beyond Source Code:** one install checks code, dependencies, licenses, secrets and IaC files, and scans container images, web apps on an internal network and cloud accounts ([What Berite checks](../use/checks.md)).
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **No Telemetry:** Berite sends nothing about its use, and [What leaves your network](../run/outbound.md) lists every destination it can reach. You can run it [air-gapped](../run/vulnerability-data.md#air-gapped-installs).
- **Every Branch and Pull Request:** Berite scans any branch, tag or commit, and with a webhook checks every pull or merge request with a commit status and a summary comment ([Repositories and pull requests](../use/repositories/index.md)).
- **Coverage Gaps:** each scan lists the files and services it [couldn't fully check](../use/coverage-gaps.md), so "0 findings" doesn't hide a scan that checked nothing.
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). SonarQube integrates with GitHub, GitLab, Bitbucket and Azure DevOps ([Server plans](https://www.sonarsource.com/plans-and-pricing/sonarqube/)), and the [SonarScanner CLI](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/scanners/sonarscanner) also runs in any CI, Gitea and Forgejo Actions included, for the branches its edition analyzes.
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers or Seat Counts:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features, no line-of-code limits and nothing counted per developer.

## Using Berite with SonarQube

SonarQube reads SARIF from other tools, and Berite reads SonarQube's SBOMs:

- **Berite results into SonarQube:** download a scan's [SARIF export](../use/exports.md) and pass it to the SonarQube scanner with `sonar.sarifReportPaths=findings.sarif` ([SARIF reports](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/importing-external-issues/importing-issues-from-sarif-reports)). The results show up as external security issues, and their rules stay managed in Berite. Berite's file paths are relative to the scanned folder, so analyze the same folder. Berite writes each result's severity in its `level`, which SonarQube reads in Standard Experience; in MQR mode SonarQube reads only rule-level severities, so the issues get its default impact.
- **SonarQube SBOM into Berite:** with Advanced Security, export a project's SBOM from its **Dependencies** page as [CycloneDX or SPDX JSON](https://docs.sonarsource.com/sonarqube-server/advanced-security/viewing-dependencies), and [import it into Berite](../use/sbom-import.md), which reads CycloneDX 1.4 to 1.7 and SPDX 2.2 or 2.3.

## Comparison Summary

### Scope and Coverage

- **SonarQube** covers the quality and security of your source code, secrets and IaC files ([supported languages](https://docs.sonarsource.com/sonarqube-community-build/analyzing-source-code/languages/overview)), and dependencies with Advanced Security ([plans](https://www.sonarsource.com/plans-and-pricing/)).
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)).

### Setup and Maintenance

- **SonarQube Server** is self-hosted too: you install it from its Docker image, Helm chart or ZIP file ([host requirements](https://docs.sonarsource.com/sonarqube-server/server-installation/server-host-requirements)), with a [database](https://docs.sonarsource.com/sonarqube-server/server-installation/installing-the-database), handle its upgrades, and add the SonarQube scanner to each project's CI. **SonarQube Cloud** needs no infrastructure: you sign up and connect your repositories.
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **SonarQube Server** keeps your code and results on your server, and sends usage data to Sonar daily unless you [turn telemetry off](https://docs.sonarsource.com/sonarqube-server/instance-administration/system-functions/telemetry). **SonarQube Cloud** [stores the source code](https://docs.sonarsource.com/sonarqube-cloud/administering-sonarcloud/managing-enterprise/enterprise-security/code-encryption) of analyzed projects to show results, in an EU or US region, and on Enterprise you can encrypt it with your own AWS KMS key.
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off.

### Customization and Flexibility

- **SonarQube** lets you choose rules in quality profiles and set pass or fail conditions in quality gates. Enterprise adds custom secret patterns and settings for the taint analysis engine ([Server plans](https://www.sonarsource.com/plans-and-pricing/sonarqube/)).
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **SonarQube** Community Build is free, for the main branch only and without pull request analysis ([feature comparison](https://docs.sonarsource.com/sonarqube-community-build/feature-comparison-table)). The Server editions are quoted per instance and by lines of code. SonarQube Cloud is free for up to 50,000 lines of private code, and its Team plan starts at $34 a month for up to 100,000 lines ([plans](https://www.sonarsource.com/plans-and-pricing/)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

SonarQube fits teams that want code quality and code security checked in every pull request, with a free self-hosted build to start from and paid editions or a hosted service for more languages, branch and pull request analysis, and dependency scanning.

Berite fits teams that want security checks of code, dependencies, images and cloud accounts in one free install on their own server, and that are ready to run and update it themselves.

Berite's SARIF results can go into SonarQube, and SonarQube's SBOMs into Berite.
