---
revision_date: 2026-12-19
---

# Wiz

[Wiz](https://www.wiz.io/platform) is a cloud security platform, offered as a service. It connects to your cloud accounts through the providers' APIs, without agents, and finds misconfigurations, vulnerable workloads and attack paths ([CSPM](https://www.wiz.io/solutions/cspm)). It also secures [containers and Kubernetes](https://www.wiz.io/solutions/container-and-kubernetes-security) from build to runtime, and code with [Wiz Code](https://www.wiz.io/platform/wiz-code).

## Key Features and Strengths

- **Cloud Inventory Without Agents:** Wiz connects through your cloud provider's APIs and lists your VMs, containers, serverless functions and AI resources, without installing agents ([CSPM](https://www.wiz.io/solutions/cspm)).
- **Configuration Rules and Compliance:** cloud configuration rules, Kubernetes posture rules included, check your accounts and your IaC files. You can write your own rules in Rego, and built-in frameworks such as PCI DSS and the CIS Benchmarks report your compliance ([CSPM](https://www.wiz.io/solutions/cspm)).
- **Security Graph:** Wiz links each misconfiguration to public exposure, identities, vulnerabilities, data and lateral movement, to rank the attack paths to fix first ([CSPM](https://www.wiz.io/solutions/cspm)).
- **Workload Scanning From Snapshots:** Wiz scans snapshots of your disks in the same region and sends only the results to your Wiz tenant. A customer-hosted scanner does the same inside your own cloud environment ([agentless scanning](https://www.wiz.io/blog/the-wiz-approach-to-agentless-scanning)).
- **Containers From Build to Runtime:** Wiz scans Dockerfiles, Kubernetes YAML and Helm charts, container images and registries, blocks risky images with an admission controller, and detects threats in running clusters with a sensor ([containers](https://www.wiz.io/solutions/container-and-kubernetes-security)).
- **Wiz Code:** SAST, dependency scanning that uses runtime data from the Wiz sensor to rank reachable vulnerabilities, IaC scanning, secrets, sensitive data and malware in code, and checks of your version control and CI/CD settings ([Wiz Code](https://www.wiz.io/platform/wiz-code)).
- **Findings From Other Scanners:** connectors fetch findings from other application security tools, and Wiz [ingests SARIF files](https://www.wiz.io/blog/aspm-ai-era-pt-1-centralize-appsec-scanners) from tools without a connector.

## Considerations

- **Results Go to Wiz:** scan results are redacted and hashed, then sent to your tenant in Wiz's backend. The Wiz-hosted scanner needs permission to create, share and delete snapshots of your disks; the customer-hosted scanner avoids that ([agentless scanning](https://www.wiz.io/blog/the-wiz-approach-to-agentless-scanning)).
- **Quote-Based Pricing:** Wiz publishes no price. You request a quote through a form, and licenses can include à la carte options ([pricing](https://www.wiz.io/pricing)).
- **Sensor for Runtime Data:** runtime threat detection and the reachability ranking of vulnerable dependencies use the Wiz sensor ([containers](https://www.wiz.io/solutions/container-and-kubernetes-security), [Wiz Code](https://www.wiz.io/platform/wiz-code)).

## Berite

Berite is a free, self-hosted application security platform under the AGPL-3.0. It runs open-source scanners on your own server, each in its own sandbox, and merges their reports into one list of findings that it tracks over time.

## Main Advantages of Berite

- **Runs on Your Server:** your code, findings and cloud credentials stay on machines you control. Berite has no telemetry, and [What leaves your network](../run/outbound.md) lists every destination it can reach.
- **Read-Only Cloud Checks:** Berite checks how your AWS, Azure, Google Cloud and OCI accounts are set up, with read-only credentials, and each finding lists the compliance controls it maps to, such as CIS ([Cloud accounts](../use/cloud-accounts.md)).
- **Code-Side Scans:** one folder or repository scan checks code, dependencies, licenses, secrets and IaC files, and Berite scans container images and web apps on an internal network ([What Berite checks](../use/checks.md)).
- **Sandboxed Scanners:** every scanner runs in its own container with a read-only file system and no Linux capabilities. Code, dependency, secret, license and image scans get [no network at all](../run/security.md#the-scanner-sandbox).
- **Air-Gapped Installs:** scanners use vulnerability data downloaded ahead of time. You can stop the download and [copy the data in by hand](../run/vulnerability-data.md#air-gapped-installs).
- **Gitea and Forgejo Too:** Berite connects to Gitea and Forgejo directly, like GitHub and GitLab: a webhook, a commit status and one summary comment, with no pipeline step per repository ([Repositories and pull requests](../use/repositories/index.md)). Wiz's public pages name connectors for GitHub, GitLab and Azure Repos, and the Wiz CLI also runs in any CI/CD workflow, Gitea and Forgejo Actions included ([Wiz Code](https://wiz.io/blog/wiz-code-unify-security-across-github-gitlab-and-azure-repos)).
- **Open Formats In and Out:** findings export as SARIF and packages as CycloneDX or SPDX ([Exports](../use/exports.md)). Berite imports SARIF from other tools, SBOMs and VEX statements ([Imports](../api/imports.md)).
- **No Paid Tiers or Seat Counts:** all of Berite is under the [GNU AGPL v3.0](../index.md#self-hosted), with no closed or paid-only features and nothing counted per developer or resource.

## Using Berite with Wiz

- **Berite results into Wiz:** Wiz [ingests SARIF files](https://www.wiz.io/blog/aspm-ai-era-pt-1-centralize-appsec-scanners) from scanners without a native connector. Download a scan's [SARIF export](../use/exports.md) and upload it as Wiz's documentation for customers describes; those steps aren't on a public page.

## Comparison Summary

### Scope and Coverage

- **Wiz** covers cloud posture, identities, workloads, containers and Kubernetes, runtime threats and, with [Wiz Code](https://www.wiz.io/platform/wiz-code), code, dependencies, IaC and secrets.
- **Berite** covers code, dependencies, licenses, secrets, IaC, container images (with their certificates and keys), web apps on an internal network, AWS, Azure, Google Cloud and OCI accounts, and imported SBOMs ([What Berite checks](../use/checks.md)). Its cloud checks run Prowler against each account with read-only credentials, in every region, and check how the account is set up ([Cloud accounts](../use/cloud-accounts.md)).

### Setup and Maintenance

- **Wiz** needs no infrastructure of yours: you [connect your cloud accounts](https://www.wiz.io/solutions/cspm) through the providers' APIs. If you choose the [customer-hosted scanner](https://www.wiz.io/blog/the-wiz-approach-to-agentless-scanning), it runs in your own cloud environment.
- **Berite** runs on [one Linux server with Docker Compose](../run/prerequisites.md), or on Kubernetes with its [Helm chart](../run/helm/index.md). You handle upgrades, backups and the daily vulnerability data download.

### Data and Privacy

- **Wiz** reads your cloud through its APIs and scans disk snapshots in the same region, with Wiz-hosted or customer-hosted scanners. Results, redacted and hashed, are stored in your Wiz tenant ([agentless scanning](https://www.wiz.io/blog/the-wiz-approach-to-agentless-scanning)).
- **Berite** keeps code, findings and credentials on your server. By default the only outbound traffic is the vulnerability data download, which you can turn off. A cloud scan also calls the cloud provider's APIs.

### Customization and Flexibility

- **Wiz** lets you write configuration rules in Rego, set up automatic remediation, and enforce one policy from code to runtime ([CSPM](https://www.wiz.io/solutions/cspm), [Wiz Code](https://www.wiz.io/platform/wiz-code)).
- **Berite** lets you ignore findings with a reason, ignore folders with a [`.beriteignore`](../use/triage.md#ignore-whole-folders-with-beriteignore) file, apply [VEX](../use/vex.md) statements, change the denied licenses, and add your own [code rules](../contribute/rules.md). The source is open.

### Cost

- **Wiz** is quoted on request ([pricing](https://www.wiz.io/pricing)).
- **Berite** is free software with no paid tiers. You pay for the server it runs on and the time to run it.

## Conclusion

Wiz fits organizations that want a hosted platform for their whole cloud estate, linking cloud, workload, runtime and code risks in one graph.

Berite fits teams that want application security scans on their own server, with read-only checks of their cloud accounts next to them, and that are ready to run and update it themselves.

Berite's SARIF results can go into Wiz.
