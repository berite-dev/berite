---
revision_date: 2027-01-02
---

# What Berite checks

Berite doesn't write its own scanners. It runs well-known open-source ones, each in its own sandbox, and merges what they report. A folder or repository scan runs every scanner that fits the files it finds.

| Kind | In the app | Scanners | What it finds |
|---|---|---|---|
| `secret` | Secrets | Gitleaks 8.30.1, Betterleaks 2.0.3 | Passwords, API keys and tokens in your files, and in each layer and the config of a [container image](container-images.md#secrets-and-settings) |
| `dependency` | Dependencies | Syft 1.58.0, then Grype 0.124.0 and OSV-Scanner 2.8.1 | Known vulnerabilities in the packages you use. Syft lists the packages, the other two match them against vulnerability data. |
| `license` | Licenses | Grant 0.8.1 | Packages under a license you don't allow |
| `iac` | IaC | Trivy 0.77.0, Opengrep 2.2.0 (Berite's rules for Dockerfiles, Terraform and YAML) | Risky settings in Terraform, Kubernetes, Dockerfiles and similar files, and in a container image's config (a root user, no health check) |
| `sast` | Code | Bandit 1.9.4 (Python), gosec 2.31.0 (Go), Opengrep 2.2.0 (JavaScript, TypeScript, Ruby, Rust, Java, Kotlin, Scala, PHP, C#, Visual Basic, Apex, Python, Go, C, C++, Swift, Dart, Elixir, Solidity, Lua, Clojure, Crystal, Julia, OCaml, R, Hack, Move, Circom, shell scripts, package.json, HTML templates, HTML, XML, Vue) | Risky code: injection, weak crypto, unsafe deserialization; unsafe template output, HTML and Android or Maven settings |
| `dast` | DAST | ZAP 2.17.1, Nuclei 3.11.1, optionally Artemis 4.0.0 | Problems a running web app shows from the outside; if you turn them on, also known vulnerabilities checked with exploit payloads (Nuclei), and exposed files and injection flaws (Artemis). Off by default, see [Web apps](web-apps.md). |
| `cloud` | Cloud | Prowler 5.55.0, or Kubescape 4.0.23 for a Kubernetes cluster | Risky settings in a cloud account or a running cluster, see [Cloud accounts](cloud-accounts.md) and [Kubernetes clusters](kubernetes.md) |
| `crypto` | Crypto | Trivy 0.77.0 | Private keys, weak keys and expired or expiring certificates in a container image, see [Crypto findings](crypto.md) |

A [VM](vms.md) gets only the `dependency` check, on the packages it reports: Grype and OSV-Scanner for Linux, the optional Vuls 0.43.0 for Windows.

An [imported SBOM](sbom-import.md) gets only the `dependency` and `license` checks: Grype and OSV-Scanner match its components, Grant reads its licenses. The SBOM already lists the packages, so Syft only converts it for the SPDX export, and there are no files for the other checks.

## Secrets

Two scanners look for secrets, Gitleaks and Betterleaks, with their default rules. Both run on every folder, repository and image scan, one after the other, in the same sandbox. A secret both of them find in a file is one finding with both scanners under its sources (see [Secrets from two scanners](findings.md#secrets-from-two-scanners)).

Both read every file, whatever its name or folder: `node_modules/`, `vendor/`, virtualenvs, `*.dist-info/`, lockfiles, images, and files named like a scanner's own config, such as `gitleaks.toml`. A `.gitleaks.toml`, `.gitleaksignore` or allow comment in the scanned files changes nothing. So a repository that commits its dependencies gets more secret findings, often test keys inside libraries. [`.beriteignore`](triage.md#ignore-whole-folders-with-beriteignore) quiets the other checks in such a folder, but never secrets: ignore those in [Triage](triage.md), or keep the folder out of the repository.

Gitleaks' findings are high. Betterleaks says how sure it is that a match is a real secret, and Berite uses that as the severity: high, medium or low. A medium or low one is often a made-up value, such as a test password in the code.

Betterleaks also checks the files inside a zip, tar or other archive in the scanned files, and inside archives in those. Such a finding is on the outer archive, at the line inside the file, and its title names that file, for example `github-pat in archive member inner/settings.py`, or `github-pat in archive member nested-inner.zip!inner/settings.py` one level deeper. A zip or 7z file inside another archive is opened only when it is under 512 bytes, so in practice nested zip and 7z files are not opened: a bigger one would have to be unpacked to disk, and the secrets sandbox has no `/tmp`. A tar or tar.gz inside another archive is read as a stream and is checked. Skipped files are not reported as a coverage gap. Gitleaks doesn't read archives.

Berite never asks Betterleaks to check whether a key it found still works, which would send the key to its provider, and the secrets sandbox has no network. So no secret leaves your machine. Each Betterleaks run also gets a new random key for the fingerprints in its report, and Berite keeps that key nowhere, so nothing about a secret is kept after the run. Neither report holds the secret itself.

## Reachability for Go

For Go modules, govulncheck 1.11.0 checks whether your code calls the vulnerable function of a dependency. The finding then says **Reachable** or **Not reachable**. Other findings have no verdict. In **Findings**, the **Reachability** filter shows only one verdict; the finding's details say what govulncheck found.

<a href="../assets/screens/reachability-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/reachability-mobile-light.webp 1.5x"><img src="../assets/screens/reachability-light.webp#only-light" alt="The Findings page filtered to reachable dependency findings: the golang.org/x/text problem in go-demo tagged Reachable, and the details of its finding saying govulncheck found a call path"></picture></a>
<a href="../assets/screens/reachability-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/reachability-mobile-dark.webp 1.5x"><img src="../assets/screens/reachability-dark.webp#only-dark" alt="The Findings page filtered to reachable dependency findings: the golang.org/x/text problem in go-demo tagged Reachable, and the details of its finding saying govulncheck found a call path"></picture></a>

With the API: `GET /v1/findings?kind=dependency&reachable=true` (or `false`, `unknown`).

## Licenses

By default these licenses are denied: `BUSL-1.1`, `SSPL-1.0`, `Elastic-2.0` and `Commons-Clause`. A package under one of them is a medium finding. A package with no license data at all is a low finding. Your administrator can change the list with `BERITE_LICENSE_DENY`.

Grant needs license data in your lockfile. npm's `package-lock.json` (version 2 or later) and `composer.lock` have it. Many others, such as `yarn.lock` or `requirements.txt`, don't, and the scan lists them as a [coverage gap](coverage-gaps.md). An imported SBOM with no license data at all is one such gap too.

## Code rules

Opengrep runs only Berite's own rules, written from scratch for JavaScript, TypeScript, Ruby, ERB templates, Rust, Java, Kotlin, Scala, PHP, Blade and Twig templates, C#, Visual Basic, Razor views, `web.config` files, Apex and Visualforce pages, Python, Go, C, C++, Swift, Dart, Elixir, EEx and HEEx templates, Solidity, Lua, Clojure, Crystal, Julia, OCaml, R, Hack, Move (Aptos and Sui) and Circom, shell scripts (Bash), the install scripts in package.json, HTML templates (Jinja and Django, Nunjucks, Liquid, Handlebars and Mustache, EJS, Go templates), HTML pages and XML files (Android manifests, Maven builds, XML with external entities), Vue components (their script blocks with the JavaScript and TypeScript rules, their templates with the Vue rules, read as text), and for Dockerfiles, Terraform, Kubernetes manifests, Compose files and GitHub Actions and GitLab CI workflows. Bandit and gosec run their default rules. On Python and Go code Opengrep runs next to them, and a problem that two of them report on the same line is one finding with both under its sources (see [findings](findings.md)). Code findings below medium severity are counted but not stored; your administrator can lower the threshold with `BERITE_SAST_MIN_SEVERITY`. Opengrep's findings on Dockerfiles, Terraform and YAML files are IaC findings, stored at every severity like Trivy's, and merged with Trivy's where both find one problem (see [Findings](findings.md#iac-findings-from-two-scanners)).

Templates, HTML and XML are read as text, one tag at a time. Most template and HTML rules are low severity: printing a value with escaping turned off is only a problem when the value holds user text, and the rules can't see where it comes from. At the default threshold they are counted, not stored. A template value outside quotes in a script and a value in a `javascript:` URL are medium.

Opengrep also parses Cairo, Lisp and Scheme, but fails on most real files in those languages, so Berite has no rules for them and doesn't send those files to it. PromQL, Protobuf and QL are query and schema languages: there is nothing in them that runs or can be injected, so they have no rules either. Jsonnet files only hold data; secrets in them are found by the secrets check.
