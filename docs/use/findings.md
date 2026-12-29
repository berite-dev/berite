---
revision_date: 2026-12-29
---

# Findings

A finding is one problem in one place: a vulnerable package in a lockfile, a secret on a line, a missing header on a web app. When several scanners report the same problem, Berite keeps one finding and lists every scanner under its sources.

In the app, **Findings** shows one row per problem and how many places it is in. A vulnerable package is one row, however many vulnerabilities it has and however many repositories and images use it. Each secret has its own row, because you have to replace each one.

1. Select a problem. Its places open on the right, or instead of the list on a phone. A package's places are grouped by vulnerability, all others by where they were found, such as the repository.
2. Select a place. The details of that finding open, with the scanners it was merged from under **Merged from**. **Back to the places** returns to the problem.

<a href="../assets/screens/finding-places-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-places-mobile-light.webp 1.5x"><img src="../assets/screens/finding-places-light.webp#only-light" alt="The list of problems with lodash selected. On the right: 23 places, 6 vulnerabilities in 3 repositories and 1 image. The places are grouped by CVE, two of them are ticked, and the button says Ignore 2 places"></picture></a>
<a href="../assets/screens/finding-places-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-places-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-places-dark.webp#only-dark" alt="The list of problems with lodash selected. On the right: 23 places, 6 vulnerabilities in 3 repositories and 1 image. The places are grouped by CVE, two of them are ticked, and the button says Ignore 2 places"></picture></a>

To ignore some or all places of a problem, tick them, see [Triage](triage.md#ignore-several-places-at-once).

To see one row per finding, set **View** to **Every finding**. That list also says which scanners reported a finding and when a scan last saw it.

A finding that an open pull request shares with its repository is a copy, and the list of problems doesn't count it. A line above the list says how many copies there are, and **Show every finding** next to it lists them too. To see only what one pull request has, pick it under **Asset**.

**Download CSV** at the top saves what your filters show as a table for a spreadsheet, one row per place, with the copies in pull requests. The button says how many rows come. In the list of problems with a severity chosen, it doesn't: the list shows the problems whose most severe place has that severity, the file only the places that have it themselves. See [Exports](exports.md#findings-as-a-table-csv).

Drag the divider next to the list to make the right side wider, or focus it and use the arrow keys (this browser keeps the width). The columns of the list work the same way: drag the edge between two column names, or focus it and use the arrow keys, and double-click it (or press Enter) to go back to automatic widths. **Expand** shows the right side alone at full width, and **Back to findings** or Esc brings the list back. From a finding's details, you go back to its places first.

Under **Merged from**, if your administrator turned it on, [AI assist](ai-assist.md) can explain the finding, suggest a fix or give a triage hint.

What the details show depends on the kind of finding:

=== "Dependency"

    <a href="../assets/screens/finding-dependency-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dependency-mobile-light.webp 1.5x"><img src="../assets/screens/finding-dependency-light.webp#only-light" alt="A dependency finding in a container image: the package, the versions that fix it, the vulnerability ids, the risk and the package URL"></picture></a>
    <a href="../assets/screens/finding-dependency-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dependency-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-dependency-dark.webp#only-dark" alt="A dependency finding in a container image: the package, the versions that fix it, the vulnerability ids, the risk and the package URL"></picture></a>

=== "Code"

    <a href="../assets/screens/finding-code-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-code-mobile-light.webp 1.5x"><img src="../assets/screens/finding-code-light.webp#only-light" alt="A code finding: the rule, CWE, confidence and the flagged code"></picture></a>
    <a href="../assets/screens/finding-code-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-code-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-code-dark.webp#only-dark" alt="A code finding: the rule, CWE, confidence and the flagged code"></picture></a>

=== "Secret"

    <a href="../assets/screens/finding-secret-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-secret-mobile-light.webp 1.5x"><img src="../assets/screens/finding-secret-light.webp#only-light" alt="A secret finding: the rule and the file and line, without the secret itself"></picture></a>
    <a href="../assets/screens/finding-secret-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-secret-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-secret-dark.webp#only-dark" alt="A secret finding: the rule and the file and line, without the secret itself"></picture></a>

=== "DAST"

    <a href="../assets/screens/finding-dast-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-light.webp 1.5x"><img src="../assets/screens/finding-dast-light.webp#only-light" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>
    <a href="../assets/screens/finding-dast-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-dast-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-dast-dark.webp#only-dark" alt="A web app finding on juice-shop: the URL, method and redacted evidence from the response"></picture></a>

=== "Cloud"

    <a href="../assets/screens/finding-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/finding-cloud-light.webp#only-light" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>
    <a href="../assets/screens/finding-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-cloud-dark.webp#only-dark" alt="A cloud finding: the public S3 bucket check, with the service, bucket ARN, account, region and remediation"></picture></a>

=== "Crypto"

    <a href="../assets/screens/finding-crypto-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-crypto-mobile-light.webp 1.5x"><img src="../assets/screens/finding-crypto-light.webp#only-light" alt="A crypto finding in an image: a certificate that expires on 2027-01-10, with its subject, issuer, dates, path and layer"></picture></a>
    <a href="../assets/screens/finding-crypto-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-crypto-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-crypto-dark.webp#only-dark" alt="A crypto finding in an image: a certificate that expires on 2027-01-10, with its subject, issuer, dates, path and layer"></picture></a>

    See [Crypto findings](crypto.md).

With the API, `GET /v1/findings` lists every finding, and [`GET /v1/findings/groups`](../api/findings.md#list-problems) lists the problems. For example, Grype reported the requests 2.19.0 problem as `GHSA-x84v-xcm2-53pg` and OSV-Scanner as `PYSEC-2018-28`. Both are the same CVE, so Berite shows one finding:

```json
{
  "id": 2,
  "kind": "dependency",
  "rule_id": "CVE-2018-18074",
  "title": "Insufficiently Protected Credentials in Requests",
  "file": "requirements.txt",
  "purl": "pkg:pypi/requests@2.19.0",
  "severity": "high",
  "status": "open",
  "fixed_in": ["2.20.0"],
  "sources": [
    {"scanner": "grype", "rule_id": "GHSA-x84v-xcm2-53pg"},
    {"scanner": "osv-scanner", "rule_id": "PYSEC-2018-28"}
  ]
}
```

`fixed_in` lists the versions that fix it. An empty list means no fix is known yet.

A dependency finding also has `aliases`, the ids its sources gave the vulnerability, such as `["CVE-2021-44906", "GHSA-xvch-5gv4-984h"]`, and `vex`, the [VEX](vex.md) statement that applies to it, or `null`. In the app, that statement is the finding's **VEX** row.

Some Rust advisories are notices, not known vulnerabilities: a crate nobody maintains, or unsound code. They are low findings, titled for example "Unmaintained crate (RustSec notice): `atty` is unmaintained". If another source rates the same problem higher, its severity counts.

Code findings from different scanners merge when they are in the same file, on the same line and name the same weakness (CWE). For example, Bandit's `B602` and an Opengrep rule tagged CWE-78 on one `subprocess.call(cmd, shell=True)` line are one finding with both under `sources`, at the higher of their two severities and with both scanners' CWE ids. A few CWE ids count as one weakness, because scanners tag the same bug differently:

| Weakness | CWE ids that merge |
|---|---|
| OS command injection | 77, 78 |
| Cross-site scripting | 79, 80 |
| Code injection | 94, 95 |
| Weak hash | 327, 328 |
| Weak random numbers | 330, 338 |
| Hard-coded credentials | 259, 321, 798 |

Other CWE ids merge only with the same id, so two scanners that tag one bug with unrelated ids still show two findings. Two reports of one scanner on a line stay two findings. A finding keeps its id, fingerprint and triage when a second scanner joins it, also when its lines move later. Imported SARIF results never merge with a scan's findings.

### IaC findings from two scanners

Opengrep's findings on Dockerfiles and Containerfiles, Terraform and OpenTofu files (`.tf`, `.tofu`, `.tfvars`, `.hcl`) and YAML files (`.yaml`, `.yml`: Kubernetes manifests, CI workflows, compose files) are IaC findings, like Trivy's. Lockfiles such as `pnpm-lock.yaml` and Helm's `.tpl` templates are not IaC here.

A Berite rule that finds a problem Trivy also checks names Trivy's check ids in the rule (`metadata.trivy`, see [Rules](../contribute/rules.md#trivy-checks)). An Opengrep finding joins Trivy's finding when all of these hold:

- the rule names Trivy's check,
- it is in the same file,
- its line is inside the lines of the resource Trivy flagged.

The result is one finding with both scanners under `sources`. It keeps Trivy's fingerprint (check + file + resource) and resource, so existing IaC findings and their triage don't change. In a scan where both report it, it has Trivy's title and line, Opengrep's flagged code and the higher of the two severities; when only one of them reports it, that scanner's. For example, Trivy's `DS-0002` and a rule naming `DS-0002` on the last `USER root` line of a Dockerfile are one finding. Every other Opengrep IaC finding is a finding of its own, keyed like a code finding (rule + file + flagged code).

IaC findings have no severity threshold: Opengrep's are stored at every severity, like Trivy's, and `BERITE_SAST_MIN_SEVERITY` and `sast_not_reported` count only code findings.

### Secrets from two scanners

Gitleaks and Betterleaks often find the same secret. When both report the same secret in the same file, Berite keeps one finding with both scanners under `sources`, each with its own rule id, at the higher of their two severities. In the app, the details list both under **Merged from 2 sources**. With **View** set to **Every finding**, **Reported by** in the list says **2 sources**. Two sources mean two scanners agree that this is a secret; it is still one secret to remove or rotate.

A secret only one of them finds lists that scanner alone, for example `betterleaks` for a made-up password that Gitleaks' rules skip, at medium or low. [What Berite checks](checks.md#secrets) explains the two scanners.

Now and then a Betterleaks finding's file has `REDACTED` in place of a folder or file name, such as `app/REDACTED/models/user_test.rb`. Betterleaks hides a found value everywhere it appears, its file path included. When that value, often a made-up one such as `admin`, is also part of a path and Berite can't tell which file it was, the finding keeps that path. Search the repository for the rest of the path to find the file.

<a href="../assets/screens/finding-secret-sources-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-secret-sources-mobile-light.webp 1.5x"><img src="../assets/screens/finding-secret-sources-light.webp#only-light" alt="Secrets in Every finding: aws-access-token and github-pat, each reported by 2 sources, above two generic-password findings reported by betterleaks. The aws-access-token details, without the secret, end with Merged from 2 sources: betterleaks aws-access-token and gitleaks aws-access-token"></picture></a>
<a href="../assets/screens/finding-secret-sources-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-secret-sources-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-secret-sources-dark.webp#only-dark" alt="Secrets in Every finding: aws-access-token and github-pat, each reported by 2 sources, above two generic-password findings reported by betterleaks. The aws-access-token details, without the secret, end with Merged from 2 sources: betterleaks aws-access-token and gitleaks aws-access-token"></picture></a>

With the API, a `github-pat` finding from both scanners is:

```json
{
  "id": 2,
  "kind": "secret",
  "scanner": "gitleaks",
  "rule_id": "github-pat",
  "file": "config/settings.py",
  "line": 3,
  "severity": "high",
  "status": "open",
  "sources": [
    {"scanner": "betterleaks", "rule_id": "github-pat"},
    {"scanner": "gitleaks", "rule_id": "github-pat"}
  ]
}
```

`scanner` and `rule_id` are those of the scanner that reported it first; `sources` lists both.

## Status

| Status | Meaning |
|---|---|
| `open` | The last scan that could see it reported it |
| `fixed` | A later scan of the same thing didn't report it |
| `ignored` | Someone marked it as a false positive or an accepted risk, or a `.beriteignore` file or a [VEX](vex.md) statement ignored it, see [Triage](triage.md) |

A fixed finding that comes back is **reopened**: it is open again, and its `reopen_count` goes up. It counts under `reopened_findings` in that scan, not under `new_findings`.

## Fixed means "could have seen it"

A scan marks a finding fixed only if it could have seen it. Some examples:

- A scan of tracked files never fixes a finding in an untracked file.
- A scan of the `feature` branch never fixes a finding on `main`. Each branch, tag or pull request keeps its own findings.
- A web app scan fixes findings only after Nuclei and Artemis ran all their checks, and only findings that every scanner which reported them checked again: turning Nuclei's active checks, Artemis or its injection checks off leaves their findings open. When ZAP's one-minute crawl was cut short, its findings stay open too, and the scan shows a `dast` [coverage gap](coverage-gaps.md).
- A cloud service the scanner couldn't read keeps its open findings open.
- A code finding two scanners reported stays open while either still reports it. It is fixed only when both ran on its file and neither reports it.
- The same holds for an IaC finding Trivy and Opengrep both reported. A file Opengrep couldn't check (an `iac` [coverage gap](coverage-gaps.md)) keeps its open Opengrep findings open, and never fixes a Trivy finding.
- An image scan whose crypto check couldn't run keeps the image's open crypto findings open, see [Crypto findings](crypto.md#when-the-check-cant-run).
- An [imported SBOM](sbom-import.md) fixes only findings of its own product, and only those it no longer lists. Their location is the whole SBOM (`file` is `.`).
- A package that is still declared but lost its exact version keeps its findings open, for example when `flask==0.12` becomes `flask`, or a lockfile is deleted or broken (a merge conflict) while a `package.json` next to it or in a folder below still lists packages (then all the findings of that lockfile stay open). They turn fixed once the package is gone, or its version is known again and safe. When several files declare the package, the file named in the finding decides as long as it still names the package. If it no longer does, or is gone, the finding stays open only while no file has an exact version of the package. A deleted lockfile whose manifest still lists packages is the exception: its findings stay open either way. The scan shows a `vulnerabilities` [coverage gap](coverage-gaps.md).
- A license finding stays open while its package is still listed but the scan can't tell its license any more, for example after `BERITE_GO_MODCACHE` was unset. It turns fixed once the package is gone, or its license is known again and allowed. The scan shows a `licenses` [coverage gap](coverage-gaps.md).
- When a Go module is missing, some of gosec's checks (`G113`, `G115`, `G118` to `G124`, `G407` to `G409`, `G602` and `G701` to `G710`) can't run on the package that imports it, nor on packages that import that one. Their open findings there stay open until the module is back or the file is deleted. That is also so when the push that fixes the code adds the package's first third-party import: set up a module cache (`BERITE_GO_MODCACHE`), vendor the modules, or ignore the finding. gosec's other rules still run, but they can miss code that uses the module: a finding they reported while the module was there stays open as long as its flagged lines are still in the file. The scan shows a `code` [coverage gap](coverage-gaps.md) for the package that imports the module.
- The same checks can't finish on a package when gosec runs out of memory. Their open findings there stay open until a scan has enough memory. gosec's other rules still run. The scan shows a `code` [coverage gap](coverage-gaps.md) for each package.

## Filter the list

In **Findings**, select a severity in the row of counts at the top, or **All** for every severity. The counts are problems, and a problem counts at its highest severity. In **Every finding**, they are findings.

Above the list, filter by asset, kind, reachability, exploits, status and triage. A problem's row then counts only the places that match. The menu has a link to each kind, under **Findings by kind**. **Order** puts the most severe or the most urgent problems first, and **View** switches between **Problems** and **Every finding**.

In a narrower window, these menus are behind a **Filters** button. It says how many are set, for example **Filters (2)**. Where these docs tell you to set a filter, select that button first.

**Triage** set to **Ignored by VEX**, with **Status** set to **Ignored**, lists what a [VEX](vex.md) statement ignored. When nothing matches, **Show all** clears the filters. The filters stay in the page's URL, so you can share a filtered list.

If the list takes too long, the page asks you to pick a kind or an asset. That makes the list shorter.

<a href="../assets/screens/findings-list-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/findings-list-mobile-light.webp 1.5x"><img src="../assets/screens/findings-list-light.webp#only-light" alt="The Findings page: open problems counted by severity after an All card, the open Filters button with the Asset, Kind, Reachability, Exploits, Status, Triage, Order and View menus, and the list of problems with their severity and places"></picture></a>
<a href="../assets/screens/findings-list-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/findings-list-mobile-dark.webp 1.5x"><img src="../assets/screens/findings-list-dark.webp#only-dark" alt="The Findings page: open problems counted by severity after an All card, the open Filters button with the Asset, Kind, Reachability, Exploits, Status, Triage, Order and View menus, and the list of problems with their severity and places"></picture></a>

The API takes the same filters as query parameters, for example `GET /v1/findings?kind=dependency&status=open`. See [Findings](../api/findings.md).

Secret findings never show the secret. Code snippets and web evidence are redacted before they are stored.
