---
revision_date: 2026-12-27
---

# VEX

A VEX (Vulnerability Exploitability eXchange) document says whether a known vulnerability affects a package, as its vendor or your team sees it. For example: "lodash 4.17.15 has CVE-2021-23337, but we never call `_.template`, so we are not affected." Berite reads these statements and applies them to dependency findings, so you don't have to ignore each such finding by hand.

Berite reads two formats, both as JSON:

- **OpenVEX** (`@context` `https://openvex.dev/ns/…`)
- **CycloneDX VEX**: a CycloneDX file with `vulnerabilities[].analysis`

CSAF is not read. A CSAF file in the repository is reported as a [coverage gap](coverage-gaps.md).

## What a statement does

| OpenVEX status | CycloneDX `analysis.state` | The finding |
|---|---|---|
| `not_affected` | `not_affected`, `false_positive` | Ignored, with reason `vex`. Its note is the justification and the statement, for example `vulnerable_code_not_in_execute_path: We never call _.template.` |
| `fixed` | `resolved`, `resolved_with_pedigree` | Ignored, with reason `vex`. Its note starts with `fixed`, for example `fixed: Patched in our build of minimist.` |
| `affected` | `exploitable` | Stays open. The finding shows the statement and the action, such as `update` |
| `under_investigation` | `in_triage` | Stays open. The finding shows the statement |

VEX applies only to dependency findings. Code, secret, IaC, license, web app and cloud findings are never touched.

An ignored finding doesn't count in a scan's numbers, like any [ignored finding](triage.md). A finding you ignored by hand stays as you set it: VEX never changes it.

## Malware is never hidden

A statement can't ignore a malicious package. A finding is malware when it has a `MAL-` id, as its id or as one of its aliases, when its title says malware, malicious code, a malicious package or a malicious version (GitHub's malware advisories, whose GHSA id often has no `MAL-` alias), when its advisory has the weakness `CWE-506`, "Embedded Malicious Code" (such as the backdoored `event-stream` 3.3.6), or when another finding on the same package of the same target has a `MAL-` id. A `not_affected` or `fixed` statement for it is not applied, and the finding stays open. A vendor can't vouch for a package that someone published to attack you.

The scan reports each refusal as a coverage gap with check `vex`:

```json
{
  "fix": "",
  "file": ".",
  "check": "vex",
  "count": 1,
  "reason": "VEX can't ignore malware: a statement says not_affected or fixed for a malicious package, which stays open",
  "examples": ["GHSA-5h8r-gv8j-cx9h"],
  "ecosystem": ""
}
```

Here the statement named `MAL-2022-10`, and the finding's id is `GHSA-5h8r-gv8j-cx9h` with `MAL-2022-10` as an alias. In the app, the finding's **VEX** row says **Not applied: VEX never ignores malware.**

## Where statements come from

Berite takes statements from three places. It pools them for each scanned folder, repository, image or SBOM product.

### Files in the repository

Put an OpenVEX or CycloneDX VEX file at the root of the folder or repository you scan:

- `.openvex.json`
- any `.json` file right inside a `.vex/` folder, such as `.vex/lodash.json`

A folder scan reads them like [`.beriteignore`](triage.md#ignore-whole-folders-with-beriteignore): in a Git work tree, only once Git tracks them. Every scan applies them again, so a change takes effect on the next scan.

A file that Berite can't use is not applied at all, never in part, and shows up as one coverage gap with check `vex`. That happens when the file:

- isn't valid OpenVEX or CycloneDX VEX, or is CSAF;
- is over 1 MiB, or the files together are over 8 MiB;
- stores over 8 MiB once its statements are split into one per package (see [the limits](../api/vex.md));
- has a name with characters other than letters, digits, space and `. _ / -`;
- is a symlink, or a folder inside `.vex/` (subfolders aren't read).

Berite reads at most 32 files (the rest make one gap) and stops once the files it read pass 8 MiB together (each file left makes a gap). An empty statement (`{}`, or a CycloneDX vulnerability without an `analysis`) is skipped. This is the gap for a CSAF file in `.vex/`:

```json
{"fix": "", "file": ".vex/advisory.json", "check": "vex", "count": 1, "reason": "This VEX file was not applied, so its statements ignore nothing", "examples": ["CSAF is not supported: use OpenVEX or CycloneDX VEX"], "ecosystem": ""}
```

This is the `.openvex.json` that ignored the lodash finding above:

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://example.com/vex/shop",
  "author": "shop maintainers",
  "timestamp": "2026-12-01T09:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2021-23337"},
      "products": [{"@id": "pkg:npm/lodash@4.17.15"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "We never call _.template."
    }
  ]
}
```

### Uploads

For statements that don't live in the code, such as a vendor's VEX for an image you run, upload the document. It applies at once and on every later scan.

1. Open a scan of the folder, repository, image or SBOM product.
2. Under **VEX documents**, choose the file and select **Upload VEX**.

<a href="../assets/screens/scan-vex-docs-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-vex-docs-mobile-light.webp 1.5x"><img src="../assets/screens/scan-vex-docs-light.webp#only-light" alt="The VEX documents panel of a scan: two uploaded documents, one OpenVEX by Vendor PSIRT and one CycloneDX by Security team, each with its statements, findings matched, upload time and a Delete button, then the VEX file picker and the Upload VEX button"></picture></a>
<a href="../assets/screens/scan-vex-docs-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-vex-docs-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-vex-docs-dark.webp#only-dark" alt="The VEX documents panel of a scan: two uploaded documents, one OpenVEX by Vendor PSIRT and one CycloneDX by Security team, each with its statements, findings matched, upload time and a Delete button, then the VEX file picker and the Upload VEX button"></picture></a>

A document uploaded for a repository covers all its branches and pull requests. Web apps and cloud accounts have no dependency findings, so their scans have no panel.

With the API, `POST /v1/vex?asset=…` with the file as the body. See [API → VEX](../api/vex.md).

A document is known by its id (OpenVEX `@id`, CycloneDX `serialNumber`). To change one, upload it again with a higher `version`: it replaces the old one. The same or a lower version is refused.

An upload is also refused when, together with the other documents of the folder, repository, image or product (uploaded and from an imported SBOM), it would pass 1,000 documents, or the limits of one document: 10,000 statements and 8 MiB stored (see [the limits](../api/vex.md)). Delete a document or merge several into one first. An SBOM import whose VEX would pass them is refused the same way.

### Inside an imported SBOM

A CycloneDX SBOM can carry VEX in its `vulnerabilities[]`. When you [import an SBOM](sbom-import.md), Berite stores those statements with the product and applies them. The product's next SBOM replaces them, also when it has none: then the findings they ignored open again.

## How a statement finds its finding

A statement applies to a dependency finding when both match:

- **The package:** the package URL, without qualifiers such as `?arch=`. With a version, only that version; without one, such as `pkg:npm/minimist`, every version. A CycloneDX statement can list versions or a `vers:` range in `affects[].versions`; a range over 4 KB is counted as unmatched.
- **The vulnerability:** its name or one of its aliases equals the finding's id or one of the finding's aliases, in any case. A statement about `GHSA-xvch-5gv4-984h` applies to a finding with id `CVE-2021-44906`, because the finding lists both.

A statement that names a package by CPE, or by anything other than a package URL, matches nothing; it is counted as unmatched.

When several statements apply to one finding, from any source, the one with the latest timestamp wins. The timestamp is the statement's own, else the document's, else the upload time; a repository file without any counts as the scan time. A timestamp later than the upload (or the scan, for a repository file) counts as that time, so a statement dated in the future can't win over the ones that come after it. On equal timestamps, the safer status wins: `affected`, then `under_investigation`, then `fixed`, then `not_affected`.

## Pull requests use the target branch's files

A pull request or merge request scan reads the VEX files of the branch it targets, never those in the pull request. So a pull request can't hide its own findings by adding a `.vex/` file; the file applies once it is merged.

A pull request into a branch other than the default branch also reads the default branch's files. A statement from the files ignores a finding only if both branches' files ignore it. Gaps from the default branch's files name `(default branch)` after the file, for example `.vex/lodash.json (default branch)`.

Documents uploaded for the repository apply to pull requests as they do to branches.

The commit status counts new findings that VEX ignored, for example `2 new (1 critical/high), 10 open, 1 ignored by VEX`, and the comment says **1 new ignored by VEX.** They don't fail the check.

!!! warning "Not verified yet"
    Pull request scans need a real GitHub or GitLab repository with a token and a webhook. We haven't run them for this page; the rules above are from the code and its tests.

## What a scan reports

A scan of something with VEX shows one line with what VEX did, and a **VEX not fully applied** panel for its gaps:

<a href="../assets/screens/scan-vex-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-vex-mobile-light.webp 1.5x"><img src="../assets/screens/scan-vex-light.webp#only-light" alt="A scan page: VEX not fully applied, 2 problems: the malware refusal for GHSA-5h8r-gv8j-cx9h and the CSAF file .vex/advisory.json. Below it: When this scan ran, 2 findings were ignored by VEX (1 file, 2 documents, 6 statements). 1 affected and 1 under investigation stayed open. 1 statement covers every version of a package. Show them"></picture></a>
<a href="../assets/screens/scan-vex-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-vex-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-vex-dark.webp#only-dark" alt="A scan page: VEX not fully applied, 2 problems: the malware refusal for GHSA-5h8r-gv8j-cx9h and the CSAF file .vex/advisory.json. Below it: When this scan ran, 2 findings were ignored by VEX (1 file, 2 documents, 6 statements). 1 affected and 1 under investigation stayed open. 1 statement covers every version of a package. Show them"></picture></a>

The line counts what happened when the scan ran. An upload or delete after that changes the findings at once, but not the scan's line.

With the API, it is the scan's `vex` field:

```json
"vex": {"files": 1, "ignored": 2, "affected": 1, "documents": 2, "unmatched": 0, "statements": 6, "versionless": 1, "under_investigation": 1}
```

| Field | Meaning |
|---|---|
| `files` | Repository VEX files applied |
| `documents` | Uploaded and SBOM documents of the folder, repository, image or product |
| `statements` | Statements from both, one per package |
| `ignored` | Findings ignored by VEX |
| `affected`, `under_investigation` | Findings that a statement with that status keeps open |
| `unmatched` | Statements that matched no finding, plus packages named in a way no finding can match |
| `versionless` | Statements for every version of a package: without a version, or with a range that has no upper bound, such as `vers:npm/*` or `vers:npm/>=0` |

`vex` is `null` when there is no VEX at all.

## See and undo it

In **Findings**, set **Triage** to **Ignored by VEX** and **Status** to **Ignored**. Select a problem, then a place: its details have a **VEX** row with the status, justification, statement and where it comes from.

<a href="../assets/screens/finding-vex-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-vex-mobile-light.webp 1.5x"><img src="../assets/screens/finding-vex-light.webp#only-light" alt="A minimist finding with status ignored by VEX. Its VEX row says Not affected, inline_mitigations_already_exist, argv is parsed from constants only, from Vendor PSIRT, document v1. A hint replaces the Restore button: delete its document on the page of scan 8, or upload a newer version without it, and it reopens at once"></picture></a>
<a href="../assets/screens/finding-vex-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-vex-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-vex-dark.webp#only-dark" alt="A minimist finding with status ignored by VEX. Its VEX row says Not affected, inline_mitigations_already_exist, argv is parsed from constants only, from Vendor PSIRT, document v1. A hint replaces the Restore button: delete its document on the page of scan 8, or upload a newer version without it, and it reopens at once"></picture></a>

There is no **Restore** button: change the statement where it lives.

| Source | To undo it | Takes effect |
|---|---|---|
| A repository file | Edit or remove the file | On the next scan |
| An upload | **Delete** it under **VEX documents**, or upload a higher version without the statement | At once |
| An imported SBOM | **Delete** it under **VEX documents**, or import the product's next SBOM without it | At once, or when that import runs |

Restoring such a finding with the API (`PATCH` with `{"status":"open"}`) lasts only until the next scan, which applies the statement again.

## In exports

The scan's SARIF export marks findings ignored by VEX as suppressed, and adds the status of `affected` and `under_investigation` statements. See [Exports](exports.md#vex-in-sarif).
