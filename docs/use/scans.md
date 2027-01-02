---
revision_date: 2027-01-02
---

# Scans

A scan is one run of Berite's scanners against one thing: a folder, a repository, an image, a web app or a cloud account. An import runs Berite's checks on a file another tool made: a SARIF file or an SBOM.

## Start a scan

In the app, open **Scans**, pick what to scan, fill in the field and select **Start scan**. Members can scan again what Berite knows. [Something new](accounts.md#what-counts-as-new) needs an Admin.

=== "Directory"

    <a href="../assets/screens/scan-start-directory-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-directory-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-directory-light.webp#only-light" alt="The Start scan form on the Scans page with Directory selected and nodegoat typed in the Directory field"></picture></a>
    <a href="../assets/screens/scan-start-directory-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-directory-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-directory-dark.webp#only-dark" alt="The Start scan form on the Scans page with Directory selected and nodegoat typed in the Directory field"></picture></a>

    A folder under the scan root. Type its path relative to the root.

=== "Repository"

    <a href="../assets/screens/scan-start-repository-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-repository-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-repository-light.webp#only-light" alt="The Start scan form with Repository selected, a registered GitHub repository chosen and master as the branch"></picture></a>
    <a href="../assets/screens/scan-start-repository-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-repository-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-repository-dark.webp#only-dark" alt="The Start scan form with Repository selected, a registered GitHub repository chosen and master as the branch"></picture></a>

    A branch, tag or commit of a registered repository, see [Repositories](repositories/index.md). Empty means the default branch.

=== "Container image"

    <a href="../assets/screens/scan-start-image-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-image-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-image-light.webp#only-light" alt="The Start scan form with Container image selected and node:16.20.2-alpine3.18 typed in the Image field"></picture></a>
    <a href="../assets/screens/scan-start-image-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-image-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-image-dark.webp#only-dark" alt="The Start scan form with Container image selected and node:16.20.2-alpine3.18 typed in the Image field"></picture></a>

    An image already in the server's Docker, see [Container images](container-images.md), or one from your registry, see [Images from a container registry](registries.md).

=== "Web app URL"

    <a href="../assets/screens/scan-start-webapp-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-webapp-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-webapp-light.webp#only-light" alt="The Start scan form with Web app URL selected and http://juice-shop:3000/ typed in the URL field"></picture></a>
    <a href="../assets/screens/scan-start-webapp-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-webapp-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-webapp-dark.webp#only-dark" alt="The Start scan form with Web app URL selected and http://juice-shop:3000/ typed in the URL field"></picture></a>

    A running web app on the allow-list, see [Web apps](web-apps.md).

=== "Cloud account"

    <a href="../assets/screens/scan-start-cloud-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-cloud-light.webp#only-light" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>
    <a href="../assets/screens/scan-start-cloud-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-cloud-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-cloud-dark.webp#only-dark" alt="The Start scan form with Cloud account selected and AWS chosen as the provider"></picture></a>

    The AWS account, Azure subscriptions, Google Cloud projects or OCI tenancy of the worker's read-only credentials, see [Cloud accounts](cloud-accounts.md).

=== "Kubernetes cluster"

    The cluster the worker has a read-only token for, see [Kubernetes clusters](kubernetes.md).

=== "Import SBOM"

    <a href="../assets/screens/scan-start-sbom-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-sbom-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-sbom-light.webp#only-light" alt="The Start scan form with Import SBOM selected, the file shop-api-1.6.0.cdx.json chosen and shop-api typed under Product"></picture></a>
    <a href="../assets/screens/scan-start-sbom-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-sbom-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-sbom-dark.webp#only-dark" alt="The Start scan form with Import SBOM selected, the file shop-api-1.6.0.cdx.json chosen and shop-api typed under Product"></picture></a>

    A CycloneDX or SPDX JSON file, or a [CSV table](sbom-import.md#import-a-table-csv), of a product you can't scan yourself, see [Import an SBOM](sbom-import.md). Select **Import** instead of **Start scan**.

With the API, send the same choice as `POST /v1/scans` (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"path":"myrepo"}' http://127.0.0.1:8080/v1/scans
```

| In the app | API body |
|---|---|
| Directory | `{"path":"myrepo"}` |
| Repository | `{"repo_id":1,"ref":"main"}` |
| Container image | `{"image":"alpine:3.20.3"}`, or for a line of your registry `{"image":"harbor.example.com/tools/app:stable"}` |
| Web app URL | `{"target":"http://app:8080/"}` |
| Cloud account | `{"cloud":"aws"}` |
| Import SARIF | `POST /v1/imports`, see [below](#import-results-from-another-tool) |
| Import SBOM | `POST /v1/imports`, see [Import an SBOM](sbom-import.md#import-with-the-api) |

The API answers `202` with `{"id":1,"status":"queued"}` and the scan's URL in `Location`.

## The scans list

**Scans** lists every scan, newest first, with its status, open, new and fixed findings and how long it took. An SBOM import shows as the product followed by **(SBOM)**, for example **shop-api (SBOM)**. Select a row to open the scan.

A link on the [dashboard](dashboard.md) can open this list with a filter, for example only the failed scans. The line above the list then says which scans it shows, and **Show all scans** takes the filter away.

<a href="../assets/screens/scans-list-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scans-list-mobile-light.webp 1.5x"><img src="../assets/screens/scans-list-light.webp#only-light" alt="The Scans page: the Start scan form and a list of scans of two images from Harbor with their tags, an imported SBOM, an image in the server's Docker and five folders, with their status and finding counts"></picture></a>
<a href="../assets/screens/scans-list-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scans-list-mobile-dark.webp 1.5x"><img src="../assets/screens/scans-list-dark.webp#only-dark" alt="The Scans page: the Start scan form and a list of scans of two images from Harbor with their tags, an imported SBOM, an image in the server's Docker and five folders, with their status and finding counts"></picture></a>

With the API: `GET /v1/scans`, or `GET /v1/scans?type=sbom` for SBOM imports only. [More filters](../api/scans.md#list-scans).

A scan is `queued`, then `running`, then `done` or `failed`. A failed scan has an error class that says why, such as `vulndb_stale` or `repo_too_large`. [Troubleshooting](../run/troubleshooting.md) lists them all.

## Folders and Git

When the folder is a Git work tree, Berite scans only the files Git tracks. Files you ignore in `.gitignore` (a local `.env`, build output) are skipped. To scan them too, start the scan through the API with `"include_untracked": true`.

A finding in a file you removed with `git rm` or `git mv` is fixed by the next scan. A work tree that tracks more files than `BERITE_REPO_MAX_FILES` (300,000), more than `BERITE_REPO_MAX_BYTES` (2 GiB) of them, or over 16 MiB of path names fails with `repo_too_large`.

## What a scan reports

Open a scan from the list. The top row has its counts; below them are its [coverage gaps](coverage-gaps.md), its [exports](exports.md) and the findings it saw.

<a href="../assets/screens/scan-counts-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-counts-mobile-light.webp 1.5x"><img src="../assets/screens/scan-counts-light.webp#only-light" alt="Scan 1 of nodegoat: done, with open findings split by kind, new, fixed, scanner reports and the dup ratio"></picture></a>
<a href="../assets/screens/scan-counts-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-counts-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-counts-dark.webp#only-dark" alt="Scan 1 of nodegoat: done, with open findings split by kind, new, fixed, scanner reports and the dup ratio"></picture></a>

With the API, `GET /v1/scans/{id}`. The main numbers:

| Field | Meaning |
|---|---|
| `findings` | Open findings this scan saw |
| `findings_by_kind` | The same, split into `secret`, `dependency`, `iac`, `license`, `sast`, `dast`, `cloud`, `crypto` |
| `new_findings` | Seen for the first time |
| `fixed_findings` | Open before, gone now |
| `reopened_findings` | Fixed before, back now |
| `raw_findings`, `dup_ratio` | What the scanners reported before merging, and how many reports became one finding |
| `coverage_gaps` | What the scan couldn't check: see [Coverage gaps](coverage-gaps.md) |
| `sast_not_reported` | Code findings below the severity threshold, counted but not stored. A tool set to `null` in `by_tool` wasn't counted: its results are missing from the scan, and a coverage gap says why |
| `ignore_file` | What the repository's `.beriteignore` did: `patterns` applied, findings it `ignored`, lines not applied (`gaps`). `null` without the file: see [Triage](triage.md#ignore-whole-folders-with-beriteignore) |
| `vex` | What VEX statements did: findings they `ignored`, those `affected` or `under_investigation` kept open, and the files, documents and statements read. `null` without VEX: see [VEX](vex.md#what-a-scan-reports) |
| `sbom` | For an SBOM import: the product, its version, the format and the number of components, see [Import an SBOM](sbom-import.md#what-an-import-reports). `null` for every other scan |
| `vm` | For the report of a [VM](vms.md): its system, kernel and number of packages. `null` for every other scan |
| `crypto` | For an image scan: the certificates, keys and algorithms it found, see [Crypto findings](crypto.md#with-the-api). `null` for every other scan, and when the crypto check couldn't run |

Ignored findings are never counted. On our test project, the first scan merged 20 scanner reports into 10 findings (`dup_ratio` 2).

## Import results from another tool

If you already run a scanner Berite doesn't, such as CodeQL or Semgrep, import its SARIF 2.1.0 file. In the app, pick **Import SARIF**, choose the file (up to 20 MiB) and the folder or repository it belongs to. Each result becomes a `sast` finding. A later import from the same tool marks its missing results as fixed. See [Imports](../api/imports.md) for the API.

To check the components of software you can't scan, such as a vendor's product, import its SBOM instead: see [Import an SBOM](sbom-import.md).
