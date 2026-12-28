---
revision_date: 2026-12-28
---

# Exports

Every finished scan has five downloads. In the app, open the scan and use the buttons under **Exports**: three for the SBOM and two for the findings. A scan of a web app, a cloud account or a cluster and a SARIF import have no SBOM, so they have only the **Findings** part. If a download breaks off, the app says so and saves nothing.

<a href="../assets/screens/scan-exports-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-light.webp 1.5x"><img src="../assets/screens/scan-exports-light.webp#only-light" alt="The Exports panel of a scan in two parts: SBOM with the buttons Download CycloneDX, Download SPDX and Download CSV, and Findings with Download JSON and Download CSV, next to the scan's details"></picture></a>
<a href="../assets/screens/scan-exports-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-exports-dark.webp#only-dark" alt="The Exports panel of a scan in two parts: SBOM with the buttons Download CycloneDX, Download SPDX and Download CSV, and Findings with Download JSON and Download CSV, next to the scan's details"></picture></a>

With the API, they are `GET /v1/scans/{id}/sbom`, `/spdx`, `/sbom.csv` and `/sarif`, and `GET /v1/findings.csv?scan={id}`.

| Part | Button | Format | Content type | What's in it |
|---|---|---|---|---|
| SBOM | Download CycloneDX | CycloneDX 1.7 JSON | `application/vnd.cyclonedx+json` | Every component (package) the scan found. For an image, also its certificates, keys and algorithms (a CBOM), see [below](#crypto-assets-in-the-sbom) |
| SBOM | Download SPDX | SPDX 2.3 JSON | `application/spdx+json` | The same packages, for tools that read SPDX, without the certificates, keys and algorithms |
| SBOM | Download CSV | CSV | `text/csv` | The same packages as a [table](#sbom-as-a-table-csv) for a spreadsheet, without the certificates, keys and algorithms |
| Findings | Download JSON | SARIF 2.1.0, which is JSON | `application/sarif+json` | The scan's findings, one result per finding, with the scanners and their versions |
| Findings | Download CSV | CSV | `text/csv` | The findings last seen in this scan as a [table](#findings-as-a-table-csv) for a spreadsheet |

With the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom  -o sbom.cdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/spdx  -o sbom.spdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sarif -o findings.sarif
```

## Where to use them

- **SBOM:** keep it with a release, hand it to a customer, or load it into Dependency-Track.
- **SARIF:** **Download JSON** in the app. Load it into DefectDojo or GitHub code scanning. Ignored findings come with a suppression and your reason: `kind` `external` when you ignored them in Berite, `inSource` when the repository's `.beriteignore` did. See [Triage](triage.md#in-exports). Findings ignored by VEX, too: see below.

A web app result in SARIF points at its URL, not a file. Scans made before SPDX export existed have no SPDX file; the SPDX button explains that.

For an [imported SBOM](sbom-import.md), **Download CycloneDX** gives Berite's copy, normalised from your upload: CycloneDX 1.6 with the product and the components Berite checked (type, group, name, version, package URL, CPE and licenses), nothing else from your file. CycloneDX takes a list of licenses or one SPDX expression, so a component with an expression gets all its licenses as one expression joined with `AND`, and a license name inside it becomes a `LicenseRef-` id. The SPDX file is converted from that copy and names the product and its version.

## SBOM as a table (CSV)

`GET /v1/scans/{id}/sbom.csv` gives the scan's packages as a table, one row each. It works for every scan that has a CycloneDX file, old ones too. This is the export of the [example import](sbom-import.md#import-a-table-csv):

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom.csv
name,version,purl,type,group,cpe,licenses
Django,4.2.1,pkg:pypi/django@4.2.1,library,,,BSD-3-Clause
core,7.0.0,pkg:npm/%40babel/core@7.0.0,library,'@babel,,MIT
libssl3,3.3.2-r0,pkg:apk/alpine/libssl3@3.3.2-r0?distro=alpine-3.20.3&upstream=openssl,library,,,Apache-2.0
lodash,4.17.20,pkg:npm/lodash@4.17.20,library,,,MIT
log4j-core,2.14.1,pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1,library,org.apache.logging.log4j,,Apache-2.0
vendor-sdk,3.2.0,,library,,,
```

- Several licenses in one cell have ` | ` between them. A `|` in a license's name is written `||`.
- Certificates, keys, algorithms and files are left out.
- You can [import the file again](sbom-import.md#import-a-table-csv), for example into another Berite: it gives the same packages, with the same package URLs and licenses.

## Findings as a table (CSV)

In the app, **Download CSV** at the top of [Findings](findings.md) saves the findings your filters show, and the one on a scan's page, in the **Findings** part of **Exports**, saves that scan's.

With the API, `GET /v1/findings.csv` gives the findings, one row per place. It takes the filters of the findings list and `severity`, so `?scan=1` is one scan's findings and `?status=open&severity=critical` all open critical ones:

```sh
curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings.csv?scan=1' -o findings.csv
```

The table never has code, evidence, descriptions or AI answers. They can hold your source code, and they make a table hard to read. The link in the `url` column opens the finding in Berite. [Findings as a table](../api/findings.md#findings-as-a-table-csv) lists the columns.

## Open a CSV export in a spreadsheet

Both files are UTF-8 with commas between the cells. They start with a byte order mark, because Excel shows letters such as ş and ü wrong without one.

- **Import the file instead of double-clicking it.** In Excel, use **Data > From Text/CSV**, with a comma as the delimiter and no data type detection. A double-click puts each row into one cell in countries where Excel expects semicolons, and turns versions such as `1.10` into numbers or dates.
- **A `'` in front of a cell is ours.** Names, file paths and notes come from the scanned software and from people. A cell that starts with `=`, `+`, `-`, `@`, a tab or a line break could run as a formula, so Berite puts a `'` in front of it. It does the same inside a cell, after a semicolon, a tab or a line break, where some spreadsheets start a new cell. Berite's own import takes it away again; another program has to do that itself.

!!! warning "Not verified yet"
    We tested the files with programs that read CSV, not in Excel. What this section says about Excel comes from its documentation and from OWASP's page on CSV injection.

## Crypto assets in the SBOM

For an image scan, the CycloneDX file also lists the image's [crypto inventory](crypto.md): each certificate, key and algorithm is a component of type `cryptographic-asset`, with the paths it was found at and their layers. Trust-store certificates are in it too; key values never are. One of them:

```json
{"bom-ref":"crypto:algorithm:oid:1.2.840.10040.4.1:key-size%3D2048%2Csubgroup-size%3D224","type":"cryptographic-asset","name":"DSA-2048","evidence":{"occurrences":[{"location":"app/tls/dsa.crt","additionalContext":"aquasecurity:trivy:LayerDiffID=sha256:880eed258109f5e2e709930543ff53c183cc8723f4b017f3023bcdaba2f30161"}]},"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"2048-224","algorithmFamily":"DSA","classicalSecurityLevel":112,"nistQuantumSecurityLevel":0},"oid":"1.2.840.10040.4.1"}}
```

On the scan page, the sentences beside the buttons say so: **Download CycloneDX** adds the image's certificates, keys and algorithms (CBOM), and **Download SPDX** and the SBOM's **Download CSV** have the same components without the CBOM. The SARIF file has crypto findings like any other finding.

## VEX in SARIF

A finding that a [VEX](vex.md) statement ignored has a suppression whose justification is `vex`, the status, the justification and the statement. Its `kind` is `inSource` when the statement comes from a file in the repository, and `external` when it comes from an upload or an SBOM:

```json
{"ruleId":"CVE-2021-23337","suppressions":[{"kind":"inSource","status":"accepted","justification":"vex: not_affected (vulnerable_code_not_in_execute_path): We never call _.template."}]}
{"ruleId":"CVE-2021-44906","suppressions":[{"kind":"external","status":"accepted","justification":"vex: fixed: Patched in our build of minimist."}]}
```

A finding that an `affected` or `under_investigation` statement keeps open has no suppression, but its `properties` carry the statement's status and action:

```json
{"ruleId":"CVE-2020-8203","properties":{"vex":{"action":"update","status":"affected"}}}
```

The run's `properties.vex` is the scan's [VEX summary](vex.md#what-a-scan-reports). (Shortened: these are the VEX parts of each result.)
