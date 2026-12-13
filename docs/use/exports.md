---
revision_date: 2026-12-05
---

# Exports

Every finished scan has three downloads. In the app, open the scan and use the buttons under **Exports**.

<a href="../assets/screens/scan-exports-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-light.webp 1.5x"><img src="../assets/screens/scan-exports-light.webp#only-light" alt="The Exports panel of a scan with Download SBOM, Download SPDX and Download SARIF buttons, next to the scan's details"></picture></a>
<a href="../assets/screens/scan-exports-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-exports-dark.webp#only-dark" alt="The Exports panel of a scan with Download SBOM, Download SPDX and Download SARIF buttons, next to the scan's details"></picture></a>

With the API, they are `GET /v1/scans/{id}/sbom`, `/spdx` and `/sarif`.

| Button | Format | Content type | What's in it |
|---|---|---|---|
| Download SBOM | CycloneDX 1.7 JSON | `application/vnd.cyclonedx+json` | Every component (package) the scan found. For an image, also its certificates, keys and algorithms (a CBOM), see [below](#crypto-assets-in-the-sbom) |
| Download SPDX | SPDX 2.3 JSON | `application/spdx+json` | The same packages, for tools that read SPDX, without the certificates, keys and algorithms |
| Download SARIF | SARIF 2.1.0 | `application/sarif+json` | The scan's findings, one result per finding, with the scanners and their versions |

With the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom  -o sbom.cdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/spdx  -o sbom.spdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sarif -o findings.sarif
```

## Where to use them

- **SBOM:** keep it with a release, hand it to a customer, or load it into Dependency-Track.
- **SARIF:** load it into DefectDojo or GitHub code scanning. Ignored findings come with a suppression and your reason: `kind` `external` when you ignored them in Berite, `inSource` when the repository's `.beriteignore` did. See [Triage](triage.md#in-exports). Findings ignored by VEX, too: see below.

A web app result in SARIF points at its URL, not a file. Scans made before SPDX export existed have only the CycloneDX file; the SPDX button explains that.

For an [imported SBOM](sbom-import.md), **Download SBOM** gives Berite's copy, normalised from your upload: CycloneDX 1.6 with the product and the components Berite checked (type, group, name, version, package URL, CPE and licenses), nothing else from your file. CycloneDX takes a list of licenses or one SPDX expression, so a component with an expression gets all its licenses as one expression joined with `AND`, and a license name inside it becomes a `LicenseRef-` id. The SPDX file is converted from that copy and names the product and its version.

## Crypto assets in the SBOM

For an image scan, the CycloneDX file also lists the image's [crypto inventory](crypto.md): each certificate, key and algorithm is a component of type `cryptographic-asset`, with the paths it was found at and their layers. Trust-store certificates are in it too; key values never are. One of them:

```json
{"bom-ref":"crypto:algorithm:oid:1.2.840.10040.4.1:key-size%3D2048%2Csubgroup-size%3D224","type":"cryptographic-asset","name":"DSA-2048","evidence":{"occurrences":[{"location":"app/tls/dsa.crt","additionalContext":"aquasecurity:trivy:LayerDiffID=sha256:880eed258109f5e2e709930543ff53c183cc8723f4b017f3023bcdaba2f30161"}]},"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"2048-224","algorithmFamily":"DSA","classicalSecurityLevel":112,"nistQuantumSecurityLevel":0},"oid":"1.2.840.10040.4.1"}}
```

On the scan page, the buttons say so: **Download SBOM** adds the image's certificates, keys and algorithms (CBOM), and **Download SPDX** has the same components without the CBOM. The SARIF file has crypto findings like any other finding.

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
