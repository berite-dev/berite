---
revision_date: 2026-12-01
---

# Exports

Every finished scan has three downloads. In the app, open the scan and use the buttons under **Exports**.

<a href="../assets/screens/scan-exports-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-light.webp 1.5x"><img src="../assets/screens/scan-exports-light.webp#only-light" alt="The Exports panel of a scan with Download SBOM, Download SPDX and Download SARIF buttons, next to the scan's details"></picture></a>
<a href="../assets/screens/scan-exports-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-exports-dark.webp#only-dark" alt="The Exports panel of a scan with Download SBOM, Download SPDX and Download SARIF buttons, next to the scan's details"></picture></a>

With the API, they are `GET /v1/scans/{id}/sbom`, `/spdx` and `/sarif`.

| Button | Format | Content type | What's in it |
|---|---|---|---|
| Download SBOM | CycloneDX 1.7 JSON | `application/vnd.cyclonedx+json` | Every component (package) the scan found |
| Download SPDX | SPDX 2.3 JSON | `application/spdx+json` | The same components, for tools that read SPDX |
| Download SARIF | SARIF 2.1.0 | `application/sarif+json` | The scan's findings, one result per finding, with the scanners and their versions |

With the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom  -o sbom.cdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/spdx  -o sbom.spdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sarif -o findings.sarif
```

## Where to use them

- **SBOM:** keep it with a release, hand it to a customer, or load it into Dependency-Track.
- **SARIF:** load it into DefectDojo or GitHub code scanning. Ignored findings come with a suppression and your reason: `kind` `external` when you ignored them in Berite, `inSource` when the repository's `.beriteignore` did. See [Triage](triage.md#in-exports).

A web app result in SARIF points at its URL, not a file. Scans made before SPDX export existed have only the CycloneDX file; the SPDX button explains that.

For an [imported SBOM](sbom-import.md), **Download SBOM** gives Berite's copy, normalised from your upload: CycloneDX 1.6 with the product and the components Berite checked (type, group, name, version, package URL, CPE and licenses), nothing else from your file. The SPDX file is converted from that copy.
