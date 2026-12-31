---
revision_date: 2026-12-30
---

# Import an SBOM

Some software you can't scan yourself: a vendor's product, firmware, or a release built somewhere else. If it comes with a software bill of materials (SBOM), the list of its components, import that. Berite checks those components for known vulnerabilities with Grype and OSV-Scanner and for licenses with Grant, the same way it checks a folder's dependencies. It needs no code and no network.

Each import belongs to a **product**, such as `shop-api`. The next SBOM of the same product replaces the last one: what it no longer lists is marked fixed.

## Import in the app

In **Scans**, pick **Import SBOM**, choose the file and select **Import**. **Product** is optional: left empty, Berite takes the name from the SBOM, for a product you haven't imported yet. The first import of a product needs a [Team lead](accounts.md#what-each-role-may-do) or an Admin, a new version of it only a Member. If that product has imports already, Berite refuses the file at **Product** and fills the field with the name: select **Import** again to add the file as the product's next version. The field suggests the products you imported before. A [CSV table](#import-a-table-csv) names no product, so type one: without it, the app sends nothing and asks for the name.

<a href="../assets/screens/scan-start-sbom-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-sbom-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-sbom-light.webp#only-light" alt="The Start scan form with Import SBOM selected, the file shop-api-1.6.0.cdx.json chosen and shop-api typed under Product"></picture></a>
<a href="../assets/screens/scan-start-sbom-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-sbom-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-sbom-dark.webp#only-dark" alt="The Start scan form with Import SBOM selected, the file shop-api-1.6.0.cdx.json chosen and shop-api typed under Product"></picture></a>

The import then runs like a scan. The scans list shows it as **shop-api (SBOM)**, and the scan page has a line with the product, its version, the format and the number of components, for example "shop-api 1.6.0 · CycloneDX 1.6 · 1 component". For a CSV it has no versions: "shop-api · CSV · 6 components (1 without a package URL, not checked)". If Berite ignored columns of a CSV, the line above the scans list names them, such as "1 column ignored: supplier."

## Import with the API

Send the file to `POST /v1/imports` with its format as the `Content-Type` (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```console
$ curl -s -i -H "$auth" -H 'Content-Type: application/vnd.cyclonedx+json' --data-binary @shop-api-1.4.0.cdx.json http://127.0.0.1:8080/v1/imports
HTTP/1.1 202 Accepted
Content-Type: application/json
Location: /v1/scans/1

{"components":4,"id":1,"product":"shop-api","status":"queued","without_purl":1}
```

Add `?name=shop-api` to set the product yourself. [Imports](../api/imports.md#sbom) lists every parameter and error.

## Supported formats

| Format | `Content-Type` |
|---|---|
| CycloneDX JSON 1.4 to 1.7 | `application/vnd.cyclonedx+json` |
| SPDX JSON 2.2 or 2.3 | `application/spdx+json` |
| A [CSV table](#import-a-table-csv) | `text/csv` |

A file can be up to 50 MiB and 100,000 components, with at most 8 MiB of groups, names and versions, 100,000 license ids and 4 MiB of license text in all. CycloneDX XML, SPDX tag-value and SPDX 3 are refused with a message that says which format to export instead.

Matches of one vulnerability in several versions of a package merge into one finding as they are read, so 5 old Linux kernel packages of one name (about 40,000 matches) give about 8,300 findings and the scan ends `done`. When the findings being merged would pass 24 MiB in the worker (about 13,000 findings with long descriptions, for example several old kernels under different package names), or a matcher runs out of its own memory, the scan ends `failed` with `scanner_oom`, the app says a scanner ran out of memory, and nothing is marked fixed. The worker log says which. Split the SBOM, for example one per image or service, and import each part under its own product.

Berite keeps only each component's type, group, name, version, package URL, CPE and licenses. Nested components count as components. File entries are left out, and so is the product itself. The file you sent isn't stored, and Berite never fetches a URL it names.

Vulnerabilities of an OS package (apk, deb, rpm) are published for its source package: `libc6` is matched as `glibc`. Syft writes the source package in the package URL (`upstream=glibc`). Trivy writes it in a property of the component instead, so Berite reads that one property (`aquasecurity:trivy:SrcName`, with its version) from a CycloneDX file and adds it to the package URL the same way. Trivy's SPDX files don't have it in a field Berite reads, so for OS packages a Trivy SPDX file finds fewer vulnerabilities than Trivy's CycloneDX or Syft's SBOM of the same image.

## Import a table (CSV)

If all you have is a list of components, in a spreadsheet for example, save it as CSV and import that. The first row names the columns, and each row after it is one component. This is [shop-api.csv](../assets/shop-api.csv):

```csv
name,version,ecosystem,group,purl,licenses,supplier
lodash,4.17.20,npm,,,MIT,
core,7.0.0,npm,'@babel,,MIT,
log4j-core,2.14.1,maven,org.apache.logging.log4j,,Apache-2.0,
Django,4.2.1,pypi,,,BSD-3-Clause,
libssl3,3.3.2-r0,,,pkg:apk/alpine/libssl3@3.3.2-r0?distro=alpine-3.20.3&upstream=openssl,Apache-2.0,
vendor-sdk,3.2.0,,,,,ACME
```

```console
$ curl -s -H "$auth" -H 'Content-Type: text/csv' --data-binary @shop-api.csv 'http://127.0.0.1:8080/v1/imports?name=shop-api'
{"components":6,"id":1,"ignored_columns":["supplier"],"product":"shop-api","status":"queued","without_purl":1}
```

This import found 91 vulnerabilities in five of the six components. `vendor-sdk` has no package URL and no ecosystem, so it was not checked.

**The columns that matter most are `purl`, or `ecosystem` with `name` and `version`.** Without them, nothing can be checked for vulnerabilities.

| Column | What to write |
|---|---|
| `name` | The component's name. The only column you need |
| `version` | Its version |
| `purl` | Its package URL, such as `pkg:npm/lodash@4.17.20` |
| `ecosystem` | For a row without a package URL: `cargo`, `composer`, `gem`, `golang`, `maven`, `npm`, `nuget` or `pypi`. Berite builds the package URL from it, the group, the name and the version |
| `group` | The npm scope, the Maven group id or the Composer vendor. Maven and Composer packages need one |
| `licenses` | SPDX ids or expressions. Put ` | ` between several, and write a `|` that is part of a license's name as `||` |
| `type`, `cpe` | As in CycloneDX. No type means `library` |

- The columns can be in any order, in upper or lower case. A column with another name is ignored, and the answer lists it in `ignored_columns`.
- The separator can be a comma or a semicolon, which Excel writes in many countries.
- The file must be UTF-8. In Excel, save it as **CSV UTF-8 (Comma delimited)**.
- Spreadsheets change what looks like a number or a date: version `1.10` becomes `1.1`. Format the version column as text before you fill it in.
- Put the version in its own column, without `==` or `^`. With `==4.2.1`, or with the name `lodash@4.17.20` and no version, vulnerabilities are missed and nothing says so.
- Write npm names and Go module paths with their upper and lower case letters, such as `Haraka` and `github.com/Masterminds/goutils`. In lower case, their vulnerabilities can be missed.
- A table without a component, such as only a header row, is refused, because it would mark every finding of the product fixed.
- A CSV names no product, so `?name=` (**Product** in the app) is required.

An error names the row as the spreadsheet counts it, with the header row as row 1:

```console
$ printf 'name;version;ecosystem\nlodash;4.17.20;npm\nrequests;2.19.0;python\n' > list.csv
$ curl -s -H "$auth" -H 'Content-Type: text/csv' --data-binary @list.csv 'http://127.0.0.1:8080/v1/imports?name=shop-api'
{"error":"invalid SBOM: row 3: ecosystem must be cargo, composer, gem, golang, maven, npm, nuget or pypi"}
```

A cell can start with a `'` in front of `=`, `+`, `-` or `@`, like `'@babel` above. It stops a spreadsheet from reading the cell as a formula, Berite's own [CSV export](exports.md#sbom-as-a-table-csv) writes it, and the import takes it away again.

## Name the product

The product is `?name=` (the **Product** field in the app). Without it, Berite takes the name the SBOM gives its subject: `metadata.component.name` in CycloneDX, the package the document describes in SPDX. The product's version comes from the same place and is shown, but it isn't part of the product. A container image named `name:tag` with no version, as Trivy names it in CycloneDX and SPDX, gives the product `name` and the version `tag`, so the next tag adds a version of the same product.

An SBOM made from a folder often names the folder, such as `/src`. Berite refuses that name, so give one:

```console
$ curl -s -H "$auth" -H 'Content-Type: application/spdx+json' --data-binary @shop-web.spdx.json http://127.0.0.1:8080/v1/imports
{"error":"give ?name=: the SBOM's product name is not usable (1-200 characters, no control characters, no leading /)"}
$ curl -s -H "$auth" -H 'Content-Type: application/spdx+json' --data-binary @shop-web.spdx.json 'http://127.0.0.1:8080/v1/imports?name=shop-web'
{"components":2,"id":3,"product":"shop-web","status":"queued","without_purl":0}
```

Without `?name=`, an SBOM can only start a new product. Its next versions need `?name=`, so that a file from someone else can't mark your product's findings fixed just by naming it:

```console
$ curl -s -H "$auth" -H 'Content-Type: application/vnd.cyclonedx+json' --data-binary @shop-api-1.5.0.cdx.json http://127.0.0.1:8080/v1/imports
{"error":"this SBOM names an existing product, shop-api; pass ?name=shop-api to add a version of it"}
```

Give every version of a product the same name, without the version: `shop-api`, not `shop-api-1.4.0`. The findings belong to the name, so importing under a new name starts a new product with new findings, and the old one keeps its open findings.

## What an import reports

The findings are `dependency` and `license` findings, like a folder's. Their location is the whole SBOM (`file` is `.`), and the product shows as `sbom://shop-api` in the API. On our test install, the `shop-api` SBOM with lodash 4.17.20 and minimist 1.2.5, and no license data, gave 5 vulnerabilities:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1 | jq '{path, type, status, findings, unchecked_dependencies, sbom}'
{
  "path": "sbom://shop-api",
  "type": "sbom",
  "status": "done",
  "findings": 5,
  "unchecked_dependencies": 1,
  "sbom": {
    "format": "CycloneDX",
    "product": "shop-api",
    "version": "1.4.0",
    "components": 4,
    "spec_version": "1.6",
    "without_purl": 1,
    "previous_components": null
  }
}
```

A component is matched by its package URL (`pkg:npm/lodash@4.17.20`). What can't be matched is a [coverage gap](coverage-gaps.md), never a silent pass:

- A component without a package URL: here `vendor-sdk`, so `without_purl` is 1. In the app, the SBOM line adds "(1 without a package URL, not checked)".
- A package URL type no vulnerability data here covers, such as `pkg:generic`.
- An SBOM with no license data at all: one `licenses` gap. If the product's last SBOM had license data, the license findings of components that are still listed stay open.

With licenses on only some components, there is no gap; each component without one gets a low "No license found" finding instead.

## The next version

Import the product's next SBOM under the same name, with `?name=`. Findings it no longer lists are marked fixed; other products aren't touched. When `shop-api` 1.5.0 dropped lodash, its 4 lodash findings were fixed:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/4 | jq -c '{path, findings, new_findings, fixed_findings, sbom}'
{"path":"sbom://shop-api","findings":1,"new_findings":0,"fixed_findings":4,"sbom":{"format":"CycloneDX","product":"shop-api","version":"1.5.0","components":3,"spec_version":"1.6","without_purl":1,"previous_components":4}}
```

An incomplete SBOM would mark real findings fixed. So when an SBOM lists fewer than half the components of the product's last one, or fewer than half of those with a package URL, the scan carries a warning, and the app shows it above the counts:

<a href="../assets/screens/scan-sbom-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-sbom-mobile-light.webp 1.5x"><img src="../assets/screens/scan-sbom-light.webp#only-light" alt="Scan 5 of shop-api (SBOM): shop-api 1.6.0, CycloneDX 1.6, 1 component, and a warning that this SBOM lists 1 component where the last one listed 3, so findings missing from it were marked fixed; 1 finding fixed by this scan"></picture></a>
<a href="../assets/screens/scan-sbom-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-sbom-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-sbom-dark.webp#only-dark" alt="Scan 5 of shop-api (SBOM): shop-api 1.6.0, CycloneDX 1.6, 1 component, and a warning that this SBOM lists 1 component where the last one listed 3, so findings missing from it were marked fixed; 1 finding fixed by this scan"></picture></a>

In the API it is `sbom.warning`: "This SBOM lists 1 component, the last one listed 3. Findings missing from it were marked fixed." If the components are still there but lost their package URLs, it says "This SBOM lists 0 components that can be checked, the last one listed 2." instead. The fixes still happen. If the SBOM was incomplete, import a complete one under the same product: the findings come back, reopened.

## VEX inside the SBOM

A CycloneDX SBOM can say, in its `vulnerabilities[]`, which vulnerabilities don't affect the product. Berite applies those statements to the product's findings, and the next SBOM replaces them. See [VEX](vex.md#inside-an-imported-sbom).

## Scheduled rescans of a product

Berite keeps its own copy of each product's last SBOM. With [scheduled rescans](rescans.md) on, it matches that copy against the latest vulnerability data again, without a new upload, so new vulnerabilities in old components still show up. After an import that failed, for example with `scanner_oom`, the rescans use the last SBOM before it whose scan finished.

## Download Berite's copy

An import has the same [exports](exports.md) as a scan. **Download CycloneDX** gives Berite's copy, normalised from your upload: CycloneDX 1.6 with the product and the components Berite matched, nothing else from your file.
