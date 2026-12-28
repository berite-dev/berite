---
revision_date: 2026-12-28
---

# Crypto findings

A [container image](container-images.md) scan also lists the certificates, keys and algorithms in the image, its crypto inventory, and checks them: a private key that ships with the image, a key too weak to trust, a certificate that has expired, soon will, or is signed with MD5 or SHA-1. Every image scan does this; there is nothing to turn on. Folder, repository, web app and cloud scans don't.

## What is checked

| Rule | Severity | Finds |
|---|---|---|
| `berite.crypto.private-key` | high | A private key in the image. Anyone who can pull the image has it |
| `berite.crypto.private-key-encrypted` | medium | A private key protected by a passphrase. The passphrase is all that protects it |
| `berite.crypto.weak-key` | high | A key under 112 bits of security, such as RSA under 2048 bits |
| `berite.crypto.dsa` | medium | A DSA key, which may only verify old signatures |
| `berite.crypto.cert-expired` | medium | A certificate past its end date |
| `berite.crypto.cert-expiring` | low | A certificate that expires within 30 days |
| `berite.crypto.weak-signature` | high (MD5, MD4, MD2) or medium (SHA-1) | A certificate signed with a broken hash, so someone could forge another certificate with the same signature. A self-signed certificate is checked like any other |

The finding's title says what was found, for example "Weak key: RSA-1024 (80-bit security, under 112)", "Certificate CN=soon.shop.internal expires on 2026-12-20" or "Certificate signed with SHA-1 (RSA-PKCS1-1.5-SHA-1): CN=legacy.shop.internal". Its resolution says what to do, for example "Renew the certificate before it expires, then rebuild the image." A certificate that is both expired and weakly signed has both findings.

Berite reads files whose names end in `.pem`, `.der`, `.crt`, `.cer` or `.key`. Files inside archives, such as a certificate packed in a Java JAR, aren't read. A private key under another name, such as `/root/.ssh/id_rsa`, is a [secret finding](container-images.md#secrets-and-settings) instead, so each key is reported once. Findings never hold a key itself, only its type and size.

## The 30-day window

A certificate's dates are checked when the scan runs. If it expires within 30 days, it is a low finding. Scan the image again after that date, and the low finding is fixed and a medium "expired" finding opens. Here scan 4 ran three minutes before the certificate in `clock-demo:1` expired, and scan 5 just after:

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings?kind=crypto&status=all' | jq -r '.findings[] | select(.asset == "clock-demo:1") | [.severity, .title, .status, .last_seen_scan_id] | @tsv'
medium	Certificate CN=clock.shop.internal expired on 2026-12-03	open	5
low	Certificate CN=clock.shop.internal expires on 2026-12-03	fixed	4
```

The image didn't change; only the date did. To catch a certificate before it expires, [rescan the image](rescans.md) on a schedule.

## Trust stores and test data

- **Trust stores.** A base image ships the system's root certificates, often over a hundred, some of them expired. Certificates in `/etc/ssl/certs/`, `/usr/share/ca-certificates/`, `/etc/pki/ca-trust/` and `/etc/ca-certificates/`, and in files named `cacerts`, `cacert.pem`, `ca-certificates.crt`, or starting with `ca-bundle` and ending in `.crt` or `.pem`, are counted but not checked. A private key is checked wherever it is.
- **Test data in a dependency.** A key or certificate found only under a test or fixture folder inside `node_modules`, `site-packages`, `dist-packages` or `vendor` is still a finding, with confidence low: it is most likely a package's test data. If it is, ignore it, see [Triage](triage.md).

## In the app

An image scan shows its crypto findings in the **Open findings** count and one line with the inventory. Certificates in trust stores are counted at the end of that line.

<a href="../assets/screens/scan-crypto-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-crypto-mobile-light.webp 1.5x"><img src="../assets/screens/scan-crypto-light.webp#only-light" alt="An image scan: 8 open findings, of them 1 secret, 2 IaC and 5 crypto findings, 3 fixed by this scan. Below the counts: Crypto inventory: 3 certificates, 5 keys (3 private), 5 algorithms, 1 trust-store certificate not checked"></picture></a>
<a href="../assets/screens/scan-crypto-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-crypto-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-crypto-dark.webp#only-dark" alt="An image scan: 8 open findings, of them 1 secret, 2 IaC and 5 crypto findings, 3 fixed by this scan. Below the counts: Crypto inventory: 3 certificates, 5 keys (3 private), 5 algorithms, 1 trust-store certificate not checked"></picture></a>

In **Findings**, set **Kind** to **Crypto**, then select a problem and one of its places. A certificate's details show its subject, issuer and dates; a key's show its type and size, and a weak key or DSA finding also its security level. Both show the path and the layer of the image. A certificate or key found at several paths is one finding, with the other paths under **Also at**.

<a href="../assets/screens/finding-crypto-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-crypto-mobile-light.webp 1.5x"><img src="../assets/screens/finding-crypto-light.webp#only-light" alt="A low crypto finding: Certificate CN=soon.shop.internal expires on 2027-01-10, with its rule, the asset Certificate, subject, issuer, valid from 2026-12-21 until 2027-01-10, the path /app/tls/soon.crt, the layer, the resolution and the image"></picture></a>
<a href="../assets/screens/finding-crypto-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-crypto-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-crypto-dark.webp#only-dark" alt="A low crypto finding: Certificate CN=soon.shop.internal expires on 2027-01-10, with its rule, the asset Certificate, subject, issuer, valid from 2026-12-21 until 2027-01-10, the path /app/tls/soon.crt, the layer, the resolution and the image"></picture></a>

## With the API

List the open crypto findings of an image (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```console
$ curl -s -H "$auth" 'http://127.0.0.1:8080/v1/findings?kind=crypto&status=open' | jq -r '.findings[] | select(.asset == "shop-api:crypto-demo") | [.severity, .rule_id, .file, .confidence // ""] | @tsv'
high	berite.crypto.private-key	/app/tls/server.key
high	berite.crypto.private-key	/app/node_modules/x/test/fixtures/test.key	low
medium	berite.crypto.private-key-encrypted	/app/tls/backup.key
low	berite.crypto.cert-expiring	/app/tls/soon.crt
medium	berite.crypto.dsa	/app/tls/dsa.crt
```

A crypto finding puts what was found in `description`, one `Label: value` per line, and the layer in `resource`. Shortened:

```json
{
  "kind": "crypto",
  "rule_id": "berite.crypto.weak-key",
  "title": "Weak key: RSA-1024 (80-bit security, under 112)",
  "file": "/app/tls/legacy.key",
  "line": null,
  "severity": "high",
  "resource": "layer 1 of 4, sha256:880eed258109",
  "description": "Algorithm: RSA-1024 (OID 1.2.840.113549.1.1.1)\nParameters: 1024\nClassical security level: 80 bits",
  "resolution": "Replace the key with RSA of 2048 bits or more, or an elliptic-curve key such as P-256 or Ed25519."
}
```

The scan's inventory is its `crypto` field:

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1 | jq -c .crypto
{"keys":6,"algorithms":6,"trust_store":1,"certificates":4,"private_keys":4,"trivy_version":"0.76.2"}
```

| Field | Counts |
|---|---|
| `certificates` | Certificates outside trust stores, all checked |
| `keys`, `private_keys` | Public and private keys, and of those the private ones |
| `algorithms` | Distinct key and signature algorithms, each with its parameters (RSA-1024 and RSA-2048 are two) |
| `trust_store` | Trust-store certificates, counted but not checked |
| `trivy_version` | The version of the scanner that read the image |

`crypto` is `null` for every scan that isn't of an image, and for an image scan whose crypto check couldn't run.

## When the check can't run

Then the scan has a coverage gap with check `crypto` and `file` `.`, and the image's open crypto findings stay open (with unread files, only those at them, below): Berite never marks one fixed when it couldn't look. In the app, it is the **Crypto not fully checked** panel. The reasons:

- the check failed (the gap names the scanner's exit code and the end of its error), ran out of memory, wrote a report over 8 MB or with over 5,000 crypto assets, or wrote it in a format this version of Berite doesn't read;
- some assets were in a format Berite doesn't read, such as a key type or an algorithm without the field its rule needs: the gap counts them and names up to 5;
- some `.pem`, `.der`, `.crt`, `.cer` or `.key` files gave no crypto asset, because they are over 10 MB (the check skips those) or in an encoding it doesn't read: the gap counts them, says how many are over 10 MB, and names up to 5. Only findings at those files stay open; the others are fixed as usual once they are gone. Some images always have such files, such as the Go images' test files, and so does an image where a later layer deletes one;
- the image has so many such files (over 1 MB of their paths) that Berite doesn't compare them with the report: the gap says how many it counted, and lists none;
- the check found nothing although the image has such files.

!!! warning "Not verified yet"
    The report-over-8-MB, the files-over-10-MB, the too-many-files and the Go test files gaps were seen on a real install; the other reasons above are from the code and its tests.

## In exports

The CycloneDX file (**Download CycloneDX**) of an image scan also lists the crypto inventory: every certificate, key and algorithm as a `cryptographic-asset` component, with the paths it was found at. This part is also called a CBOM (cryptography bill of materials). Trust-store certificates are in it too. Key values never are. An inventory over 8 MB as CycloneDX is left out of the file, and the scan gets a `crypto` gap that says so; the crypto findings are checked as usual.

```console
$ curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom | jq -r '.components[] | select(.type == "cryptographic-asset") | [.cryptoProperties.assetType, .name, (.evidence.occurrences | map(.location) | join(" "))] | @tsv'
algorithm	DSA-2048	app/tls/dsa.crt
algorithm	EC-P-256	app/node_modules/x/test/fixtures/test.key
algorithm	RSA-PKCS1-1.5-SHA-256	app/tls/expired.crt app/tls/server.crt app/tls/soon.crt etc/ssl/certs/old-root.pem
algorithm	RSA-1024	app/tls/legacy.key
algorithm	RSA-2048	app/tls/expired.crt app/tls/server.crt app/tls/server.key app/tls/soon.crt etc/ssl/certs/old-root.pem
algorithm	DSA-SHA-256	app/tls/dsa.crt
certificate	Old Root CA	etc/ssl/certs/old-root.pem
certificate	old.shop.internal	app/tls/expired.crt
certificate	soon.shop.internal	app/tls/soon.crt
certificate	shop.internal	app/tls/server.crt
certificate	dsa.shop.internal	app/tls/dsa.crt
related-crypto-material	Encrypted PKCS#8 private key	app/tls/backup.key
related-crypto-material	RSA-1024 private key	app/tls/legacy.key
related-crypto-material	EC-P-256 private key	app/node_modules/x/test/fixtures/test.key
related-crypto-material	RSA-2048 private key	app/tls/server.key
related-crypto-material	RSA-2048 public key	etc/ssl/certs/old-root.pem
related-crypto-material	DSA-2048 public key	app/tls/dsa.crt
related-crypto-material	RSA-2048 public key	app/tls/expired.crt app/tls/server.crt app/tls/soon.crt
```

The SPDX file has no crypto assets. The SARIF file has crypto findings like any other: high is `error`, medium `warning`, low `note`. See [Exports](exports.md).
