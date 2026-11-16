---
revision_date: 2026-11-05
---

# Container images

An image scan lists the packages inside a container image and checks them for known vulnerabilities, with Syft, Grype and OSV-Scanner.

Berite scans only images that are already in the server's Docker. It never pulls one. Pull or build the image first:

```sh
docker pull alpine:3.20.3
```

Then, in **Scans**, pick **Container image** and type `alpine:3.20.3`.

<a href="../assets/screens/scan-start-image-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-image-mobile-light.webp 1.5x"><img src="../assets/screens/scan-start-image-light.webp#only-light" alt="The Start scan form with Container image selected and node:16.20.2-alpine3.18 typed in the Image field"></picture></a>
<a href="../assets/screens/scan-start-image-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-start-image-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-start-image-dark.webp#only-dark" alt="The Start scan form with Container image selected and node:16.20.2-alpine3.18 typed in the Image field"></picture></a>

Or use the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"image":"alpine:3.20.3"}' http://127.0.0.1:8080/v1/scans
```

On our test install this scan found 62 vulnerable packages. The scan shows the image and its ID (`image_digest` in the API):

<a href="../assets/screens/scan-image-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-image-mobile-light.webp 1.5x"><img src="../assets/screens/scan-image-light.webp#only-light" alt="A finished scan of node:16.20.2-alpine3.18: the Exports panel and the details with the scanners, the image and its short image ID"></picture></a>
<a href="../assets/screens/scan-image-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-image-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-image-dark.webp#only-dark" alt="A finished scan of node:16.20.2-alpine3.18: the Exports panel and the details with the scanners, the image and its short image ID"></picture></a>

If the image isn't there, the API answers:

```json
{"error":"no such image in this host's Docker; Berite scans local images only (docker pull it first)"}
```

## Rebuilt images

Findings belong to the image name, not its ID. When you rebuild `myapp:latest` and scan it again, Berite marks what you fixed and what came back.

## Limits

An image over 8 GiB or 500,000 files fails with `image_too_large` before anything is unpacked. A layer compressed with zstd fails with `image_unsupported`: rebuild it with gzip layers.
