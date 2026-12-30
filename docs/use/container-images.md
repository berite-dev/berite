---
revision_date: 2026-12-30
---

# Container images

An image scan lists the packages inside a container image and checks them for known vulnerabilities, with Syft, Grype and OSV-Scanner. It also looks for secrets in every layer and in the image config with Gitleaks and Betterleaks, and checks the image config for risky settings, such as running as root, with Trivy. Trivy also lists the image's certificates and keys, and Berite checks them: see [Crypto findings](crypto.md).

This page is about images that are already in the server's Docker. Berite never pulls one there. To have Berite download images from a registry such as Harbor, Gitea, Forgejo or AWS ECR, see [Images from a container registry](registries.md).

Pull or build the image first:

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

## Secrets and settings

Gitleaks and Betterleaks read each layer of the image on its own. A secret that a later layer deletes is still found: it is gone from a running container, but anyone who has the image can read it from that layer. A secret's `file` is its path in the image and its `resource` names the layer, with the start of the layer's ID as `docker image inspect` lists it under `RootFS.Layers`. A secret in `ENV`, a label or the build history is at `image config`, with no line. The same secret at the same path in two layers is one finding.

Trivy checks the image config the way it checks a Dockerfile: a root user, no `HEALTHCHECK`, an `ENV` name that looks like a secret. These are IaC findings at `image config`.

For a test image that copies a key file, sets a token in `ENV`, adds an SSH key and deletes it in the next layer, and ends with `USER root`, the scan found:

```json
{"kind":"secret","rule_id":"private-key","file":"/root/.ssh/id_ed25519","line":1,"resource":"layer 3 of 4, sha256:2ef1703b2f7d"}
{"kind":"secret","rule_id":"github-pat","file":"image config","line":null,"resource":null}
{"kind":"iac","rule_id":"DS-0002","title":"Image user should not be 'root'","file":"image config","line":null}
```

A private key in a file whose name ends in `.pem`, `.der`, `.crt`, `.cer` or `.key` is a [crypto finding](crypto.md), not a secret; under another name, such as `/root/.ssh/id_rsa`, it stays a secret. Either way it is reported once, unless the crypto check couldn't run: then the secrets check reports it too. A key that a later layer overwrites at the same path is a secret on its own layer, since the crypto check sees only the image's final files.

Findings never hold the secret itself. Config files shipped inside the image, such as a Terraform file, are not checked for risky settings; scan the folder or repository they come from.

## Rebuilt images

Findings belong to the image name, not its ID. When you rebuild `myapp:latest` and scan it again, Berite marks what you fixed and what came back: vulnerabilities, secrets, image config and crypto findings alike. A secret or a crypto finding stays the same finding when a rebuild moves it to another layer.

## Limits

An image over 8 GiB or 500,000 files fails with `image_too_large` before anything is unpacked. A layer compressed with zstd fails with `image_unsupported`: rebuild it with gzip layers. The secrets check unpacks the layers again, one image at a time, into the scan's folder under `BERITE_BLOB_DIR`, so that disk needs room for the unpacked image.
