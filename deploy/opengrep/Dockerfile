# syntax=docker/dockerfile:1
# Berite's Opengrep image (D46, D68): the upstream static linux release (LGPL-2.1, run only as a separate process) +
# Berite's own rule pack at /rules, on distroless static: no shell, no package manager. Since 2.0.0 the release is one
# statically linked binary (no bundled Python, nothing unpacked at run time, no musl loader or zlib needed), so the
# image is just that file. Rules are the last layer: a rules/ change rebuilds in seconds.
# Build: docker compose build opengrep
#   (or: docker build --build-context rules=rules -t berite-opengrep:2.0.0 deploy/opengrep)
# Gate:  grype docker:berite-opengrep:2.0.0 --fail-on high
# Pins: base images by digest; the release binary, its sigstore signature and certificate by sha256 (ADD --checksum,
#   from the release's asset digests), and the signature is checked by cosign against the release workflow's identity.

ARG OPENGREP_VERSION=2.0.0
ARG RELEASE=https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a AS fetch
ARG RELEASE
ADD --checksum=sha256:37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0 \
    ${RELEASE}/opengrep_linux_x86 /dl/opengrep
ADD --checksum=sha256:66491693d2a29b070b76ef514eb4526158471c5a98335d163521fd62855a1483 \
    ${RELEASE}/opengrep_linux_x86.sig /dl/opengrep.sig
ADD --checksum=sha256:5a6434699a1ffa5a68a1d93ffc8df80dca4e683b37575046ddfc2cb6a5c6349a \
    ${RELEASE}/opengrep_linux_x86.cert /dl/opengrep.cert

# Keyless sigstore check (Fulcio cert + Rekor entry, needs network at build time): signed by opengrep's release workflow.
# Since 2.0.0 it signs from refs/heads/main (1.x: a release-v<version> branch), so the workflow sha pins the build:
# it is the v<OPENGREP_VERSION> tag commit (D68-04). Bump it with the version.
FROM ghcr.io/sigstore/cosign/cosign:v3.1.4@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d AS verify
# ADD wrote them root 0600 and cosign runs as 65532 (the dir needs x too)
COPY --from=fetch --chmod=0755 /dl /dl
RUN ["cosign", "verify-blob", "--certificate", "/dl/opengrep.cert", "--signature", "/dl/opengrep.sig", \
     "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", \
     "--certificate-identity", "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main", \
     "--certificate-github-workflow-sha", "526deafe6f0519c272bbee316fea8df26dd85dfa", \
     "/dl/opengrep"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# COPY from the verify stage, so BuildKit can't skip the cosign check
COPY --from=verify --chmod=0755 /dl/opengrep /opt/opengrep/opengrep
# as the worker passes: settings/logs under the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/opt/opengrep/opengrep"]
COPY --from=rules . /rules
