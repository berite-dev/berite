# Berite's Opengrep image: the upstream static linux release for x86_64 or ARM64 (LGPL-2.1, run only as a separate
# process) + Berite's own rule pack at /rules, on distroless static: no shell, no package manager. Since 2.0.0 the
# release is one statically linked binary (no bundled Python, nothing unpacked at run time, no musl loader or zlib
# needed), so the image is just that file. Rules are the last layer: a rules/ change rebuilds in seconds.
# Build: docker compose build opengrep
#   (or: docker build --build-context rules=rules -t berite-opengrep:2.1.0-b1 deploy/opengrep)
# Gate:  grype docker:berite-opengrep:2.1.0-b1 --fail-on high
# Pins: base images by digest; each architecture's release binary, its sigstore signature and certificate by sha256
#   (ADD --checksum, from the release's asset digests), and the signature is checked by cosign against the release
#   workflow's identity.

ARG OPENGREP_VERSION=2.1.0
ARG RELEASE=https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}

# One fetch stage per CPU architecture, each with its own pins; BuildKit builds only the one the target platform names.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS fetch-amd64
ARG RELEASE
ADD --checksum=sha256:d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 \
    ${RELEASE}/opengrep_linux_x86 /dl/opengrep
ADD --checksum=sha256:762eb7481a63cee1b545ac960892e34ee7e09295d8234dff9a290df161c2acda \
    ${RELEASE}/opengrep_linux_x86.sig /dl/opengrep.sig
ADD --checksum=sha256:79521096561c52bb71c911fc0ed3533a9cea3a98f2ca2cc4c5c15f9708611b56 \
    ${RELEASE}/opengrep_linux_x86.cert /dl/opengrep.cert

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS fetch-arm64
ARG RELEASE
ADD --checksum=sha256:3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 \
    ${RELEASE}/opengrep_linux_aarch64 /dl/opengrep
ADD --checksum=sha256:7d7188d32fcc16a2631477ab0ebe3f2e82e3b4c22143e26f2e1dd1fbd9786169 \
    ${RELEASE}/opengrep_linux_aarch64.sig /dl/opengrep.sig
ADD --checksum=sha256:dc796cc000eb47e71c7e7408e8602fab9b46e0a01a79579d52dd58fc5ed23c11 \
    ${RELEASE}/opengrep_linux_aarch64.cert /dl/opengrep.cert

# An architecture without a stage above fails here, never with another architecture's binary.
FROM fetch-${TARGETARCH} AS fetch

# Keyless sigstore check (Fulcio cert + Rekor entry, needs network at build time): signed by opengrep's release workflow.
# Since 2.0.0 it signs from refs/heads/main (1.x: a release-v<version> branch), so the workflow sha pins the build:
# it is the v<OPENGREP_VERSION> tag commit. Bump it with the version.
FROM ghcr.io/sigstore/cosign/cosign:v3.1.6@sha256:7d08ec40d6f6fd9ced81a498c367ee6d4dd90d73218f58a791f78661bdbef769 AS verify
# ADD wrote them root 0600 and cosign runs as 65532 (the dir needs x too)
COPY --from=fetch --chmod=0755 /dl /dl
RUN ["cosign", "verify-blob", "--certificate", "/dl/opengrep.cert", "--signature", "/dl/opengrep.sig", \
     "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", \
     "--certificate-identity", "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main", \
     "--certificate-github-workflow-sha", "68a00d2db5c33efc871c59524053887280f2cd7c", \
     "/dl/opengrep"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# COPY from the verify stage, so BuildKit can't skip the cosign check
COPY --from=verify --chmod=0755 /dl/opengrep /opt/opengrep/opengrep
# as the worker passes: settings/logs under the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/opt/opengrep/opengrep"]
COPY --from=rules . /rules
