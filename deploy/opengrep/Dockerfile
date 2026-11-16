# syntax=docker/dockerfile:1
# Berite's Opengrep image (D46): the upstream musl release (LGPL-2.1, run only as a separate process) + Berite's own rule
# pack at /rules, on distroless static: no shell, no package manager. The release is a Nuitka onefile binary that
# unpacks itself at run time; the sandbox's /tmp is noexec and its root read-only, so it is unpacked here at build time
# and the image runs the unpacked tree directly. Rules are the last layer: a rules/ change rebuilds in seconds.
# Build: docker compose build opengrep
#   (or: docker build --build-context rules=rules -t berite-opengrep:1.33.1 deploy/opengrep)
# Gate:  grype docker:berite-opengrep:1.33.1 --fail-on high
# Pins: base images by digest; the release binary, its sigstore signature and certificate by sha256 (ADD --checksum,
#   from the release's asset digests), and the signature is checked by cosign against the release workflow's identity.

ARG OPENGREP_VERSION=1.33.1
ARG RELEASE=https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a AS fetch
ARG RELEASE
ADD --checksum=sha256:aa03c3bfff105dc122cbbe6e239dc39a5cae486f1837bba3af7a16bca173f8d6 \
    ${RELEASE}/opengrep_musllinux_x86 /dl/opengrep
ADD --checksum=sha256:a0da652e3bed4a24dc0f74033ad0d370d40d2cabb684b706f13d43750762f282 \
    ${RELEASE}/opengrep_musllinux_x86.sig /dl/opengrep.sig
ADD --checksum=sha256:1db9079eb9911dfb27c58fb198e6e424e8d9138dc1a14b61d2a0f74c2a7a3661 \
    ${RELEASE}/opengrep_musllinux_x86.cert /dl/opengrep.cert

# Keyless sigstore check (Fulcio cert + Rekor entry, needs network at build time): signed by opengrep's release workflow
FROM ghcr.io/sigstore/cosign/cosign:v3.1.4@sha256:0f06154836d2de34f887a5c273506d52ca43edaa1d9e53e6510fa78a48f69c2d AS verify
# ADD wrote them root 0600 and cosign runs as 65532 (the dir needs x too)
COPY --from=fetch --chmod=0755 /dl /dl
RUN ["cosign", "verify-blob", "--certificate", "/dl/opengrep.cert", "--signature", "/dl/opengrep.sig", \
     "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", \
     "--certificate-identity", "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/release-v1.33.1", \
     "/dl/opengrep"]
# (exec-form RUN gets no ARG substitution: bump the release branch above with the version)

FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a AS unpack
ARG OPENGREP_VERSION
COPY --from=verify --chmod=0755 /dl/opengrep /usr/local/bin/opengrep
# The tree bundles CPython and its libs; from the system it needs only the musl loader and zlib (ldd of every ELF).
RUN XDG_CACHE_HOME=/c opengrep --version && \
    mkdir -p /out/opt /out/lib /out/usr/lib && \
    mv /c/opengrep/v${OPENGREP_VERSION} /out/opt/opengrep && chmod -R a+rX,go-w /out/opt && \
    cp -a /lib/ld-musl-x86_64.so.1 /lib/libc.musl-x86_64.so.1 /out/lib/ && \
    cp -L /usr/lib/libz.so.1 /out/usr/lib/

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=unpack /out /
# as the worker passes: settings/logs under the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/opt/opengrep/opengrep.bin"]
COPY --from=rules . /rules
