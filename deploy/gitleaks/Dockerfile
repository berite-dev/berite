# syntax=docker/dockerfile:1
# Berite's Gitleaks scanner image: upstream's image ships Alpine + an old Go stdlib with known CVEs.
# This one is the same MIT-licensed Gitleaks release built with our Go toolchain into distroless static.
# Build: docker compose build scanner (or: docker build -t berite-gitleaks:8.30.1-b1 deploy/gitleaks)
# Gate:  grype docker:berite-gitleaks:8.30.1-b1 --fail-on high

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG GITLEAKS_VERSION=v8.30.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# A throwaway main module, so MVS can lift the vulnerable deps Gitleaks pins (grype: x/text High, xz Medium,
# brotli Critical GO-2026-6888, compress High GO-2026-6865).
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    go mod init berite.local/gitleaks && \
    go get github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION} \
      golang.org/x/text@v0.41.0 github.com/ulikunitz/xz@v0.5.15 github.com/andybalholm/brotli@v1.2.7 \
      github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/gitleaks \
      -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=${GITLEAKS_VERSION}" \
      github.com/zricethezav/gitleaks/v8

# `gitleaks dir` needs no git, shell or CA certs; the sandbox runs it with network none and a read-only rootfs.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/gitleaks /gitleaks
USER 65532:65532
ENTRYPOINT ["/gitleaks"]
