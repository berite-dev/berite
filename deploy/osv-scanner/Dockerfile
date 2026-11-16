# syntax=docker/dockerfile:1
# Berite's OSV-Scanner image (D23): upstream ghcr.io/google/osv-scanner:v2.7.0 is 480 MB of Alpine + a Go toolchain
# (grype: 4 critical + 39 high). This is the same Apache-2.0 release built with our Go toolchain into distroless
# static. Not included: the `go` toolchain upstream ships for Go call analysis (off in Berite's offline scans).
# Build: docker compose build osv-scanner (or: docker build -t berite-osv-scanner:2.7.0 deploy/osv-scanner)
# Gate:  grype docker:berite-osv-scanner:2.7.0 --fail-on high
# Pins: base images by digest; OSV-Scanner + its deps by version, verified by `go get` against sum.golang.org.

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
ARG OSV_VERSION=v2.7.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init berite.local/osv-scanner && \
    go get github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_VERSION} && \
    # compress 1.20.2 fixes GO-2026-6865 (high, zstd decoder panic); drop once the release requires it
    go get github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/osv-scanner -ldflags="-s -w" github.com/google/osv-scanner/v2/cmd/osv-scanner

# `osv-scanner scan source --offline -L <sbom>` needs no shell, git or CA certs (sandbox: network none, ro rootfs).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/osv-scanner /osv-scanner
USER 65532:65532
ENTRYPOINT ["/osv-scanner"]
