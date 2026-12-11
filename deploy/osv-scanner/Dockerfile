# syntax=docker/dockerfile:1
# Berite's OSV-Scanner image: upstream ghcr.io/google/osv-scanner:v2.7.1 is 480 MB of Alpine + a Go toolchain
# (grype: 4 critical + 39 high). This is the same Apache-2.0 release built with our Go toolchain into distroless
# static. Not included: the `go` toolchain upstream ships for Go call analysis (off in Berite's offline scans).
# Build: docker compose build osv-scanner (or: docker build -t berite-osv-scanner:2.7.1-b1 deploy/osv-scanner)
# Gate:  grype docker:berite-osv-scanner:2.7.1-b1 --fail-on high
# Pins: base images by digest; OSV-Scanner + its deps by version, verified by `go get` against sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG OSV_VERSION=v2.7.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    go mod init berite.local/osv-scanner && \
    go get github.com/google/osv-scanner/v2/cmd/osv-scanner@${OSV_VERSION} && \
    go build -trimpath -o /out/osv-scanner -ldflags="-s -w" github.com/google/osv-scanner/v2/cmd/osv-scanner

# `osv-scanner scan source --offline -L <sbom>` needs no shell, git or CA certs (sandbox: network none, ro rootfs).
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/osv-scanner /osv-scanner
USER 65532:65532
ENTRYPOINT ["/osv-scanner"]
