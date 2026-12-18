# Berite's Syft image: upstream anchore/syft:v1.55.0 was built with Go 1.26.8 (grype: 2 critical + 8 high, all
# stdlib). This is the same Apache-2.0 release built with our Go toolchain into distroless static.
# Build: docker compose build syft (or: docker build -t berite-syft:1.58.0-b1 deploy/syft)
# Gate:  grype docker:berite-syft:1.58.0-b1 --fail-on high
# Pins: base images by digest; Syft + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG SYFT_VERSION=v1.58.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# x/net 0.64.0 fixes GO-2026-7051 (idna); drop that `go get` once syft requires it.
RUN \
    go mod init berite.local/syft && \
    go get github.com/anchore/syft/cmd/syft@${SYFT_VERSION} && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -o /out/syft -ldflags="-s -w -X main.version=${SYFT_VERSION#v}" \
      github.com/anchore/syft/cmd/syft

# `syft scan dir:` needs no shell or CA certs; the sandbox runs it with network none and a read-only rootfs.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/syft /syft
ENV SYFT_CHECK_FOR_APP_UPDATE=false
USER 65532:65532
ENTRYPOINT ["/syft"]
