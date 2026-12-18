# Berite's Grype image: upstream anchore/grype:v0.121.0 was built with Go 1.26.8 (grype: 2 critical + 9 high,
# stdlib + docker/docker). This is the same Apache-2.0 release built with our Go toolchain into distroless static.
# Build: docker compose build grype (or: docker build -t berite-grype:0.124.0-b1 deploy/grype)
# Gate:  grype docker:berite-grype:0.124.0-b1 --fail-on high
# Pins: base images by digest; Grype + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG GRYPE_VERSION=v0.124.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# x/net 0.64.0 fixes GO-2026-7051 (idna); drop that `go get` once grype requires it.
RUN \
    go mod init berite.local/grype && \
    go get github.com/anchore/grype/cmd/grype@${GRYPE_VERSION} && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -o /out/grype -ldflags="-s -w -X main.version=${GRYPE_VERSION#v}" \
      github.com/anchore/grype/cmd/grype

# Berite only runs `grype sbom:…` and `grype db import` offline: no shell, CA certs or Docker daemon needed.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/grype /grype
ENV GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_AUTO_UPDATE=false
USER 65532:65532
ENTRYPOINT ["/grype"]
