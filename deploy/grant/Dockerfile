# Berite's Grant image: upstream anchore/grant:v0.6.8 was built with Go 1.26.5 and old modules (grype: 2 critical +
# 25 high: stdlib, x/net, x/crypto, x/text, grpc, go-git, containerd). This is the same Apache-2.0 release built with
# our Go toolchain into distroless static.
# Build: docker compose build grant (or: docker build -t berite-grant:0.8.1-b1 deploy/grant)
# Gate:  grype docker:berite-grant:0.8.1-b1 --fail-on high
# Pins: base images by digest; Grant + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG GRANT_VERSION=v0.8.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# x/net 0.64.0 fixes GO-2026-7051 (idna); drop that `go get` once grant requires it.
RUN \
    go mod init berite.local/grant && \
    go get github.com/anchore/grant/cmd/grant@${GRANT_VERSION} && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -o /out/grant -ldflags="-s -w -X main.version=${GRANT_VERSION#v}" \
      github.com/anchore/grant/cmd/grant

# Berite only runs `grant list <sbom>` offline: no shell or CA certs needed.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/grant /grant
ENV GRANT_CHECK_FOR_APP_UPDATE=false
# as Trivy: the sandbox uid can't read distroless' 0700 /home/nonroot, so config lookups there would EACCES
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/grant"]
