# syntax=docker/dockerfile:1
# Berite's Grant image (D35): upstream anchore/grant:v0.6.8 is built with Go 1.26.5 and old modules (grype: 2 critical +
# 25 high: stdlib, x/net, x/crypto, x/text, grpc, go-git, containerd). This is the same Apache-2.0 release built with
# our Go toolchain into distroless static.
# Build: docker compose build grant (or: docker build -t berite-grant:0.6.8 deploy/grant)
# Gate:  grype docker:berite-grant:0.6.8 --fail-on high
# Pins: base images by digest; Grant + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
ARG GRANT_VERSION=v0.6.8
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init berite.local/grant && \
    go get github.com/anchore/grant/cmd/grant@${GRANT_VERSION} && \
    # lowest fixed versions grype names for v0.6.8's deps; x/net 0.60 pulls the fixed x/crypto + x/text
    go get golang.org/x/net@v0.60.0 \
      google.golang.org/grpc@v1.83.2 github.com/go-git/go-git/v5@v5.19.2 github.com/containerd/containerd/v2@v2.3.6 \
      go.opentelemetry.io/otel/sdk@v1.45.0 github.com/go-jose/go-jose/v4@v4.1.6 \
      github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/grant -ldflags="-s -w -X main.version=${GRANT_VERSION#v}" \
      github.com/anchore/grant/cmd/grant

# Berite only runs `grant list <sbom>` offline: no shell or CA certs needed.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/grant /grant
ENV GRANT_CHECK_FOR_APP_UPDATE=false
# as Trivy: the sandbox uid can't read distroless' 0700 /home/nonroot, so config lookups there would EACCES
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/grant"]
