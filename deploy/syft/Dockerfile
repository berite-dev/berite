# syntax=docker/dockerfile:1
# Berite's Syft image (D23): upstream anchore/syft:v1.55.0 is built with Go 1.26.8 (grype: 2 critical + 8 high, all
# stdlib). This is the same Apache-2.0 release built with our Go toolchain into distroless static.
# Build: docker compose build syft (or: docker build -t berite-syft:1.55.0 deploy/syft)
# Gate:  grype docker:berite-syft:1.55.0 --fail-on high
# Pins: base images by digest; Syft + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
ARG SYFT_VERSION=v1.55.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go mod init berite.local/syft && \
    go get github.com/anchore/syft/cmd/syft@${SYFT_VERSION} && \
    # go-jose 4.1.6 fixes GHSA-mgcc-cww5-fp2q (high), brotli 1.2.7 GO-2026-6888 (critical), compress 1.20.2 GO-2026-6865
    # (high); drop once the release requires them
    go get github.com/go-jose/go-jose/v4@v4.1.6 github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/syft -ldflags="-s -w -X main.version=${SYFT_VERSION#v}" \
      github.com/anchore/syft/cmd/syft

# `syft scan dir:` needs no shell or CA certs; the sandbox runs it with network none and a read-only rootfs.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/syft /syft
ENV SYFT_CHECK_FOR_APP_UPDATE=false
USER 65532:65532
ENTRYPOINT ["/syft"]
