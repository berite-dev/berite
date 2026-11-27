# syntax=docker/dockerfile:1
# Berite's Grant image: upstream anchore/grant:v0.6.8 was built with Go 1.26.5 and old modules (grype: 2 critical +
# 25 high: stdlib, x/net, x/crypto, x/text, grpc, go-git, containerd). This is the same Apache-2.0 release built with
# our Go toolchain into distroless static.
# Build: docker compose build grant (or: docker build -t berite-grant:0.8.0 deploy/grant)
# Gate:  grype docker:berite-grant:0.8.0 --fail-on high
# Pins: base images by digest; Grant + its deps by version, verified by `go get` against go.sum / sum.golang.org.

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
ARG GRANT_VERSION=v0.8.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    go mod init berite.local/grant && \
    go get github.com/anchore/grant/cmd/grant@${GRANT_VERSION} && \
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
