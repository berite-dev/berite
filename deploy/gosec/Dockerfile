# syntax=docker/dockerfile:1
# Berite's gosec image. gosec type-checks through go/packages, i.e. `go list -export -deps`, which compiles every
# imported package (std included) at run time: the image needs the go command, compile, asm, link (`go list` refuses a
# `package main` without it) and the std sources, so it carries a slimmed Go toolchain (no cmd sources, tests,
# testdata, docs, vet/cgo/cover tools) on distroless static.
# The worker runs it offline (GOPROXY=off, GOTOOLCHAIN=local, GOCACHE on its tmpfs); modules missing from a vendor/ dir
# become a `code` coverage gap.
# Build: docker compose build gosec (or: docker build -t berite-gosec:2.30.0-b1 deploy/gosec)
# Gate:  grype docker:berite-gosec:2.30.0-b1 --fail-on high
# Pins: base images by digest; gosec + its deps by version, verified by the go command against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG GOSEC_VERSION=v2.30.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    go install -trimpath -ldflags="-s -w -X main.Version=${GOSEC_VERSION#v}" \
      github.com/securego/gosec/v2/cmd/gosec@${GOSEC_VERSION}
# The release toolchain's binaries are static. Keep what `go list -export` needs; scanned code gets the same std.
RUN tool=pkg/tool/$(go env GOHOSTOS)_$(go env GOHOSTARCH) && cd /usr/local/go && \
    mkdir -p /out/go/$tool && \
    cp -a bin LICENSE PATENTS VERSION go.env /out/go/ && rm /out/go/bin/gofmt && \
    cp -a pkg/include /out/go/pkg/ && cp -a $tool/compile $tool/asm $tool/link /out/go/$tool/ && \
    tar -C . --exclude=src/cmd --exclude='*_test.go' --exclude=testdata -cf - src | tar -C /out/go -xf -

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/go /usr/local/go
COPY --from=build /go/bin/gosec /usr/local/bin/gosec
# Offline at scan time (the worker passes the same list): no toolchain or module downloads, caches on its tmpfs /tmp.
ENV PATH=/usr/local/go/bin:/usr/local/bin GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOTELEMETRY=off \
    GOFLAGS=-buildvcs=false GOCACHE=/tmp/gocache GOPATH=/tmp/gopath GOENV=off CGO_ENABLED=0 HOME=/tmp
# as Trivy/Grant: the sandbox uid can't read distroless' 0700 /home/nonroot
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gosec"]
