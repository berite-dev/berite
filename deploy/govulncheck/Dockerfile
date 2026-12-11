# syntax=docker/dockerfile:1
# Berite's govulncheck image: Go reachability, source mode, offline against dbupdate's Go vuln DB (-db file:///db).
# govulncheck loads the module through go/packages (`go list -deps`) and type-checks std + deps from source: it needs
# the go command, the std sources and, for the tool IDs `go list` computes, compile, asm and link (each one missing
# fails the load; checked on the reach fixtures). So: the gosec image's slimmed GOROOT, on distroless static.
# Build: docker compose build govulncheck (or: docker build -t berite-govulncheck:1.10.0-b1 deploy/govulncheck)
# Gate:  grype docker:berite-govulncheck:1.10.0-b1 --fail-on high
# Pins: base images by digest; govulncheck + its deps by version, verified by the go command against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG GOVULNCHECK_VERSION=v1.10.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    go install -trimpath -ldflags="-s -w" golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}
# Same trim as deploy/gosec (keep the two in step): `go list` wants compile, asm and link (package main) for tool IDs.
RUN tool=pkg/tool/$(go env GOHOSTOS)_$(go env GOHOSTARCH) && cd /usr/local/go && \
    mkdir -p /out/go/$tool && \
    cp -a bin LICENSE PATENTS VERSION go.env /out/go/ && rm /out/go/bin/gofmt && \
    cp -a pkg/include /out/go/pkg/ && cp -a $tool/compile $tool/asm $tool/link /out/go/$tool/ && \
    tar -C . --exclude=src/cmd --exclude='*_test.go' --exclude=testdata -cf - src | tar -C /out/go -xf -

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/go /usr/local/go
COPY --from=build /go/bin/govulncheck /usr/local/bin/govulncheck
# Offline at scan time (the worker passes the same list): no toolchain or module downloads, caches on its tmpfs /tmp.
ENV PATH=/usr/local/go/bin:/usr/local/bin GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOTELEMETRY=off \
    GOFLAGS=-buildvcs=false GOCACHE=/tmp/gocache GOPATH=/tmp/gopath GOENV=off GOWORK=off CGO_ENABLED=0 HOME=/tmp
# as gosec: the sandbox uid can't read distroless' 0700 /home/nonroot
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/govulncheck"]
