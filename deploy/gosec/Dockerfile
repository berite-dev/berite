# Berite's gosec image. gosec type-checks through go/packages, i.e. `go list -export -deps`, which compiles every
# imported package (std included) at run time: the image needs the go command, compile, asm, link (`go list` refuses a
# `package main` without it) and the std sources, so it carries a slimmed Go toolchain (no cmd sources, tests,
# testdata, docs, vet/cgo/cover tools) on distroless static.
# The worker runs it offline (GOPROXY=off, GOTOOLCHAIN=local, GOCACHE on its tmpfs); modules missing from a vendor/ dir
# become a `code` coverage gap.
# Build: docker compose build gosec (or: docker build -t berite-gosec:2.30.0-b1 deploy/gosec)
# Gate:  grype docker:berite-gosec:2.30.0-b1 --fail-on high
# Pins: base images by digest; gosec + its deps by version, verified by the go command against go.sum / sum.golang.org.

# berite-exec, the entrypoint's first word: on Kubernetes it sends stdout and stderr to files (a copy of
# cmd/berite-exec/main.go, kept equal by its test). Standard library only, so the build needs no download.
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS berite-exec
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY <<'EOF' /src/main.go
// Command berite-exec is the first word of every scanner image's ENTRYPOINT: it runs its arguments in its own place
// (execve, so the tool keeps its PID, exit code and OOM kill). With BERITE_STDOUT and BERITE_STDERR set, as in a
// Kubernetes sandbox, it first points fd 1 and 2 at those new files, so the worker gets stdout whole and apart from
// stderr (pod logs merge both and rotate). Without them it changes nothing, as on Docker.
// Each deploy/*/Dockerfile embeds this file; TestDockerfiles keeps the copies equal.
package main

import (
	"os"
	"os/exec"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: berite-exec <command> [args...]\n")
		os.Exit(127)
	}
	for fd, key := range []string{1: "BERITE_STDOUT", 2: "BERITE_STDERR"} {
		p := os.Getenv(key)
		if p == "" {
			continue
		}
		// New files only, never through a link: the out dir is shared with the worker. 0644 so it can read them.
		f, err := syscall.Open(p, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
		if err == nil {
			if err = syscall.Fchmod(f, 0o644); err == nil { // whatever the umask
				err = syscall.Dup3(f, fd, 0) // the copy has no O_CLOEXEC: the tool inherits it
			}
			syscall.Close(f)
		}
		if err != nil {
			os.Stderr.WriteString("berite-exec: " + key + ": " + err.Error() + "\n")
			os.Exit(127)
		}
		os.Unsetenv(key)
	}
	path, err := exec.LookPath(os.Args[1])
	if err == nil {
		err = syscall.Exec(path, os.Args[1:], os.Environ())
	}
	os.Stderr.WriteString("berite-exec: " + os.Args[1] + ": " + err.Error() + "\n")
	os.Exit(127)
}
EOF
RUN go telemetry off && go build -trimpath -ldflags="-s -w" -o /berite-exec /src/main.go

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
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec", "/usr/local/bin/gosec"]
