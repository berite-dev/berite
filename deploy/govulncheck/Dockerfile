# Berite's govulncheck image: Go reachability, source mode, offline against dbupdate's Go vuln DB (-db file:///db).
# govulncheck loads the module through go/packages (`go list -deps`) and type-checks std + deps from source: it needs
# the go command, the std sources and, for the tool IDs `go list` computes, compile, asm and link (each one missing
# fails the load; checked on the reach fixtures). So: the gosec image's slimmed GOROOT, on distroless static.
# Build: docker compose build govulncheck (or: docker build -t berite-govulncheck:1.11.0 deploy/govulncheck)
# Gate:  grype docker:berite-govulncheck:1.11.0 --fail-on high
# Pins: base images by digest; govulncheck + its deps by version, verified by the go command against go.sum / sum.golang.org.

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
ARG GOVULNCHECK_VERSION=v1.11.0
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
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec", "/usr/local/bin/govulncheck"]
