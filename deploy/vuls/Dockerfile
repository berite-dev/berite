# Vuls (GPL-3.0) for the opt-in check of Windows VMs (BERITE_VM_WINDOWS): the tagged release built with our Go toolchain
# into distroless static, and berite-vuls (main.go), our program that cuts its database down and runs one check with it.
# Tag: Vuls' version + -b<n>, bumped on every change of the program.
# Build: docker build -t berite-vuls:0.43.0-b1 deploy/vuls
# Gate:  grype docker:berite-vuls:0.43.0-b1 --fail-on high
# Pins: base images by digest; Vuls + its deps by version, verified by `go get` against go.sum / sum.golang.org; the
# modules of berite-vuls by their hashes in go.sum. Both CPUs cross-compile on the build host.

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

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG TARGETARCH
ARG VULS_VERSION=v0.43.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
COPY go.mod go.sum main.go ./
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# An architecture we don't build and test fails here. /licenses gets the licence files of every module in both programs,
# Vuls' own first: the GPL wants its text beside it.
# x/net 0.64.0 fixes GO-2026-7051 (idna); drop that `go get` once Vuls requires it.
RUN \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1;; esac && \
    export GOARCH=$TARGETARCH && \
    licenses() { go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' "$1" | sort -u | sed '/^$/d' | \
      while read -r path dir; do \
        mkdir -p "/out/licenses/$path" && cd "$dir" && \
        find . -maxdepth 2 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' -o -iname 'NOTICE*' \) \
          -exec cp --parents {} "/out/licenses/$path/" \; || exit 1; \
      done; } && \
    go build -trimpath -ldflags="-s -w" -o /out/berite-vuls . && licenses . && \
    mkdir /vuls && cd /vuls && go mod init berite.local/vuls && \
    go get github.com/future-architect/vuls/cmd/vuls@${VULS_VERSION} && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -ldflags="-s -w -X github.com/future-architect/vuls/config.Version=${VULS_VERSION#v}" \
      -o /out/vuls github.com/future-architect/vuls/cmd/vuls && \
    licenses github.com/future-architect/vuls/cmd/vuls && test -f /out/licenses/github.com/future-architect/vuls/LICENSE

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/berite-vuls /berite-vuls
COPY --from=build /out/vuls /vuls
COPY --from=build /out/licenses /licenses
COPY --from=berite-exec /berite-exec /berite-exec
# The sandbox has 1 GiB, and the database's file cache needs part of it.
ENV GOMEMLIMIT=700MiB
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/berite-exec", "/berite-vuls"]
