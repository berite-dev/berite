# Berite's download program for registry scans: it writes one image from a Harbor registry to a file (main.go), built
# with our Go toolchain into distroless static (no shell, no package manager; it holds the public CA certificates).
# Tag: the version of go-containerregistry, the library in it, + -b<n>, bumped on every change of the program.
# Build: docker build -t berite-fetch:0.22.1-b3 deploy/fetch
# Gate:  grype docker:berite-fetch:0.22.1-b3 --fail-on high
# Pins: base images by digest, every module by its hash in go.sum. Both CPUs cross-compile on the build host.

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
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
COPY go.mod go.sum main.go ./
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# An architecture we don't build and test fails here. /licenses gets the licence files of every module in the binary.
RUN \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1;; esac && \
    export GOARCH=$TARGETARCH && \
    go build -trimpath -ldflags="-s -w" -o /out/fetch . && \
    go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . | sort -u | sed '/^$/d' >/modules && \
    while read -r path dir; do \
      mkdir -p "/out/licenses/$path" && test -f "$dir/LICENSE" && cd "$dir" && \
      find . \( -name 'LICENSE*' -o -name 'NOTICE*' \) -exec cp --parents {} "/out/licenses/$path/" \; || exit 1; \
    done </modules

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/fetch /fetch
COPY --from=build /out/licenses /licenses
COPY --from=berite-exec /berite-exec /berite-exec
# The sandbox has 512 MB: the garbage collector must know, or a hostile answer gets the program killed.
ENV GOMEMLIMIT=400MiB
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/berite-exec", "/fetch"]
