# Berite's Betterleaks image: the MIT-licensed v2.0.3 release built with our Go toolchain into distroless static (no
# shell, no package manager), as for Gitleaks. Runs next to Gitleaks on the same files; Gitleaks stays.
# Not the release binary: it is built with golang.org/x/net v0.62.0 (GO-2026-7051, High), so the gate fails on it.
# Build: docker build -t berite-betterleaks:2.0.3-b1 deploy/betterleaks
# Gate:  grype docker:berite-betterleaks:2.0.3-b1 --fail-on high
# Pins: base images by digest; the module by its go.sum hash, the tree of the v2.0.3 tag commit that the release
#   workflow signed (checked against sum.golang.org by go get; bump the hash with the version). Both CPUs
#   cross-compile on the build host.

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
ARG BETTERLEAKS_VERSION=v2.0.3 TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# A throwaway main module, so MVS can lift x/net (drop it once Betterleaks requires 0.64.0 or later).
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# An architecture we don't build and test fails here.
RUN \
    case "$TARGETARCH" in amd64|arm64) ;; *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1;; esac && \
    go mod init berite.local/betterleaks && \
    go get github.com/betterleaks/betterleaks/v2@${BETTERLEAKS_VERSION} golang.org/x/net@v0.64.0 && \
    grep -qxF "github.com/betterleaks/betterleaks/v2 ${BETTERLEAKS_VERSION} h1:R8HunsyB3aJo6ngMLbc2LGqRMWkdg16uoc8Y5VHbl04=" go.sum && \
    GOARCH=$TARGETARCH go build -trimpath -o /out/betterleaks \
      -ldflags="-s -w -X github.com/betterleaks/betterleaks/v2/version.Version=${BETTERLEAKS_VERSION#v}" \
      github.com/betterleaks/betterleaks/v2 && \
    cp "$(go env GOMODCACHE)/github.com/betterleaks/betterleaks/v2@${BETTERLEAKS_VERSION}/LICENSE" /out/LICENSE

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/betterleaks /betterleaks
COPY --from=build /out/LICENSE /licenses/betterleaks/LICENSE
COPY --from=berite-exec /berite-exec /berite-exec
# as the worker passes: anything it writes goes to the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
WORKDIR /
USER 65534:65534
ENTRYPOINT ["/berite-exec", "/betterleaks"]
