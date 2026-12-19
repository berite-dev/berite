# Berite's Grant image: upstream anchore/grant:v0.6.8 was built with Go 1.26.5 and old modules (grype: 2 critical +
# 25 high: stdlib, x/net, x/crypto, x/text, grpc, go-git, containerd). This is the same Apache-2.0 release built with
# our Go toolchain into distroless static.
# Build: docker compose build grant (or: docker build -t berite-grant:0.8.1-b1 deploy/grant)
# Gate:  grype docker:berite-grant:0.8.1-b1 --fail-on high
# Pins: base images by digest; Grant + its deps by version, verified by `go get` against go.sum / sum.golang.org.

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
ARG GRANT_VERSION=v0.8.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
WORKDIR /src
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
# x/net 0.64.0 fixes GO-2026-7051 (idna); drop that `go get` once grant requires it.
RUN \
    go mod init berite.local/grant && \
    go get github.com/anchore/grant/cmd/grant@${GRANT_VERSION} && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -o /out/grant -ldflags="-s -w -X main.version=${GRANT_VERSION#v}" \
      github.com/anchore/grant/cmd/grant

# Berite only runs `grant list <sbom>` offline: no shell or CA certs needed.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/grant /grant
ENV GRANT_CHECK_FOR_APP_UPDATE=false
# as Trivy: the sandbox uid can't read distroless' 0700 /home/nonroot, so config lookups there would EACCES
WORKDIR /
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec", "/grant"]
