# Berite's Nuclei image: upstream projectdiscovery/nuclei:v3.11.1 is Alpine + Chromium for headless templates we
# never run (1.3 GB; grype: 246 critical + 885 high, 1,101 of them OS packages, the rest Go 1.26.5 stdlib and old
# x/net, x/crypto, kin-openapi, go-git, grpc). This is the same MIT release built from its own module (so its go.mod
# replaces apply) with our Go toolchain and the lowest fixed versions grype names, on distroless static.
# Build: docker compose build nuclei (or: docker build -t berite-nuclei:3.11.1-b2 deploy/nuclei)
# Gate:  grype docker:berite-nuclei:3.11.1-b2 --fail-on high
# Pins: base images by digest; Nuclei + its deps by version, verified by the go command against go.sum / sum.golang.org.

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
ARG NUCLEI_VERSION=v3.11.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    dir=$(go mod download -json github.com/projectdiscovery/nuclei/v3@${NUCLEI_VERSION} | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p') && \
    cp -r "$dir" /src && chmod -R u+w /src && cd /src && \
    # x/net 0.64 fixes GO-2026-7051 (idna) but asks for an x/crypto without openpgp, which Nuclei still imports: keep
    # 0.58, the last with it. brotli 1.2.7 + compress 1.20.2: decoder DoS (GO-2026-6888, GO-2026-6865)
    go mod edit -replace golang.org/x/crypto=golang.org/x/crypto@v0.58.0 && \
    go get ./cmd/nuclei golang.org/x/net@v0.64.0 github.com/getkin/kin-openapi@v0.149.0 \
      github.com/go-git/go-git/v5@v5.19.2 google.golang.org/grpc@v1.83.2 github.com/go-jose/go-jose/v4@v4.1.6 \
      github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/nuclei -ldflags="-s -w" ./cmd/nuclei

# Berite runs Nuclei offline on dbupdate's templates (-duc -ni): no shell or browser needed; CA certs come with the base.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/nuclei /nuclei
# Loading ~10,000 templates is most of its memory: anon peak 826 MiB on Juice Shop vs the sandbox's 1 GiB. A soft
# limit makes the GC work harder first (measured: 730 MiB, same results and run time).
ENV GOMEMLIMIT=768MiB
# as Trivy/Grant: the sandbox uid can't read distroless' 0700 /home/nonroot
WORKDIR /
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec", "/nuclei"]
