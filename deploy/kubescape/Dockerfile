# Berite's Kubescape image: the official v4.0.23 release binary (Apache-2.0, CNCF) and its rules on distroless static:
# no shell, no package manager, no download at run time. Berite runs only `kubescape scan framework` against a cluster's
# API with a read-only token (internal/scan/kubescape.go).
# Build: docker compose build kubescape (or: docker build -t berite-kubescape:4.0.23-b1 deploy/kubescape)
# Gate:  grype docker:berite-kubescape:4.0.23-b1 -c deploy/kubescape/grype.yaml --fail-on high
# Pins: base images by digest; the binary by its line in the release's checksums.sha256; the rules by theirs in the
#   checksums.txt of kubescape/regolibrary v2.0.39. After a rules bump, rebuild from that release's files:
#   jq -sS '[.[].controls[]|{(.controlID): .remediation}]|add' nsa mitre clusterscan > internal/scan/kubescape_fixes.json
#   jq .settings.postureControlInputs default_config_inputs > deploy/kubescape/controls-inputs.json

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

# One stage per CPU: an architecture we don't build and test has no stage, so its build fails.
FROM scratch AS release-amd64
ADD --checksum=sha256:4b390827894f0543d83dc9bd1744907074eb034c7c40d4b803784a44b1c03563 \
    https://github.com/kubescape/kubescape/releases/download/v4.0.23/kubescape_4.0.23_linux_amd64.tar.gz /kubescape.tar.gz
FROM scratch AS release-arm64
ADD --checksum=sha256:cbce4069c52d9ad8b82354525e52d315341cb0f2f8e1984723e4c36b2d8dda7e \
    https://github.com/kubescape/kubescape/releases/download/v4.0.23/kubescape_4.0.23_linux_arm64.tar.gz /kubescape.tar.gz
FROM release-${TARGETARCH} AS release

FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS unpack
COPY --from=release /kubescape.tar.gz /
RUN mkdir /out && tar -xzf /kubescape.tar.gz -C /out --no-same-owner kubescape LICENSE

# The frameworks Berite runs, and Kubescape's own exceptions for parts of Kubernetes that need what a rule forbids. In
# a stage of their own: ADD gives the folder it makes the files' mode, and nobody can list a 0444 folder.
FROM scratch AS rules
ADD --chmod=0444 --checksum=sha256:d5f079fb766304b264a5749499f1a3a466ab88bca7730dd72b48c3bd9a931432 \
    https://github.com/kubescape/regolibrary/releases/download/v2.0.39/nsa /nsa.json
ADD --chmod=0444 --checksum=sha256:6f2c268bb17e9945399ce3f215164f1149e9efa4b60485423cffda1d3b7bc0a6 \
    https://github.com/kubescape/regolibrary/releases/download/v2.0.39/mitre /mitre.json
ADD --chmod=0444 --checksum=sha256:a336d5918cc2811acf8549fb0f7c77bb003c82892a55389114ac7e9254fd8c81 \
    https://github.com/kubescape/regolibrary/releases/download/v2.0.39/clusterscan /clusterscan.json
# the release's default_config_inputs, unwrapped as Kubescape's own download does: it reads no other shape
COPY --chmod=0444 controls-inputs.json /
ADD --chmod=0444 --checksum=sha256:e7f1ad0e9dcae362c4b365ea1dde9f22d8663d9c9e4ca51c84a5f5c71618ec4b \
    https://github.com/kubescape/regolibrary/releases/download/v2.0.39/exceptions /exceptions.json
ADD --chmod=0444 --checksum=sha256:639489614760f294c1432bfa03c12909e401abc3595135098a80a474919b419c \
    https://github.com/kubescape/regolibrary/releases/download/v2.0.39/attack_tracks /attack-tracks.json

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=unpack /out/kubescape /kubescape
COPY --from=unpack /out/LICENSE /licenses/kubescape/LICENSE
COPY --chmod=0755 --from=rules / /rules/
COPY --from=berite-exec /berite-exec /berite-exec
# as the worker passes: anything it writes goes to the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/berite-exec", "/kubescape"]
