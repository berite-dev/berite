# Berite's Opengrep image: the upstream static linux release for x86_64 or ARM64 (LGPL-2.1, run only as a separate
# process) + Berite's own rule pack at /rules, on distroless static: no shell, no package manager. Since 2.0.0 the
# release is one statically linked binary (no bundled Python, nothing unpacked at run time, no musl loader or zlib
# needed), so the image is just that file. Rules are the last layer: a rules/ change rebuilds in seconds.
# Build: docker compose build opengrep
#   (or: docker build --build-context rules=rules -t berite-opengrep:2.2.0-b1 deploy/opengrep)
# Gate:  grype docker:berite-opengrep:2.2.0-b1 --fail-on high
# Pins: base images by digest; each architecture's release binary, its sigstore signature and certificate by sha256
#   (ADD --checksum, from the release's asset digests), and the signature is checked by cosign against the release
#   workflow's identity.

ARG OPENGREP_VERSION=2.2.0
ARG RELEASE=https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}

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

# One fetch stage per CPU architecture, each with its own pins; BuildKit builds only the one the target platform names.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS fetch-amd64
ARG RELEASE
ADD --checksum=sha256:c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74 \
    ${RELEASE}/opengrep_linux_x86 /dl/opengrep
ADD --checksum=sha256:cde66dcf1840eb1718155f726dee61b3d012fedc9aaead74f4c20878807cf6fa \
    ${RELEASE}/opengrep_linux_x86.sig /dl/opengrep.sig
ADD --checksum=sha256:04b9c573ec8313da16029345b4e2fc666e29b95e54044a376fb412b97fd84f6e \
    ${RELEASE}/opengrep_linux_x86.cert /dl/opengrep.cert

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS fetch-arm64
ARG RELEASE
ADD --checksum=sha256:135a399a546e555f386dec49fd66ccd4a569245d0e304b0109974c98d97470ca \
    ${RELEASE}/opengrep_linux_aarch64 /dl/opengrep
ADD --checksum=sha256:f708704fbed6f93f46555fa2e3b624e1b3b1040d65a46aac3a0283c6a5d7575d \
    ${RELEASE}/opengrep_linux_aarch64.sig /dl/opengrep.sig
ADD --checksum=sha256:f7f1874a07d11a07e6dcd717851998504b5023345f16d881326650f77b8a95c1 \
    ${RELEASE}/opengrep_linux_aarch64.cert /dl/opengrep.cert

# An architecture without a stage above fails here, never with another architecture's binary.
FROM fetch-${TARGETARCH} AS fetch

# Keyless sigstore check (Fulcio cert + Rekor entry, needs network at build time): signed by opengrep's release workflow.
# Since 2.0.0 it signs from refs/heads/main (1.x: a release-v<version> branch), so the workflow sha pins the build:
# it is the v<OPENGREP_VERSION> tag commit. Bump it with the version.
FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS verify
# ADD wrote them root 0600 and cosign runs as 65532 (the dir needs x too)
COPY --from=fetch --chmod=0755 /dl /dl
RUN ["cosign", "verify-blob", "--certificate", "/dl/opengrep.cert", "--signature", "/dl/opengrep.sig", \
     "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", \
     "--certificate-identity", "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main", \
     "--certificate-github-workflow-sha", "9978e7fc9109cad51f34b7ee1aa6e856e5e9f348", \
     "/dl/opengrep"]

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# COPY from the verify stage, so BuildKit can't skip the cosign check
COPY --from=verify --chmod=0755 /dl/opengrep /opt/opengrep/opengrep
# as the worker passes: settings/logs under the sandbox's tmpfs, never a home dir
ENV HOME=/tmp TMPDIR=/tmp
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
COPY --from=berite-exec /berite-exec /berite-exec
USER 65534:65534
ENTRYPOINT ["/berite-exec", "/opt/opengrep/opengrep"]
COPY --from=rules . /rules
