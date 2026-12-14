# Berite's Bandit image: Python + Bandit and its six dependencies, nothing else. Bandit parses with the running
# Python's `ast`, so newer syntax needs a newer Python: keep the base on the newest Python release.
# Build: docker compose build bandit (or: docker build -t berite-bandit:1.9.4-b2 deploy/bandit)
# Gate:  grype docker:berite-bandit:1.9.4-b2 --fail-on high
# Pins: base image by digest; Bandit + deps by version and sha256 (requirements.txt, from
#   `uv pip compile bandit.in --generate-hashes --python-version 3.14`; regenerate on a bump).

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

FROM python:3.14.11-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
# zlib and OpenSSL: minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
COPY requirements.txt /tmp/requirements.txt
# wheels only (PyYAML ships musllinux wheels): no compiler, no build step; then pip removes itself
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/requirements.txt && \
    pip uninstall -y --root-user-action=ignore pip && \
    rm /tmp/requirements.txt && rm -r /usr/local/lib/python3.14/ensurepip
# the worker passes these too; set here so a manual run behaves the same
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
COPY --from=berite-exec /berite-exec /berite-exec
USER 65534:65534
ENTRYPOINT ["/berite-exec", "bandit"]
