# Berite's Artemis image: CERT Polska's Artemis 4.0.0 (BSD-3-Clause), which upstream runs as 54 root containers, cut
# down to one non-root sandbox per scan run: the six modules Berite runs, Valkey and PostgreSQL for run.py to start on
# loopback, and katana for the injection checks' crawl.
# Build: COMPOSE_PROFILES=artemis docker compose build artemis (or: docker build -t berite-artemis:4.0.0-b7 deploy/artemis)
# Gate:  grype docker:berite-artemis:4.0.0-b7 --fail-on high
# Pins: base images by digest; apk packages by version; Artemis by sha256; its Python packages (requirements.txt) and
#   the build tools for its two sdist-only ones (build.txt) by version and sha256, regenerated as requirements.in and
#   build.in say; katana by version, verified by the go command against go.sum / sum.golang.org.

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

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS katana
# Artemis 4.0.0 pins katana v1.7.0 (MIT) in its docker/go.mod; 1.9.0 keeps every flag crawling.py passes and already
# requires the fixed brotli, compress, x/net and pgx that 1.7.0 needed a `go get` for. x/net 0.64.0 fixes
# GO-2026-7051 (idna); drop the `go get` once katana requires it.
ARG KATANA_VERSION=v1.9.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    dir=$(go mod download -json github.com/projectdiscovery/katana@${KATANA_VERSION} | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p') && \
    cp -r "$dir" /src && chmod -R u+w /src && cd /src && \
    go get golang.org/x/net@v0.64.0 && \
    go build -trimpath -o /out/katana -ldflags="-s -w" ./cmd/katana

FROM python:3.13.18-alpine3.25@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
# coreutils: Artemis captures each task's output with `stdbuf -o0 tee` (busybox has no stdbuf). zlib and OpenSSL:
# minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'valkey>=9.2.2-r0' 'postgresql19>=19.0-r1' 'postgresql19-client>=19.0-r1' 'coreutils>=9.11-r3' \
      'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
COPY build.txt requirements.txt /tmp/
# timeout-decorator and uro exist only as sdists: they build with build.txt's tools and no isolation, so nothing
# unpinned is downloaded.
RUN set -e; export PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1; \
    pip install --require-hashes --no-deps --only-binary :all: -r /tmp/build.txt; \
    pip install --require-hashes --no-deps --no-build-isolation --only-binary :all: --no-binary timeout-decorator,uro \
      -r /tmp/requirements.txt; \
    pip uninstall -y setuptools pip; \
    rm -r /tmp/*.txt /usr/local/lib/python3.13/ensurepip
ADD --checksum=sha256:273fb9a249975c4045bb73aa2a1cc0e8cd87a2a74d26e539662e8be02ae1a835 \
    https://codeload.github.com/CERT-Polska/Artemis/tar.gz/refs/tags/v4.0.0 /tmp/artemis.tar.gz
COPY offtarget.py nosvn.py /tmp/
# Five patches, each checked, so a changed upstream line fails the build:
#  - is_cdn_ip: it downloads CDN address lists; a target on Berite's DAST network is never behind a CDN.
#  - katana, the injection checks' crawler: no update check, and through run.py's proxy like everything else.
#  - the blocklist check asserts a host is a domain or an IP, so a container name crashes it; Berite sets no blocklist.
#  - off-target requests: offtarget.py.
#  - the VCS reporter never opens the target's .svn/wc.db with SQLite: nosvn.py.
RUN set -e; mkdir /opt/artemis; \
    tar -xzf /tmp/artemis.tar.gz -C /opt/artemis --strip-components=1 \
      Artemis-4.0.0/artemis Artemis-4.0.0/alembic.ini Artemis-4.0.0/migrations Artemis-4.0.0/LICENSE; \
    cd /opt/artemis/artemis; \
    printf '\n\ndef is_cdn_ip(ip: str) -> bool:  # Berite\n    return False\n' >> cdn_ip_ranges.py; \
    grep -q '^def is_cdn_ip(ip: str) -> bool:  # Berite$' cdn_ip_ranges.py; \
    sed -i 's|^        "-silent",$|        "-silent", "-duc", "-proxy", "http://127.0.0.1:9009",|' crawling.py; \
    grep -q '"-silent", "-duc", "-proxy", "http://127.0.0.1:9009",' crawling.py; \
    sed -i 's|^            assert False, f"expected {host} to be either domain or an IP address"$|            return False  # Berite: a container name; no blocklist is set|' module_base.py; \
    grep -q 'return False  # Berite: a container name; no blocklist is set' module_base.py; \
    cat /tmp/offtarget.py >> http_requests.py; \
    grep -q '^_berite_request = request$' http_requests.py; \
    grep -q '^    def _create_reports_svn(' reporting/modules/vcs/reporter.py; \
    cat /tmp/nosvn.py >> reporting/modules/vcs/reporter.py; \
    rm /tmp/artemis.tar.gz /tmp/offtarget.py /tmp/nosvn.py; \
    python3 -m compileall -q /opt/artemis
COPY --from=katana /out/katana /usr/local/bin/katana
COPY karton.ini /etc/karton/karton.ini
COPY run.py /opt/berite/run.py
# PostgreSQL's initdb needs the uid in /etc/passwd, so the worker runs this image as 65532 (artemisUser in dast.go).
RUN adduser -D -H -u 65532 -h /tmp artemis
ENV PYTHONPATH=/opt/artemis PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /opt/artemis
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec", "python3", "/opt/berite/run.py"]
