# Berite's ZAP image: upstream zaproxy:2.17.1 is Debian 12 + Firefox, Xvfb, webswing, awscli and two copies of
# most add-ons (3.75 GB; grype: 45 critical + 383 high, 372 of them Debian packages). Berite only runs
# zap-baseline.py (spider + passive rules, no browser), so this keeps upstream's /zap (same Apache-2.0 release and
# add-on set) minus webswing, superseded add-on copies and OAST, plus its Python API client, on Alpine
# with a headless JRE 17 and Python. Run time: as upstream (`sh -c '<wrapper in dast.go>'`), Java heap capped by the
# wrapper's -Xmx640m inside the sandbox's 1 GiB.
# Build: docker compose build zap (or: docker build -t berite-zap:2.17.1-b2 deploy/zap)
# Gate:  grype docker:berite-zap:2.17.1-b2 --fail-on high -c deploy/zap/grype.yaml (accepted add-on jars, with reasons)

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

FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c AS upstream
USER root
# ZAP loads the newest copy of each add-on; the older copies are dead weight with their own CVEs.
# zap_common.py starts ZAP with `-host 0.0.0.0` and the API key off, and ZAP's callback server listens on 0.0.0.0 too:
# on the shared dast network the target (or any other container there) could drive ZAP's API or post callbacks.
# zap-baseline.py itself talks to ZAP on localhost, so bind both there.
RUN sed -i "s/'-host', '0.0.0.0'/'-host', '127.0.0.1', '-config', 'callback.localaddr=127.0.0.1'/" /zap/zap_common.py && \
    grep -q "'-host', '127.0.0.1'" /zap/zap_common.py && \
    rm -rf /zap/webswing /zap/zap-webswing.sh && cd /zap/plugin && \
    for n in $(ls *.zap | sed -E 's/-(alpha|beta|release)-[^-]+\.zap$//' | sort -u); do \
      ls "$n"-alpha-*.zap "$n"-beta-*.zap "$n"-release-*.zap 2>/dev/null | sort -V -t- -k3 | head -n -1 | xargs -r rm; \
    done && \
    # OAST (out-of-band callbacks for active scans, never run here) opens an HTTP listener on 0.0.0.0
    rm oast-*.zap && \
    mkdir /opt/zap-py && cd /usr/local/lib/python3.11/dist-packages && \
    cp -a zapv2 zaproxy-* requests requests-* urllib3 urllib3-* certifi certifi-* idna idna-* \
      charset_normalizer charset_normalizer-* six.py six-* /opt/zap-py/

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# shortcut: apk packages float within Alpine 3.25 (security fixes only); pin versions if a rebuild must be bit-identical.
# bash: zap.sh; python3 + yaml: zap-baseline.py. Its API client (zapv2) and requests stack are upstream's pure-Python
# copies (Alpine's py3-urllib3/certifi lag behind: grype high). zlib and openssl: minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache bash openjdk17-jre-headless python3 py3-yaml 'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
COPY --from=upstream /zap /zap
COPY --from=upstream /opt/zap-py /opt/zap-py
ENV PATH=/usr/lib/jvm/default-jvm/bin:/zap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONPATH=/opt/zap-py PYTHONDONTWRITEBYTECODE=1 IS_CONTAINERIZED=true HOME=/home/zap LC_ALL=C.UTF-8 LANG=C.UTF-8
# The sandbox mounts tmpfs on /home/zap and /zap/wrk and runs as the vuln-DB owner; 65532 is only the default user.
RUN mkdir -p /home/zap /zap/wrk
WORKDIR /zap
COPY --from=berite-exec /berite-exec /berite-exec
USER 65532:65532
ENTRYPOINT ["/berite-exec"]
