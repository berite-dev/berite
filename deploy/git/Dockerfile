# syntax=docker/dockerfile:1
# Berite's git clone sandbox: git + busybox `sh`/`cat` + CA certificates, nothing else. The worker starts it as
# its own uid with `sh -c <cloneScript>` (internal/scan/git.go) on BERITE_GIT_NETWORK, which is internal: the repo host
# is reachable only through the git-proxy allow-list (compose.yaml). No entrypoint, no shell profile, no ssh client.
# Build: docker compose build git (or: docker build -t berite-git:2.54.1 deploy/git)
# Gate:  grype docker:berite-git:2.54.1 --fail-on high
# Pins: base image by digest; git by Alpine package version (apk verifies the signed index). The tag follows git's
#   version, which git.go names.
# Alpine 3.24, not 3.25: the clone script reads remote-controlled names through busybox ash and awk, and 3.25's
# busybox 1.38.0 has unpatched heap bugs there (CVE-2026-38753/38754/38755). Move when Alpine ships a fixed busybox.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'git>=2.54.1-r0' 'zlib>=1.4-r0'
WORKDIR /
# The worker overrides this with its own uid (root → 65534); never root either way.
USER 65534:65534
CMD ["git", "--version"]
