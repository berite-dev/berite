# Berite's git clone sandbox: git + busybox `sh`/`cat` + CA certificates, nothing else. The worker starts it as
# its own uid with `sh -c <cloneScript>` (internal/scan/git.go) on BERITE_GIT_NETWORK, which is internal: the repo host
# is reachable only through the git-proxy allow-list (compose.yaml). No entrypoint, no shell profile, no ssh client.
# Build: docker compose build git (or: docker build -t berite-git:2.56.1 deploy/git)
# Gate:  grype docker:berite-git:2.56.1 --fail-on high
# Pins: base image by digest; git by Alpine package version (apk verifies the signed index). The tag follows git's
#   version, which git.go names.
# busybox at least 1.38.0-r13: the clone script reads remote-controlled names through busybox ash and awk, and
#   earlier 1.38.0 builds have heap bugs there (CVE-2026-38753/38754/38755).
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'git>=2.56.1-r0' 'zlib>=1.4-r0' 'busybox>=1.38.0-r13'
WORKDIR /
# The worker overrides this with its own uid (root → 65534); never root either way.
USER 65534:65534
CMD ["git", "--version"]
