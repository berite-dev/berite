# syntax=docker/dockerfile:1
# Berite's git clone sandbox: git + busybox `sh`/`cat` + CA certificates, nothing else. The worker starts it as
# its own uid with `sh -c <cloneScript>` (internal/scan/git.go) on BERITE_GIT_NETWORK, which is internal: the repo host
# is reachable only through the git-proxy allow-list (compose.yaml). No entrypoint, no shell profile, no ssh client.
# Build: docker compose build git (or: docker build -t berite-git:2.54.0 deploy/git)
# Gate:  grype docker:berite-git:2.54.0 --fail-on high
# Pins: base image by digest; git by Alpine package version (apk verifies the signed index). git 2.54.1 (CVE-2026-105437)
#   and zlib 1.4 (CVE-2026-4738) are Alpine fixes the base digest lacks; the tag stays 2.54.0 because git.go names it.
FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'git>=2.54.1-r0' 'zlib>=1.4-r0'
WORKDIR /
# The worker overrides this with its own uid (root → 65534); never root either way.
USER 65534:65534
CMD ["git", "--version"]
