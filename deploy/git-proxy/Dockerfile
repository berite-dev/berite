# syntax=docker/dockerfile:1
# Berite's egress allow-lists (Tinyproxy as a CONNECT proxy, one container per role, BERITE_PROXY_ROLE): Git providers:
# `clone` lets through exactly github.com + BERITE_GITLAB_URL's host, `feedback` exactly api.github.com + that
# host, on 443 (+ that URL's port); `cloud` (as `cloud-proxy`): the configured cloud providers' API hosts on 443
# (list in entrypoint.sh). Everything else gets 403. Clone sandboxes (BERITE_GIT_PROXY -> git-proxy), the worker's PR/MR
# feedback (HTTPS_PROXY -> git-api-proxy) and Prowler (BERITE_CLOUD_PROXY -> cloud-proxy) leave the host only through them.
# Build: docker compose --profile git build git-proxy (or: docker build -t berite-git-proxy:1.11.3-b3 deploy/git-proxy)
# Gate:  grype -c deploy/git-proxy/grype.yaml docker:berite-git-proxy:1.11.3-b3 --fail-on high (ignores: 10 OpenSSL 3.5.9-r1, no Alpine fix)
# Pins: base image by digest; tinyproxy by Alpine package version (apk verifies the signed index); zlib 1.4
#   (CVE-2026-4738, critical) and openssl 3.5.9-r1 (4 CVEs) are Alpine fixes the base digest lacks.
FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'tinyproxy>=1.11.3-r0' 'zlib>=1.4-r0' 'libssl3>=3.5.9-r1' 'libcrypto3>=3.5.9-r1'
COPY --chmod=0555 entrypoint.sh /entrypoint.sh
WORKDIR /
USER 65534:65534
EXPOSE 3128
ENTRYPOINT ["/entrypoint.sh"]
