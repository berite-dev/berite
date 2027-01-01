# Berite's egress allow-lists (Tinyproxy as a CONNECT proxy, one container per role, BERITE_PROXY_ROLE). `clone` (as
# `git-proxy`), `cloud` (as `cloud-proxy`) and `fetch` (as `fetch-proxy`) let through only what the running scan needs:
# the worker writes it into a list (format in entrypoint.sh), and between scans nothing listens. `feedback` (as
# `git-api-proxy`): exactly api.github.com and the hosts of the GitLab, Gitea, OpenProject, chat and Taiga settings; `ai`
# (as `ai-proxy`): only BERITE_AI_BASE_URL's host:port. Everything else gets 403. Clone sandboxes (BERITE_GIT_PROXY ->
# git-proxy), the worker's PR/MR feedback (HTTPS_PROXY -> git-api-proxy), Prowler and Kubescape (BERITE_CLOUD_PROXY ->
# cloud-proxy), the worker's AI calls (-> ai-proxy) and the download of registry images (-> fetch-proxy) leave the host
# only through them.
# Build: docker compose --profile git build git-proxy (or: docker build -t berite-git-proxy:1.11.3-b16 deploy/git-proxy)
# Test:  sh deploy/git-proxy/test.sh
# Gate:  grype docker:berite-git-proxy:1.11.3-b16 --fail-on high
# Pins: base image by digest; tinyproxy, zlib and OpenSSL by minimum Alpine package version (apk verifies the signed
#   index), so a rebuild never goes below the gated versions.
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'tinyproxy>=1.11.3-r0' 'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
COPY --chmod=0555 entrypoint.sh /entrypoint.sh
WORKDIR /
USER 65534:65534
EXPOSE 3128
ENTRYPOINT ["/entrypoint.sh"]
