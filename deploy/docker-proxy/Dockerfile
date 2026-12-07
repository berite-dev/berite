# syntax=docker/dockerfile:1
# Berite's Docker socket filter for the api: HAProxy on a unix socket in the `docker-proxy` volume, passing only
# GET /images/{ref}/json to the host daemon (haproxy.cfg). The api mounts that volume, never the Docker socket itself.
# Build: docker compose build docker-proxy (or: docker build -t berite-docker-proxy:3.4.7 deploy/docker-proxy)
# Gate:  grype docker:berite-docker-proxy:3.4.7 --fail-on high
# Pins: base image by digest (same as git-proxy); haproxy at a minimum Alpine package version (apk verifies the signed index).
FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'haproxy>=3.4.7-r0' 'zlib>=1.4-r0' && install -d -o 65534 -g 65534 -m 0755 /run/docker-proxy
COPY --chmod=0444 haproxy.cfg /etc/haproxy/haproxy.cfg
WORKDIR /
USER 65534:65534
ENTRYPOINT ["haproxy", "-db", "-f", "/etc/haproxy/haproxy.cfg"]
