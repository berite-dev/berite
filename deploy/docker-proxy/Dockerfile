# Berite's Docker socket filter for the api: HAProxy on a unix socket in the `docker-proxy` volume, passing only
# GET /images/{ref}/json to the host daemon (haproxy.cfg). The api mounts that volume, never the Docker socket itself.
# A second socket, in the `docker-proxy-migrate` volume only migrate mounts, passes only GET /volumes/<project>_pg18.
# Build: docker compose build docker-proxy (or: docker build -t berite-docker-proxy:3.4.10-b1 deploy/docker-proxy)
# Gate:  grype docker:berite-docker-proxy:3.4.10-b1 --fail-on high
# Pins: base image by digest (same as git-proxy); haproxy at a minimum Alpine package version (apk verifies the signed index).
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'haproxy>=3.4.10-r0' 'zlib>=1.4-r0' && install -d -o 65534 -g 65534 -m 0755 /run/docker-proxy /run/docker-proxy-migrate
COPY --chmod=0444 haproxy.cfg /etc/haproxy/haproxy.cfg
WORKDIR /
USER 65534:65534
ENTRYPOINT ["haproxy", "-db", "-f", "/etc/haproxy/haproxy.cfg"]
