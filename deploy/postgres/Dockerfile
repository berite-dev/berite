# syntax=docker/dockerfile:1
# Berite's database: the official postgres:18.7-alpine plus Alpine's fixes for the two libraries it ships with
# known Critical/High CVEs, libcurl 8.22.0 and brotli-libs 1.2.0 (8 critical + 17 high in grype). Only
# libpq-oauth-18.so loads libcurl, and nothing in Berite uses OAuth, but the release gate counts them. 2026-11-15: also
# zlib 1.4 (CVE-2026-4738, critical), krb5-libs 1.22.3 and libxslt 1.1.43-r4 (high), same reason. Go back to the
# plain image (digest pin in compose.yaml) once an upstream rebuild has them: grype docker:postgres:18-alpine.
# Build: docker compose build db   Gate: grype docker:berite-postgres:18.7-b1 --fail-on high
# Pins: base image by digest; the two packages by Alpine version (apk verifies the signed index). Bump the -b<n> in
# compose.yaml on every rebuild. Stays root here like upstream: compose runs it as `user: postgres`.
FROM postgres:18.7-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'libcurl>=8.23.0-r0' 'brotli-libs>=1.2.1-r0' 'zlib>=1.4-r0' 'krb5-libs>=1.22.3-r0' 'libxslt>=1.1.43-r4'
