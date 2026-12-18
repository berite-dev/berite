# Berite's database: the official postgres:19.0-alpine3.25 plus Alpine's newest fixes. The 18 image needed pinned
# libcurl, brotli, zlib, krb5 and libxslt fixes; the 19.0 base already ships them. BusyBox at least 1.38.0-r13, the
# first 3.25 build with the ash and awk fixes (CVE-2026-38753/38754/38755). Go back to the plain image (digest pin in
# compose.yaml) once an upstream rebuild has the fixes: grype docker:postgres:19-alpine3.25.
# Build: docker compose build db   Gate: grype docker:berite-postgres:19.0-b2 --fail-on high
# Pins: base image by digest; packages by Alpine minimum version (apk verifies the signed index). Bump the -b<n> in
# compose.yaml on every rebuild. Stays root here like upstream: compose runs it as `user: postgres`.
FROM postgres:19.0-alpine3.25@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8
# Alpine: upgrade to the branch's newest fixes, then require the fixed versions (Alpine drops old versions, so an
# exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'busybox>=1.38.0-r13' 'ssl_client>=1.38.0-r13'
