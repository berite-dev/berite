# syntax=docker/dockerfile:1
# Berite's database: the official postgres:19.0-alpine3.24 plus Alpine's newest fixes. The 18 image needed pinned
# libcurl, brotli, zlib, krb5 and libxslt fixes; the 19.0 base already ships them. Alpine 3.24, not 3.25: 3.25's
# BusyBox 1.38.0 has High CVEs with no fix yet (ash, awk), while 3.24's 1.37.0-r32 has its fix. Go back to the plain
# image (digest pin in compose.yaml) once an upstream rebuild has the fixes: grype docker:postgres:19-alpine3.24.
# Build: docker compose build db   Gate: grype docker:berite-postgres:19.0-b1 --fail-on high
# Pins: base image by digest; packages by Alpine minimum version (apk verifies the signed index). Bump the -b<n> in
# compose.yaml on every rebuild. Stays root here like upstream: compose runs it as `user: postgres`.
FROM postgres:19.0-alpine3.24@sha256:49d9f0e13889c07cc04f112a627f3a8804eaf61a01048f646de94e54eca54a04
# Alpine: upgrade to the branch's newest fixes, then require the fixed versions (Alpine drops old versions, so an
# exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'busybox>=1.37.0-r32' 'ssl_client>=1.37.0-r32'
