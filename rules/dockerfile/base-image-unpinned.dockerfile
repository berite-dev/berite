# ok: berite.dockerfile.base-image-unpinned
FROM golang:1.27 AS build
RUN go build -o /app .

# ok: berite.dockerfile.base-image-unpinned
FROM --platform=$BUILDPLATFORM node:26-alpine AS web
RUN npm ci

# ruleid: berite.dockerfile.base-image-unpinned
FROM ubuntu AS tools
RUN apt-get update

# ruleid: berite.dockerfile.base-image-unpinned
FROM registry.example.test:5000/team/base:latest AS other

# ruleid: berite.dockerfile.base-image-unpinned
FROM registry.example.test:5000/team/base

# ok: berite.dockerfile.base-image-unpinned
FROM build

# ok: berite.dockerfile.base-image-unpinned
FROM alpine@sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d

# ok: berite.dockerfile.base-image-unpinned
FROM scratch

# ok: berite.dockerfile.base-image-unpinned
FROM ${BASE_IMAGE}
COPY --from=build /app /app
