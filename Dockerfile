# syntax=docker/dockerfile:1
# Build: docker build -t berite . | Roles: api, worker, all (see compose.yaml)

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
RUN go telemetry off
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY migrations/ migrations/
# x-release-please-start-version
ARG VERSION=0.5.11
# x-release-please-end
# Cache mounts are shared with every build on this builder: re-hash the modules in the step that compiles,
# and mount no build cache, since nothing checks what is in it.
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify && \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/berite ./cmd/berite

# App UI: Node exists only in this stage; the final image gets the static build output.
FROM node:26.15.0-alpine3.25@sha256:86e5f875d14818ce8131f24a3e8936c20694140045b8f03b645e60534852424e AS app
WORKDIR /src/web/app
COPY web/app/package.json web/app/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/app/ ./
RUN npm run build

# Public docs: Python exists only in this stage; the final image gets the static site.
FROM python:3.14.11-slim-trixie@sha256:4f5e968fa5626f4e8cd05b669f930d985d25643c98017d71e4a013f42c5debe0 AS docs
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /src
COPY docs/requirements.txt /tmp/
# wheels only: an sdist would run arbitrary setup code (and zensical's needs a Rust toolchain)
RUN --mount=type=cache,target=/root/.cache/pip pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt
COPY zensical.toml ./
COPY docs/ docs/
RUN zensical build

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/berite /berite
COPY web/landing/ /web/
COPY --from=app /src/web/landing/app/ /web/app/
COPY --from=docs /src/web/landing/docs/ /web/docs/
ENV BERITE_HTTP_ADDR=0.0.0.0:8080 BERITE_WEB_DIR=/web
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=60s --start-interval=2s --start-period=20s --timeout=5s --retries=3 CMD ["/berite", "healthcheck"]
ENTRYPOINT ["/berite"]
CMD ["api"]
