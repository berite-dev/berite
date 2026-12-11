# syntax=docker/dockerfile:1
# Build: docker build -t berite . | Roles: api, worker, all (see compose.yaml)

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly
RUN go telemetry off
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY migrations/ migrations/
# x-release-please-start-version
ARG VERSION=0.5.0
# x-release-please-end
# Cache mounts are shared with every build on this builder: re-hash the modules in the step that compiles,
# and mount no build cache, since nothing checks what is in it.
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify && \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/berite ./cmd/berite

# App UI: Node exists only in this stage; the final image gets the static build output.
FROM node:26.13.0-alpine@sha256:8996bb5821d62a8fd9bb27c1cb07462f3fdce6e47d640c6a881ead0b064ce216 AS app
WORKDIR /src/web/app
COPY web/app/package.json web/app/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/app/ ./
RUN npm run build

# Public docs: Python exists only in this stage; the final image gets the static site.
FROM python:3.14.10-slim@sha256:930e1abba7c4e8f96ed93e8012c35d174d7732752731bbd5e8e757d7ec6f3966 AS docs
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /src
COPY docs/requirements.txt /tmp/
# wheels only: an sdist would run arbitrary setup code (and zensical's needs a Rust toolchain)
RUN --mount=type=cache,target=/root/.cache/pip pip install --require-hashes --only-binary=:all: -r /tmp/requirements.txt
COPY zensical.toml ./
COPY docs/ docs/
RUN zensical build

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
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
