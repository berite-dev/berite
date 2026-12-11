# syntax=docker/dockerfile:1
# Berite's Nuclei image: upstream projectdiscovery/nuclei:v3.11.1 is Alpine + Chromium for headless templates we
# never run (1.3 GB; grype: 246 critical + 885 high, 1,101 of them OS packages, the rest Go 1.26.5 stdlib and old
# x/net, x/crypto, kin-openapi, go-git, grpc). This is the same MIT release built from its own module (so its go.mod
# replaces apply) with our Go toolchain and the lowest fixed versions grype names, on distroless static.
# Build: docker compose build nuclei (or: docker build -t berite-nuclei:3.11.1-b1 deploy/nuclei)
# Gate:  grype docker:berite-nuclei:3.11.1-b1 --fail-on high
# Pins: base images by digest; Nuclei + its deps by version, verified by the go command against go.sum / sum.golang.org.

FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
ARG NUCLEI_VERSION=v3.11.1
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    dir=$(go mod download -json github.com/projectdiscovery/nuclei/v3@${NUCLEI_VERSION} | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p') && \
    cp -r "$dir" /src && chmod -R u+w /src && cd /src && \
    # x/net 0.62 pulls a fixed x/crypto; brotli 1.2.7 + compress 1.20.2: decoder DoS (GO-2026-6888, GO-2026-6865)
    go get golang.org/x/net@v0.62.0 github.com/getkin/kin-openapi@v0.149.0 \
      github.com/go-git/go-git/v5@v5.19.2 google.golang.org/grpc@v1.83.2 github.com/go-jose/go-jose/v4@v4.1.6 \
      github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 && \
    go build -trimpath -o /out/nuclei -ldflags="-s -w" ./cmd/nuclei

# Berite runs Nuclei offline on dbupdate's templates (-duc -ni): no shell or browser needed; CA certs come with the base.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/nuclei /nuclei
# Loading ~10,000 templates is most of its memory: anon peak 826 MiB on Juice Shop vs the sandbox's 1 GiB. A soft
# limit makes the GC work harder first (measured: 730 MiB, same results and run time).
ENV GOMEMLIMIT=768MiB
# as Trivy/Grant: the sandbox uid can't read distroless' 0700 /home/nonroot
WORKDIR /
USER 65532:65532
ENTRYPOINT ["/nuclei"]
