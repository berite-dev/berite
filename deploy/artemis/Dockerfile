# syntax=docker/dockerfile:1
# Berite's Artemis image: CERT Polska's Artemis 4.0.0 (BSD-3-Clause), which upstream runs as 54 root containers, cut
# down to one non-root sandbox per scan run: the six modules Berite runs, Valkey and PostgreSQL for run.py to start on
# loopback, and katana for the injection checks' crawl.
# Build: COMPOSE_PROFILES=artemis docker compose build artemis (or: docker build -t berite-artemis:4.0.0-b1 deploy/artemis)
# Gate:  grype -c deploy/artemis/grype.yaml docker:berite-artemis:4.0.0-b1 --fail-on high
# Pins: base images by digest; apk packages by version; Artemis by sha256; its Python packages (requirements.txt) and
#   the build tools for its two sdist-only ones (build.txt) by version and sha256, regenerated as requirements.in and
#   build.in say; katana by version, verified by the go command against go.sum / sum.golang.org.

FROM golang:1.27.4@sha256:5e8afd493a7124a8586e134d9b532731161d4b9becf9dee5a5956b107426f93d AS katana
# Artemis 4.0.0 pins katana v1.7.0 (MIT) in its docker/go.mod.
ARG KATANA_VERSION=v1.7.0
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN go telemetry off
# No cache mounts: every build on the builder shares an id-less cache, so another project could plant code in it.
RUN \
    dir=$(go mod download -json github.com/projectdiscovery/katana@${KATANA_VERSION} | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p') && \
    cp -r "$dir" /src && chmod -R u+w /src && cd /src && \
    # the lowest fixed versions grype names, as deploy/nuclei; x/net 0.62 also pulls a fixed x/text
    go get github.com/andybalholm/brotli@v1.2.7 github.com/klauspost/compress@v1.20.2 golang.org/x/net@v0.62.0 \
      github.com/jackc/pgx/v5@v5.9.0 && \
    go build -trimpath -o /out/katana -ldflags="-s -w" ./cmd/katana

FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e
# coreutils: Artemis captures each task's output with `stdbuf -o0 tee` (busybox has no stdbuf). Alpine fixes the base
# digest lacks: zlib CVE-2026-4738 (critical), OpenSSL 3.5.9-r1 (4 high). Drop them with the next base bump.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'valkey>=9.0.8-r0' 'postgresql18>=18.7-r0' 'postgresql18-client>=18.7-r0' 'coreutils>=9.11-r0' \
      'zlib>=1.4-r0' 'libssl3>=3.5.9-r1' 'libcrypto3>=3.5.9-r1'
COPY build.txt requirements.txt /tmp/
# timeout-decorator and uro exist only as sdists: they build with build.txt's tools and no isolation, so nothing
# unpinned is downloaded.
RUN set -e; export PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1; \
    pip install --require-hashes --no-deps --only-binary :all: -r /tmp/build.txt; \
    pip install --require-hashes --no-deps --no-build-isolation --only-binary :all: --no-binary timeout-decorator,uro \
      -r /tmp/requirements.txt; \
    pip uninstall -y setuptools pip; \
    rm -r /tmp/*.txt /usr/local/lib/python3.13/ensurepip
ADD --checksum=sha256:273fb9a249975c4045bb73aa2a1cc0e8cd87a2a74d26e539662e8be02ae1a835 \
    https://codeload.github.com/CERT-Polska/Artemis/tar.gz/refs/tags/v4.0.0 /tmp/artemis.tar.gz
COPY offtarget.py nosvn.py /tmp/
# Five patches, each checked, so a changed upstream line fails the build:
#  - is_cdn_ip: it downloads CDN address lists; a target on Berite's DAST network is never behind a CDN.
#  - katana, the injection checks' crawler: no update check, and through run.py's proxy like everything else.
#  - the blocklist check asserts a host is a domain or an IP, so a container name crashes it; Berite sets no blocklist.
#  - off-target requests: offtarget.py.
#  - the VCS reporter never opens the target's .svn/wc.db with SQLite: nosvn.py.
RUN set -e; mkdir /opt/artemis; \
    tar -xzf /tmp/artemis.tar.gz -C /opt/artemis --strip-components=1 \
      Artemis-4.0.0/artemis Artemis-4.0.0/alembic.ini Artemis-4.0.0/migrations Artemis-4.0.0/LICENSE; \
    cd /opt/artemis/artemis; \
    printf '\n\ndef is_cdn_ip(ip: str) -> bool:  # Berite\n    return False\n' >> cdn_ip_ranges.py; \
    grep -q '^def is_cdn_ip(ip: str) -> bool:  # Berite$' cdn_ip_ranges.py; \
    sed -i 's|^        "-silent",$|        "-silent", "-duc", "-proxy", "http://127.0.0.1:9009",|' crawling.py; \
    grep -q '"-silent", "-duc", "-proxy", "http://127.0.0.1:9009",' crawling.py; \
    sed -i 's|^            assert False, f"expected {host} to be either domain or an IP address"$|            return False  # Berite: a container name; no blocklist is set|' module_base.py; \
    grep -q 'return False  # Berite: a container name; no blocklist is set' module_base.py; \
    cat /tmp/offtarget.py >> http_requests.py; \
    grep -q '^_berite_request = request$' http_requests.py; \
    grep -q '^    def _create_reports_svn(' reporting/modules/vcs/reporter.py; \
    cat /tmp/nosvn.py >> reporting/modules/vcs/reporter.py; \
    rm /tmp/artemis.tar.gz /tmp/offtarget.py /tmp/nosvn.py; \
    python3 -m compileall -q /opt/artemis
COPY --from=katana /out/katana /usr/local/bin/katana
COPY karton.ini /etc/karton/karton.ini
COPY run.py /opt/berite/run.py
# PostgreSQL's initdb needs the uid in /etc/passwd, so the worker runs this image as 65532 (artemisUser in dast.go).
RUN adduser -D -H -u 65532 -h /tmp artemis
ENV PYTHONPATH=/opt/artemis PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /opt/artemis
USER 65532:65532
ENTRYPOINT ["python3", "/opt/berite/run.py"]
