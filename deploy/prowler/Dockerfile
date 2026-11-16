# syntax=docker/dockerfile:1
# Berite's Prowler image (D47): Python + Prowler and the SDKs its AWS, Azure and GCP providers need (requirements.in
# lists what is left out). Upstream prowlercloud/prowler:5.47.0 (Debian + PowerShell + Trivy + zizmor + the dev deps
# in its venv) is 4.5 GB; this one is Alpine, no compiler.
# Build: docker compose build prowler (or: docker build -t berite-prowler:5.47.0-b2 deploy/prowler)
# Gate:  grype -c deploy/prowler/grype.yaml docker:berite-prowler:5.47.0-b2 --fail-on high (ignores: 4 sqlite-libs CVEs, no Alpine fix)
# Pins: base image by digest; apk packages by version; Prowler (prowler.txt), its deps (requirements.txt), the two C
#   sdists (native.txt) and the build tools (build.txt) by version and sha256. Regenerate: the command in
#   requirements.in; `uv pip compile prowler.in --no-deps --generate-hashes` and
#   `uv pip compile build.in -c constraints.txt --generate-hashes --only-binary :all:` (same --python-version/-platform).
# The worker runs it as the vuln-DB uid on a read-only root with HOME=/tmp and the report dir bound at /out.

FROM python:3.12.16-alpine3.24@sha256:e6dae589c1c05976188fd3bd019afd091445fc533ed2ea29001beddc7368a9c8 AS base
# Alpine fixes the base digest lacks: zlib CVE-2026-4738 (critical), krb5-libs (9 high). Drop with the next base bump.
RUN apk add --no-cache zlib=1.4-r0 krb5-libs=1.22.3-r0

# lz4 + zstd: C, no musllinux cp312 wheel, imported by the Alibaba SLS SDK that prowler/__main__.py loads. Compiled
# here from their hash-checked sdists with the hash-pinned build tools and no build isolation (nothing unpinned).
FROM base AS native
RUN apk add --no-cache gcc=15.2.0-r5 musl-dev=1.2.6-r3
COPY build.txt native.txt /tmp/
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/build.txt && \
    pip wheel --no-cache-dir --disable-pip-version-check --require-hashes --no-deps --no-build-isolation \
      --no-binary :all: -r /tmp/native.txt -w /wheels

FROM base
COPY build.txt requirements.txt prowler.txt /tmp/
COPY --from=native /wheels /tmp/wheels
# Every other compiled dep is a musllinux wheel (--only-binary :all:). SDIST_ONLY are pure Python and exist only as
# sdists: they build with build.txt's setuptools, no isolation. prowler itself --no-deps (its own pins would pull every
# provider's SDK). Then the build tools and pip remove themselves.
ARG SDIST_ONLY=shodan,alibabacloud-credentials-api,alibabacloud-darabonba-array,alibabacloud-darabonba-encode-util,alibabacloud-darabonba-map,alibabacloud-darabonba-signature-util,alibabacloud-darabonba-string,alibabacloud-darabonba-time,alibabacloud-endpoint-util,alibabacloud-gateway-oss,alibabacloud-gateway-oss-util,alibabacloud-gateway-spi,alibabacloud-oss-util,alibabacloud-tea,alibabacloud-tea-xml
RUN set -e; export PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore PIP_DISABLE_PIP_VERSION_CHECK=1; \
    pip install --require-hashes --no-deps --only-binary :all: -r /tmp/build.txt; \
    pip install --no-deps --no-index /tmp/wheels/*.whl; \
    pip install --require-hashes --no-deps --no-build-isolation --only-binary :all: --no-binary "$SDIST_ONLY" \
      -r /tmp/requirements.txt -r /tmp/prowler.txt; \
    pip uninstall -y setuptools setuptools-scm vcs-versioning wheel pkgconfig pip; \
    rm -r /tmp/*.txt /tmp/wheels /usr/local/lib/python3.12/ensurepip
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /
USER 65534:65534
ENTRYPOINT ["prowler"]
