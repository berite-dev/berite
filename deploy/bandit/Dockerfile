# syntax=docker/dockerfile:1
# Berite's Bandit image: Python + Bandit and its six dependencies, nothing else. Bandit parses with the running
# Python's `ast`, so newer syntax needs a newer Python: keep the base on the newest Python release.
# Build: docker compose build bandit (or: docker build -t berite-bandit:1.9.4 deploy/bandit)
# Gate:  grype docker:berite-bandit:1.9.4 --fail-on high -c deploy/bandit/grype.yaml (sqlite-libs, OpenSSL: no Alpine fix; python FIPS)
# Pins: base image by digest; Bandit + deps by version and sha256 (requirements.txt, from
#   `uv pip compile bandit.in --generate-hashes --python-version 3.14`; regenerate on a bump).

FROM python:3.14.10-alpine@sha256:bc62fbcb684904b1bb81a6240041bb60e9c1ee19ddeaf17a6b4297e1cc9c95d2
# Alpine fixes the base digest lacks: zlib CVE-2026-4738 (critical), openssl 3.5.9-r1 (4 CVEs). Drop with the next base bump.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0' 'libssl3>=3.5.9-r1' 'libcrypto3>=3.5.9-r1'
COPY requirements.txt /tmp/requirements.txt
# wheels only (PyYAML ships musllinux wheels): no compiler, no build step; then pip removes itself
RUN pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/requirements.txt && \
    pip uninstall -y --root-user-action=ignore pip && \
    rm /tmp/requirements.txt && rm -r /usr/local/lib/python3.14/ensurepip
# the worker passes these too; set here so a manual run behaves the same
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
# as the other scanners: never a home-dir cwd the sandbox uid can't read
WORKDIR /
USER 65534:65534
ENTRYPOINT ["bandit"]
