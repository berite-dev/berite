# Berite's Bandit image: Python + Bandit and its six dependencies, nothing else. Bandit parses with the running
# Python's `ast`, so newer syntax needs a newer Python: keep the base on the newest Python release.
# Build: docker compose build bandit (or: docker build -t berite-bandit:1.9.4-b2 deploy/bandit)
# Gate:  grype docker:berite-bandit:1.9.4-b2 --fail-on high
# Pins: base image by digest; Bandit + deps by version and sha256 (requirements.txt, from
#   `uv pip compile bandit.in --generate-hashes --python-version 3.14`; regenerate on a bump).

FROM python:3.14.11-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
# zlib and OpenSSL: minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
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
