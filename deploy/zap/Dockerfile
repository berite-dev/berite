# syntax=docker/dockerfile:1
# Berite's ZAP image: upstream zaproxy:2.17.0 is Debian 12 + Firefox, Xvfb, webswing, awscli and two copies of
# most add-ons (3.75 GB; grype: 45 critical + 383 high, 372 of them Debian packages). Berite only runs
# zap-baseline.py (spider + passive rules, no browser), so this keeps upstream's /zap (same Apache-2.0 release and
# add-on set) minus webswing, superseded add-on copies and OAST, plus its Python API client, on Alpine
# with a headless JRE 17 and Python. Run time: as upstream (`sh -c '<wrapper in dast.go>'`), Java heap capped by the
# wrapper's -Xmx640m inside the sandbox's 1 GiB.
# Build: docker compose build zap (or: docker build -t berite-zap:2.17.0-b1 deploy/zap)
# Gate:  grype docker:berite-zap:2.17.0-b1 --fail-on high -c deploy/zap/grype.yaml (accepted add-on jars, sqlite CLI, busybox 1.38.0; with reasons)

FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:030d3df57735dacbb83464854758e674dd9ad01d79d12a129a8e58b1fd384238 AS upstream
USER root
# ZAP loads the newest copy of each add-on; the older copies are dead weight with their own CVEs.
# zap_common.py starts ZAP with `-host 0.0.0.0` and the API key off, and ZAP's callback server listens on 0.0.0.0 too:
# on the shared dast network the target (or any other container there) could drive ZAP's API or post callbacks.
# zap-baseline.py itself talks to ZAP on localhost, so bind both there.
RUN sed -i "s/'-host', '0.0.0.0'/'-host', '127.0.0.1', '-config', 'callback.localaddr=127.0.0.1'/" /zap/zap_common.py && \
    grep -q "'-host', '127.0.0.1'" /zap/zap_common.py && \
    rm -rf /zap/webswing /zap/zap-webswing.sh && cd /zap/plugin && \
    for n in $(ls *.zap | sed -E 's/-(alpha|beta|release)-[^-]+\.zap$//' | sort -u); do \
      ls "$n"-alpha-*.zap "$n"-beta-*.zap "$n"-release-*.zap 2>/dev/null | sort -V -t- -k3 | head -n -1 | xargs -r rm; \
    done && \
    # OAST (out-of-band callbacks for active scans, never run here) opens an HTTP listener on 0.0.0.0
    rm oast-*.zap && \
    mkdir /opt/zap-py && cd /usr/local/lib/python3.11/dist-packages && \
    cp -a zapv2 zaproxy-* requests requests-* urllib3 urllib3-* certifi certifi-* idna idna-* \
      charset_normalizer charset_normalizer-* six.py six-* /opt/zap-py/

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# shortcut: apk packages float within Alpine 3.25 (security fixes only); pin versions if a rebuild must be bit-identical.
# bash: zap.sh; python3 + yaml: zap-baseline.py. Its API client (zapv2) and requests stack are upstream's pure-Python
# copies (Alpine's py3-urllib3/certifi lag behind: grype high). zlib and openssl: minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache bash openjdk17-jre-headless python3 py3-yaml 'zlib>=1.4-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'
COPY --from=upstream /zap /zap
COPY --from=upstream /opt/zap-py /opt/zap-py
ENV PATH=/usr/lib/jvm/default-jvm/bin:/zap:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PYTHONPATH=/opt/zap-py PYTHONDONTWRITEBYTECODE=1 IS_CONTAINERIZED=true HOME=/home/zap LC_ALL=C.UTF-8 LANG=C.UTF-8
# The sandbox mounts tmpfs on /home/zap and /zap/wrk and runs as the vuln-DB owner; 65532 is only the default user.
RUN mkdir -p /home/zap /zap/wrk
WORKDIR /zap
USER 65532:65532
