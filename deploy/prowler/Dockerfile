# syntax=docker/dockerfile:1
# Berite's Prowler image: Python + Prowler and the SDKs its AWS, Azure, GCP and OCI providers need (requirements.in
# lists what is left out). Upstream prowlercloud/prowler:5.50.0 (Debian + PowerShell + Trivy + zizmor + the dev deps
# in its venv) is 4.5 GB; this one is Alpine, no compiler.
# Build: docker compose build prowler (or: docker build -t berite-prowler:5.50.0-b1 deploy/prowler)
# Gate:  grype -c deploy/prowler/grype.yaml docker:berite-prowler:5.50.0-b1 --fail-on high (ignores: 4 sqlite-libs + 5 openssl CVEs, no Alpine fix)
# Pins: base image by digest; apk packages by version; Prowler (prowler.txt), its deps (requirements.txt), the two C
#   sdists (native.txt) and the build tools (build.txt) by version and sha256. Regenerate: the command in
#   requirements.in; `uv pip compile prowler.in --no-deps --generate-hashes` and
#   `uv pip compile build.in -c constraints.txt --generate-hashes --only-binary :all:` (same --python-version/-platform).
# The worker runs it as the vuln-DB uid on a read-only root with HOME=/tmp and the report dir bound at /out.

FROM python:3.12.16-alpine3.24@sha256:e6dae589c1c05976188fd3bd019afd091445fc533ed2ea29001beddc7368a9c8 AS base
# Alpine fixes the base digest lacks: zlib CVE-2026-4738 (critical), krb5-libs (9 high), openssl 3.5.9-r1 (4 CVEs).
# Drop with the next base bump.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0' 'krb5-libs>=1.22.3-r0' 'libssl3>=3.5.9-r1' 'libcrypto3>=3.5.9-r1'

# lz4 + zstd: C, no musllinux cp312 wheel, imported by the Alibaba SLS SDK that prowler/__main__.py loads. Compiled
# here from their hash-checked sdists with the hash-pinned build tools and no build isolation (nothing unpinned).
FROM base AS native
RUN apk add --no-cache 'gcc>=15.2.0-r5' 'musl-dev>=1.2.6-r3'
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
# Emulator endpoints: the worker sets BERITE_{AZURE,GCP,OCI}_ENDPOINT_URL only with an override
# (tests: Floci); unset, every line below does what upstream does. Why each patch:
# 1. Prowler hard-codes Azure's ARM, Graph and Logs hosts per cloud (regions.py): the override replaces all three.
# 2. MSAL asks login.microsoftonline.com about any login host it doesn't know (instance discovery) before a token.
# 3. Every GCP client comes from a discovery doc with a *.googleapis.com root and no client_options from Prowler.
# 4. The oci SDK has no URL override (per-service hosts) and Prowler also uses endpoints from API answers (KMS vault,
#    identity domain): every client gets the override.
RUN set -e; cd /usr/local/lib/python3.12/site-packages; \
    sed -i 's|^\(AZURE_GENERIC_[A-Z_]*\) = \("https://[^"]*"\)$|\1 = __import__("os").environ.get("BERITE_AZURE_ENDPOINT_URL", \2)  # Berite|' \
      prowler/providers/azure/lib/regions/regions.py; \
    [ "$(grep -c '^AZURE_GENERIC_[A-Z_]* = __import__("os").environ.get("BERITE_AZURE_ENDPOINT_URL", "https://[a-z.]*")  # Berite$' \
      prowler/providers/azure/lib/regions/regions.py)" = 3 ]; \
    sed -i 's|^\( *\)# set Authority of a Microsoft Entra endpoint$|\1disable_instance_discovery=bool(os.environ.get("BERITE_AZURE_ENDPOINT_URL")),  # Berite|' \
      prowler/providers/azure/azure_provider.py; \
    grep -q '^ *disable_instance_discovery=bool(os.environ.get("BERITE_AZURE_ENDPOINT_URL")),  # Berite$' prowler/providers/azure/azure_provider.py; \
    sed -i 's|^    base = urllib.parse.urljoin(service\["rootUrl"\], service\["servicePath"\])$|    base = urllib.parse.urljoin(os.environ.get("BERITE_GCP_ENDPOINT_URL", service["rootUrl"]), service["servicePath"])  # Berite|' \
      googleapiclient/discovery.py; \
    grep -q '^    base = urllib.parse.urljoin(os.environ.get("BERITE_GCP_ENDPOINT_URL", service\["rootUrl"\]), service\["servicePath"\])  # Berite$' \
      googleapiclient/discovery.py; \
    sed -i 's|^    def endpoint(self, endpoint):$|&\n        endpoint = os.environ.get("BERITE_OCI_ENDPOINT_URL") or endpoint  # Berite|' oci/base_client.py; \
    [ "$(grep -c '^        endpoint = os.environ.get("BERITE_OCI_ENDPOINT_URL") or endpoint  # Berite$' oci/base_client.py)" = 1 ]; \
    python3 -m compileall -q prowler/providers/azure/lib/regions/regions.py prowler/providers/azure/azure_provider.py googleapiclient/discovery.py \
      oci/base_client.py
# Errors Prowler's OCI services swallow, logged at ERROR so the worker sees a coverage gap and keeps findings open:
# 5. an NSG whose rules can't be read would pass with no rules.
# 6. any Cloud Guard config error reads as "disabled" (a FAIL), logged only at INFO.
RUN set -e; cd /usr/local/lib/python3.12/site-packages/prowler/providers/oraclecloud/services; \
    sed -i '/^                    except Exception:$/{N;s|^\(                    \)except Exception:\n\(                        \)nsg_rules = \[\]$|\1except Exception as error:  # Berite\n\2logger.error(f"{region_key} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}")\n\2nsg_rules = []|}' \
      network/network_service.py; \
    [ "$(grep -c '^                    except Exception as error:  # Berite$' network/network_service.py)" = 1 ]; \
    grep -q '^                        logger.error(f"{region_key} -- {error.__class__.__name__}\[{error.__traceback__.tb_lineno}\]: {error}")$' network/network_service.py; \
    sed -i 's|^\( *\)logger.info(f"CloudGuard - Cloud Guard not configured: {error}")$|\1logger.error(f"CloudGuard - Cloud Guard not configured: {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}")  # Berite|' \
      cloudguard/cloudguard_service.py; \
    [ "$(grep -c 'logger.error(f"CloudGuard - Cloud Guard not configured: .*  # Berite$' cloudguard/cloudguard_service.py)" = 1 ]; \
    python3 -m compileall -q network/network_service.py cloudguard/cloudguard_service.py
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /
USER 65534:65534
ENTRYPOINT ["prowler"]
