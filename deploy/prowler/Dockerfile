# Berite's Prowler image: Python + Prowler and the SDKs its AWS, Azure, GCP and OCI providers need (requirements.in
# lists what is left out). Upstream prowlercloud/prowler:5.55.0 (Debian + PowerShell + Trivy + zizmor + the dev deps
# in its venv) is 4.5 GB; this one is Alpine, no compiler.
# Build: docker compose build prowler (or: docker build -t berite-prowler:5.55.0-b1 deploy/prowler)
# Gate:  grype docker:berite-prowler:5.55.0-b1 --fail-on high
# Pins: base image by digest; apk packages by version; Prowler (prowler.txt), its deps (requirements.txt), the two C
#   sdists (native.txt) and the build tools (build.txt) by version and sha256. Regenerate: the command in
#   requirements.in; `uv pip compile prowler.in --no-deps --generate-hashes` and
#   `uv pip compile build.in -c constraints.txt --generate-hashes --only-binary :all:` (same --python-version/-platform).
# The worker runs it as the vuln-DB uid on a read-only root with HOME=/tmp and the report dir bound at /out.

# berite-exec, the entrypoint's first word: on Kubernetes it sends stdout and stderr to files (a copy of
# cmd/berite-exec/main.go, kept equal by its test). Standard library only, so the build needs no download.
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS berite-exec
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY <<'EOF' /src/main.go
// Command berite-exec is the first word of every scanner image's ENTRYPOINT: it runs its arguments in its own place
// (execve, so the tool keeps its PID, exit code and OOM kill). With BERITE_STDOUT and BERITE_STDERR set, as in a
// Kubernetes sandbox, it first points fd 1 and 2 at those new files, so the worker gets stdout whole and apart from
// stderr (pod logs merge both and rotate). Without them it changes nothing, as on Docker.
// Each deploy/*/Dockerfile embeds this file; TestDockerfiles keeps the copies equal.
package main

import (
	"os"
	"os/exec"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		os.Stderr.WriteString("usage: berite-exec <command> [args...]\n")
		os.Exit(127)
	}
	for fd, key := range []string{1: "BERITE_STDOUT", 2: "BERITE_STDERR"} {
		p := os.Getenv(key)
		if p == "" {
			continue
		}
		// New files only, never through a link: the out dir is shared with the worker. 0644 so it can read them.
		f, err := syscall.Open(p, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o644)
		if err == nil {
			if err = syscall.Fchmod(f, 0o644); err == nil { // whatever the umask
				err = syscall.Dup3(f, fd, 0) // the copy has no O_CLOEXEC: the tool inherits it
			}
			syscall.Close(f)
		}
		if err != nil {
			os.Stderr.WriteString("berite-exec: " + key + ": " + err.Error() + "\n")
			os.Exit(127)
		}
		os.Unsetenv(key)
	}
	path, err := exec.LookPath(os.Args[1])
	if err == nil {
		err = syscall.Exec(path, os.Args[1:], os.Environ())
	}
	os.Stderr.WriteString("berite-exec: " + os.Args[1] + ": " + err.Error() + "\n")
	os.Exit(127)
}
EOF
RUN go telemetry off && go build -trimpath -ldflags="-s -w" -o /berite-exec /src/main.go

FROM python:3.12.16-alpine3.25@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS base
# zlib, krb5-libs and OpenSSL: minimums at the gated versions.
# Alpine: upgrade to the branch's newest fixes, then add packages at a minimum version (Alpine drops old versions,
# so an exact pin breaks a fresh build).
RUN apk upgrade --no-cache && apk add --no-cache 'zlib>=1.4-r0' 'krb5-libs>=1.22.3-r0' 'libssl3>=3.5.10-r0' 'libcrypto3>=3.5.10-r0'

# lz4 + zstd: C, no musllinux cp312 wheel, imported by the Alibaba SLS SDK that prowler/__main__.py loads. Compiled
# here from their hash-checked sdists with the hash-pinned build tools and no build isolation (nothing unpinned).
FROM base AS native
RUN apk add --no-cache 'gcc>=15.2.0-r9' 'musl-dev>=1.2.6-r7'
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
COPY --from=berite-exec /berite-exec /berite-exec
USER 65534:65534
ENTRYPOINT ["/berite-exec", "prowler"]
