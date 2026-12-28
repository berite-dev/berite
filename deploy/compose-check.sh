#!/bin/sh
# Installs Berite with Compose from published images only (nothing may build), with every image an install can use, and
# checks that it answers and that each scanner started once. CI job "Build images"; needs Docker, port 8080 and no other
# Berite on the machine: it removes its containers and volumes at the end.
# Usage: sh deploy/compose-check.sh ghcr.io/berite-dev/
set -eu

cd "$(dirname "$0")/.."
work=$(mktemp -d)
mkdir "$work/code" "$work/vulndb" "$work/blobs"
chmod 750 "$work/vulndb" "$work/blobs"
# .env.example first, so its own values are tested too; the last line of a name counts
cat .env.example - >"$work/.env" <<EOF
BERITE_REGISTRY=${1:?usage: sh deploy/compose-check.sh <registry>/}
BERITE_API_TOKEN=$(openssl rand -hex 32)
BERITE_FINGERPRINT_KEY=$(openssl rand -hex 32)
BERITE_SCAN_ROOT=$work/code
BERITE_VULNDB_DIR=$work/vulndb
BERITE_BLOB_DIR=$work/blobs
SCAN_UID=$(id -u)
SCAN_GID=$(id -g)
DOCKER_GID=$(stat -c %g /var/run/docker.sock)
COMPOSE_PROFILES=git,cloud,artemis,registry
EOF
dc() { docker compose --env-file "$work/.env" "$@"; }
trap 'dc down -v >/dev/null 2>&1; rm -r "$work"' EXIT

# docker-guard refuses an image it doesn't know by that exact name, so no service may name a scanner image differently
if dc --profile update config | grep -oE 'BERITE_[A-Z]+_IMAGE: .*' | sort -u | cut -d: -f1 | uniq -d | grep .; then
	echo "compose-check: the services above get different values for these images" >&2
	exit 1
fi

dc pull -q
dc up -d --wait --no-build || { dc ps -a; dc logs --tail 20; exit 1; }
curl -fsS http://127.0.0.1:8080/readyz
echo
# docker inspect, not `dc ps --format`: Compose 2.20 can't parse a template there
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.ExitCode}}' $(dc ps -aq) >"$work/ps"
sort "$work/ps"
if grep -vE ' (running|exited) 0$' "$work/ps"; then echo "compose-check: the containers above failed" >&2; exit 1; fi
docker image inspect --format '{{.Architecture}}' $(dc config --images | sort -u) | sort | uniq -c
