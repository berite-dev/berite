#!/bin/sh
# Installs Berite with Compose from published images only (nothing may build), with every image an install can use, and
# checks that it answers, that each scanner started once and that the sandboxes' proxies follow their lists. CI job "Build
# images"; needs Docker, jq, port 8080 and no other Berite on the machine: it removes its containers and volumes at the end.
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
BERITE_CONNECTION_KEY=$(openssl rand -hex 32)
COMPOSE_PROFILES=git,cloud,artemis,registry
EOF
dc() { docker compose --env-file "$work/.env" "$@"; }
trap 'dc down -v >/dev/null 2>&1; rm -r "$work"' EXIT

# docker-guard refuses an image it doesn't know by that exact name, so no service may name a scanner image differently
if dc --profile update config | grep -oE 'BERITE_[A-Z]+_IMAGE: .*' | sort -u | cut -d: -f1 | uniq -d | grep .; then
	echo "compose-check: the services above get different values for these images" >&2
	exit 1
fi

# a proxy's list (in) and its answer (out): only the worker and that proxy mount them, and neither can write the other's
dc --profile '*' config --format json >"$work/config.json"
# the key that opens the saved logins: whoever gets into the api must not find it there
key=$(jq -r '.services | to_entries[] | select(.value | tostring | contains("BERITE_CONNECTION_KEY")) | .key' "$work/config.json")
[ "$key" = worker ] || { echo "compose-check: only the worker may get BERITE_CONNECTION_KEY, not: $key" >&2; exit 1; }
# a Git server saved in the browser works without a change in .env, so these are always on
for s in git git-proxy git-api-proxy; do
	jq -e --arg s $s '.services[$s] | has("profiles") | not' "$work/config.json" >/dev/null || { echo "compose-check: $s needs a profile" >&2; exit 1; }
done
jq -r '.services | to_entries[] | .key as $s | .value.volumes[]? | select(.source // "" | test("-proxy-(in|out)$")) |
	"\(.source) \($s) \(if .read_only then "ro" else "rw" end)"' "$work/config.json" | sort >"$work/lists"
for p in git-proxy git-api-proxy cloud-proxy fetch-proxy; do
	printf '%s\n' "$p-in $p ro" "$p-in worker rw" "$p-out $p rw" "$p-out worker ro"
done | sort | diff - "$work/lists" || { echo "compose-check: < is who may mount the proxies' lists, > is who does" >&2; exit 1; }

dc pull -q
dc up -d --wait --no-build || { dc ps -a; dc logs --tail 20; exit 1; }
curl -fsS http://127.0.0.1:8080/readyz
echo
# docker inspect, not `dc ps --format`: Compose 2.20 can't parse a template there
docker inspect --format '{{.Name}} {{.State.Status}} {{.State.ExitCode}}' $(dc ps -aq) >"$work/ps"
sort "$work/ps"
if grep -vE ' (running|exited) 0$' "$work/ps"; then echo "compose-check: the containers above failed" >&2; exit 1; fi

# The worker's part, as its user in its volumes: a list, the proxy's answer, an empty list
image=$(jq -r '.services["git-proxy"].image' "$work/config.json")
for p in git-proxy git-api-proxy cloud-proxy fetch-proxy; do
	in=$(jq -r --arg v "$p-in" '.volumes[$v].name' "$work/config.json") out=$(jq -r --arg v "$p-out" '.volumes[$v].name' "$work/config.json")
	docker run --rm --network none --user "$(id -u):$(id -g)" -v "$in:/in" -v "$out:/out:ro" --entrypoint sh "$image" -euc '
		echo "1 $(($(date +%s) + 60))" >/in/new && echo "host registry.example.test:443" >>/in/new && mv /in/new /in/list
		i=0
		until [ "$(cat /out/taken 2>/dev/null)" = "1 ok" ]; do i=$((i + 1)); [ $i -le 10 ]; sleep 1; done
		echo "2 0" >/in/new && mv /in/new /in/list' ||
		{ echo "compose-check: $p did not take its list" >&2; dc logs --tail 20 "$p" >&2; exit 1; }
	if dc exec -T "$p" sh -c 'echo >/run/proxy/in/list' 2>/dev/null; then echo "compose-check: $p can change its own list" >&2; exit 1; fi
	echo "$p follows its list"
done
docker image inspect --format '{{.Architecture}}' $(dc config --images | sort -u) | sort | uniq -c
