#!/bin/sh
# Builds Berite's images (the repo's Dockerfile and every deploy/*/Dockerfile), pushes them to your registry and
# writes the digests of those the chart uses into a values file it reads. Each release runs it for ghcr.io/berite-dev
# (.github/workflows/images.yml); use it yourself for your own registry.
#
#   REGISTRY=registry.example.com/berite sh deploy/helm/push-images.sh [values-file]
#   helm install berite deploy/helm/berite -n berite -f <values-file> ...
#
# One image for several CPUs: run it on a machine of each with TAG_ARCH=<name>, which adds -<name> to every tag, then
# once anywhere with MERGE_ARCHES="<name> <name>", which builds nothing and joins those tags under the plain one.
#
# Tags come from compose.yaml (berite-<dir>:<tag>) and the Dockerfile's VERSION, so a rebuilt image gets the same
# tag as on compose; the chart only uses the digest. Needs: docker (with buildx) logged in to $REGISTRY.
# Prints every image it pushed as name@digest on stdout, also those the chart doesn't use.
set -eu

: "${REGISTRY:?set REGISTRY to where your cluster pulls from, e.g. registry.example.com/berite}"
root=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-berite-images.yaml}
# the script cds to the repo root: a relative path is the caller's
case $out in /*) ;; *) out=$PWD/$out ;; esac
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

# push <values key> <image name> <tag> <docker build args...>: builds, pushes, appends the digest to $tmp
push() {
	key=$1 name=$2 tag=$3${TAG_ARCH:+-$TAG_ARCH}
	shift 3
	ref=$REGISTRY/$name
	echo "== $ref:$tag" >&2
	if [ -n "${MERGE_ARCHES:-}" ]; then
		set --
		for arch in $MERGE_ARCHES; do set -- "$@" "$ref:$tag-$arch"; done
		docker buildx imagetools create -t "$ref:$tag" "$@" >/dev/null
		digest=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$ref:$tag")
		write
		return
	fi
	# the source label links each ghcr.io package to the repository
	docker build -q --label org.opencontainers.image.source=https://github.com/berite-dev/berite -t "$ref:$tag" "$@" >/dev/null
	# ghcr.io can answer 404 to the check Docker sends right after a layer upload, and Docker never retries that one
	# ("unknown blob"); a second push skips the layers the registry already has and checks that one again
	n=1
	until docker push -q "$ref:$tag" >/dev/null; do
		[ "$n" -lt 3 ] || exit 1
		echo "push-images: push $n of 3 for $ref:$tag failed, retrying in $((n * 15))s" >&2
		sleep $((n * 15))
		n=$((n + 1))
	done
	digest=$(docker inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref:$tag" | sed -n "s|^$ref@||p" | head -n 1)
	write
}

# write: prints push's $ref and $digest, and appends them to $tmp under $key
write() {
	case $digest in
	sha256:????????????????????????????????????????????????????????????????) ;;
	*) echo "push-images: no digest for $ref:$tag after the push" >&2 && exit 1 ;;
	esac
	echo "$ref@$digest"
	# docker-proxy only exists for the Docker socket, which Berite on Kubernetes doesn't have: Compose pulls it by tag
	[ "$key" = dockerProxy ] && return
	printf '  %s:\n    repository: %s\n    digest: %s\n' "$key" "$ref" "$digest" >>"$tmp"
}

cd "$root"
version=$(sed -n 's/^ARG VERSION=//p' Dockerfile)
push berite berite "$version" .
for f in deploy/*/Dockerfile; do
	d=${f#deploy/}
	d=${d%/Dockerfile}
	tag=$(grep -oE "berite-$d:[A-Za-z0-9._-]+" compose.yaml | head -n 1 | cut -d: -f2)
	[ -n "$tag" ] || { echo "push-images: no berite-$d:<tag> in compose.yaml" >&2 && exit 1; }
	# values keys are camelCase: osv-scanner -> osvScanner, git-proxy -> gitProxy
	key=$(printf %s "$d" | awk -F- '{ for (i = 2; i <= NF; i++) $i = toupper(substr($i, 1, 1)) substr($i, 2) } 1' OFS='')
	set -- "deploy/$d"
	[ "$d" = opengrep ] && set -- --build-context rules=rules "deploy/$d"
	push "$key" "berite-$d" "$tag" "$@"
done

{ echo "# Written by deploy/helm/push-images.sh for REGISTRY=$REGISTRY"; echo "images:"; cat "$tmp"; } >"$out"
echo "wrote $out" >&2
