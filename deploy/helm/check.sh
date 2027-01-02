#!/bin/sh
# The chart's checks without a cluster (CI job "Helm chart"; run locally the same way):
#   C1 helm lint --strict against values.schema.json
#   C2 kubeconform against the Kubernetes 1.35 (floor), 1.36 and 1.37 schemas
#   C5 no secret value in any rendered pod spec, and the chart renders no Secret
#   D1 dbupdate mounts only its own sandboxes' out dirs of berite-blobs
#   D2 the api mounts only the scan results of berite-blobs, read-only
#   D3 all four proxies are there whatever is on, and never two pods of one; three of them mount only their own list,
#      read-only, and their answer, with the worker's group and on its node; the policy keeps sandboxes away from both;
#      the worker always reaches git-api-proxy, whose list is empty while nothing is set up
#   D4 every pod that can be the first on a fresh data disk gives it the worker's group
#   D5 only the worker gets BERITE_CONNECTION_KEY, which opens the saved logins; worker.newKey adds the step that deletes
#      those of a lost key, after migrate and before the worker
#   M5 every Pod field in those schemas is classified in pod-fields.txt
#   V1 Chart.yaml's version and appVersion, and compose.yaml's berite image, are the release in
#      .release-please-manifest.json
#   P1 push-images.sh retries a push the registry refuses, 3 times at most (a fake docker, no registry)
#   P2 push-images.sh joins every image's per-CPU tags, prints them all for the job "Sign images", and lists only the
#      chart's images (same fake docker)
# Needs helm, kubeconform, jq, curl. Usage: sh deploy/helm/check.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
chart=$here/berite
values=$here/ci-values.yaml
tmp=$(mktemp -d)
versions="1.35.0 1.36.0 1.37.0"
# the schemas at a fixed commit: a moving branch could loosen C2 or M5
schemas=https://raw.githubusercontent.com/yannh/kubernetes-json-schema/8f3a9bddccbbf525cf0ec3580f752659011e1fa8
trap 'rm -r "$tmp"' EXIT

echo "== V1 chart version = release"
# NOTES print appVersion; a .yaml string in extra-files would bump only `version` (and drop the markers)
release=$(jq -r '."."' "$here/../../.release-please-manifest.json")
for key in version appVersion; do
	got=$(sed -n "s/^$key: \"\{0,1\}\([^\" ]*\)\"\{0,1\} *# x-release-please-version\$/\1/p" "$chart/Chart.yaml")
	[ "$got" = "$release" ] || { echo "V1: Chart.yaml $key is '$got' (without its marker?), release is $release" >&2; exit 1; }
done
grep -q "berite:$release # x-release-please-version\$" "$here/../../compose.yaml" ||
	{ echo "V1: compose.yaml's berite image is not $release (or lost its marker)" >&2; exit 1; }

echo "== P1 push-images.sh retries a refused push, and gives up after 3"
# a fake docker: build and inspect work; berite-bandit's push is refused the first $P1_FAILS times ("unknown blob")
mkdir "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/bin/sh
case $1 in
push) case $3 in */berite-bandit:*)
	n=$(cat "$P1/n" 2>/dev/null || echo 0)
	echo $((n + 1)) >"$P1/n"
	[ "$n" -ge "$P1_FAILS" ] || { echo "unknown blob" >&2; exit 1; } ;;
	esac ;;
inspect) echo "${4%:*}@sha256:0000000000000000000000000000000000000000000000000000000000000000" ;;
buildx) case $3 in
	create) echo "$5 $6 $7" >>"$P2" ;;
	inspect) echo sha256:1111111111111111111111111111111111111111111111111111111111111111 ;;
	esac ;;
build) [ -z "${P2:-}" ] || exit 1 ;;
esac
EOF
printf '#!/bin/sh\n' >"$tmp/bin/sleep"
chmod +x "$tmp/bin/docker" "$tmp/bin/sleep"
p1() { rm -f "$tmp/n"; PATH=$tmp/bin:$PATH P1=$tmp P1_FAILS=$1 REGISTRY=p1.example/berite sh "$here/push-images.sh" "$tmp/p1.yaml" >/dev/null 2>"$tmp/p1.err"; }
p1 2 || { echo "P1: 2 refused pushes, then one that works, must pass" >&2; cat "$tmp/p1.err" >&2; exit 1; }
[ "$(cat "$tmp/n")" -eq 3 ] && grep -q 'push 2 of 3 for p1.example/berite/berite-bandit' "$tmp/p1.err" ||
	{ echo "P1: want 3 pushes of berite-bandit and a retry line" >&2; exit 1; }
if p1 3; then echo "P1: 3 refused pushes must fail" >&2; exit 1; fi
[ "$(cat "$tmp/n")" -eq 3 ] || { echo "P1: want exactly 3 pushes before giving up, got $(cat "$tmp/n")" >&2; exit 1; }

echo "== P2 push-images.sh joins the images of each CPU"
PATH=$tmp/bin:$PATH P2=$tmp/p2 MERGE_ARCHES="amd64 arm64" REGISTRY=p2.example/berite sh "$here/push-images.sh" "$tmp/p2.yaml" >"$tmp/p2.images" 2>/dev/null
dockerfiles=$(ls "$here"/../*/Dockerfile | wc -l) # + the repo's own = every image; the chart uses all but docker-proxy
[ "$(grep -cE '^(p2.example/berite/berite[a-z-]*:[^ ]+) \1-amd64 \1-arm64$' "$tmp/p2")" -eq $((dockerfiles + 1)) ] ||
	{ echo "P2: want $((dockerfiles + 1)) joined images:" >&2; cat "$tmp/p2" >&2; exit 1; }
[ "$(grep -cE '^p2.example/berite/berite[a-z-]*@sha256:1{64}$' "$tmp/p2.images")" -eq $((dockerfiles + 1)) ] ||
	{ echo "P2: want all $((dockerfiles + 1)) images as name@digest on stdout, or some stay unsigned:" >&2; cat "$tmp/p2.images" >&2; exit 1; }
[ "$(grep -c 'digest: sha256:1111' "$tmp/p2.yaml")" -eq "$dockerfiles" ] && ! grep -q docker-proxy "$tmp/p2.yaml" ||
	{ echo "P2: want the $dockerfiles images the chart uses:" >&2; cat "$tmp/p2.yaml" >&2; exit 1; }
helm template berite "$chart" -n berite -f "$values" -f "$tmp/p2.yaml" >/dev/null

echo "== C1 helm lint --strict"
helm lint --strict "$chart" -f "$values"

echo "== C2 kubeconform"
helm template berite "$chart" -n berite -f "$values" >"$tmp/out.yaml"
for v in $versions; do
	kubeconform -strict -summary -schema-location "$schemas" -kubernetes-version "$v" "$tmp/out.yaml"
done

# c5 <rendered yaml>: every env entry whose name looks secret must come from valueFrom, or be only $(VAR) references;
# DATABASE_URL may hold literal parts, but its password must be a $(VAR) reference.
c5() {
	awk '
	function check(name, value,   v) {
		# _SIGNING_KEY: the public key Mattermost serves to anyone
		if (name !~ /PASSWORD|TOKEN|KEY|SECRET|DATABASE_URL/ || name ~ /(_FILE|_TOKENS|_SIGNING_KEY)$/) return
		v = value
		gsub(/^["'\'']|["'\'']$/, "", v)
		if (name ~ /DATABASE_URL/) {
			if (v !~ /^postgres:\/\/[^:@\/]+:\$\([A-Z_]+\)@/) { print "C5: " name " has no $(VAR) password: " FILENAME ":" FNR; bad = 1 }
			return
		}
		gsub(/\$\([A-Z_]+\)/, "", v)
		if (v != "") { print "C5: literal value for " name ": " FILENAME ":" FNR; bad = 1 }
	}
	/^ *- \{name: [A-Za-z0-9_]+, value: / {
		line = $0
		sub(/^ *- \{name: /, "", line); name = line; sub(/,.*/, "", name)
		sub(/^[A-Za-z0-9_]+, value: /, "", line); sub(/\}$/, "", line)
		check(name, line); next
	}
	/^ *- name: / { name = $3; pending = 1; next }
	pending && /^ *value: / { line = $0; sub(/^ *value: /, "", line); check(name, line) }
	{ pending = 0 }
	END { exit bad }
	' "$1"
}

echo "== C5 no secret value in a pod spec"
# self-check first: the check must catch a literal password and a DATABASE_URL with one (made-up values)
printf '%s\n' '        - {name: POSTGRES_PASSWORD, value: "not-a-real-password"}' >"$tmp/bad1.yaml"
printf '%s\n' '        - name: DATABASE_URL' '          value: "postgres://u:not-real@db:5432/x"' >"$tmp/bad2.yaml"
for f in "$tmp/bad1.yaml" "$tmp/bad2.yaml"; do
	if c5 "$f" >/dev/null; then echo "C5 self-check: $f passed but must fail" && exit 1; fi
done
c5 "$tmp/out.yaml"
if grep -q '^kind: Secret$' "$tmp/out.yaml"; then echo "C5: the chart renders a Secret" && exit 1; fi
# a $(VAR) password anywhere but a DATABASE_URL value ends up on a command line, which /proc/<pid>/cmdline shows
if grep -n '\$([A-Z_]*PASSWORD)' "$tmp/out.yaml" | grep -v ' value: "postgres://'; then
	echo "C5: a password reference outside DATABASE_URL (command line?)" && exit 1
fi
echo "C5: $(grep -cE 'name: [A-Z_]*(PASSWORD|TOKEN|KEY|SECRET|DATABASE_URL)' "$tmp/out.yaml") secret-looking env entries, none with a literal value; no Secret object"

echo "== D1 dbupdate sees only its own out dirs"
# the rest of berite-blobs holds the worker's clone tokens and clones, and dbupdate has internet egress
helm template berite "$chart" -n berite -f "$values" --show-only templates/dbupdate.yaml >"$tmp/dbupdate.yaml"
grep -q '{name: blobs, mountPath: /var/lib/berite/blobs/sandbox/dbupdate, subPath: sandbox/dbupdate}' "$tmp/dbupdate.yaml" &&
	[ "$(grep -c 'name: blobs' "$tmp/dbupdate.yaml")" -eq 2 ] ||
	{ echo "D1: dbupdate must mount berite-blobs once, only by subPath sandbox/dbupdate" && exit 1; }
echo "D1: one blobs mount, subPath sandbox/dbupdate"

echo "== D2 the api sees only the scan results"
helm template berite "$chart" -n berite -f "$values" --show-only templates/api.yaml >"$tmp/api.yaml"
grep -q '{name: blobs, mountPath: /var/lib/berite/blobs/scans, subPath: scans, readOnly: true}' "$tmp/api.yaml" &&
	[ "$(grep -c 'name: blobs' "$tmp/api.yaml")" -eq 2 ] ||
	{ echo "D2: the api must mount berite-blobs once, only by subPath scans, read-only" && exit 1; }
echo "D2: one blobs mount, subPath scans, read-only"

echo "== D3 the proxies and their lists"
sed '/^# every optional object on/,$d' "$values" >"$tmp/plain.yaml" # an install with every feature off
for v in "$values" "$tmp/plain.yaml"; do
	helm template berite "$chart" -n berite -f "$v" --show-only templates/proxies.yaml >"$tmp/proxies.yaml"
	for p in git-proxy git-api-proxy cloud-proxy ai-proxy; do
		awk -v name="$p" '
		function out() { if (doc ~ /\nkind: Deployment\n/ && index(doc, "\n  name: berite-" name "\n")) printf "%s", doc; doc = "\n" }
		/^---/ { out(); next }
		{ doc = doc $0 "\n" }
		END { out() }' "$tmp/proxies.yaml" >"$tmp/$p.yaml"
		set -- "rollingUpdate: {maxSurge: 0, maxUnavailable: 1}"
		mounts=0
		case $p in git-proxy | git-api-proxy | cloud-proxy)
			mounts=3 # the two mounts and the volume
			set -- "$@" "fsGroup: 65532" "fsGroupChangePolicy: OnRootMismatch" "app.kubernetes.io/component: worker" \
				"{name: blobs, mountPath: /run/proxy/in, subPath: proxy/$p/in, readOnly: true}" "{name: blobs, mountPath: /run/proxy/out, subPath: proxy/$p/out}"
			;;
		esac
		for want; do grep -qF -- "$want" "$tmp/$p.yaml" || { echo "D3: Deployment berite-$p has no '$want'" && exit 1; }; done
		[ "$(grep -c 'name: blobs' "$tmp/$p.yaml")" -eq $mounts ] || { echo "D3: berite-$p must mount nothing else of berite-blobs" && exit 1; }
	done
done
# the values, then how many of the worker's own rules name git-api-proxy
for want in "$tmp/plain.yaml 1" "$values 1"; do
	got=$(helm template berite "$chart" -n berite -f "${want% *}" --show-only templates/networkpolicies.yaml |
		awk '/^  name: / {w = $2 == "berite-worker"} w && /component: git-api-proxy$/ {n++} END {print n + 0}')
	[ "$got" -eq "${want##* }" ] || { echo "D3: with ${want% *}, $got rules let the worker reach git-api-proxy, want ${want##* }" && exit 1; }
done
grep -qF "(!(m.name in variables.blobsVols) || !m.subPath.matches('^proxy(/|\$)'))" "$tmp/out.yaml" ||
	{ echo "D3: the policy lets a sandbox mount a proxy's list" && exit 1; }
echo "D3: 4 proxies with everything on and off, one pod each, three lists"

echo "== D4 a fresh disk gets the worker's group from any pod"
if grep -nE 'claimName: berite-(blobs|vulndb), readOnly' "$tmp/out.yaml"; then echo "D4: a read-only claim leaves a fresh disk without the group; make the mount read-only instead" && exit 1; fi
awk '
function out() {
	if (doc ~ /claimName: berite-(blobs|vulndb)}/) { n++; if (doc !~ /fsGroup: 65532\n *fsGroupChangePolicy: OnRootMismatch\n/) { print "D4: no fsGroup:" doc; bad = 1 } }
	doc = "\n"
}
/^---/ { out(); next }
{ doc = doc $0 "\n" }
END { out(); print "D4: " n " pods with a data claim"; exit bad || n != 6 }' "$tmp/out.yaml" >"$tmp/d4.txt" || { sed -n 1,12p "$tmp/d4.txt" && echo "D4: want 6 pods with a data claim, each with the group" && exit 1; }
tail -n 1 "$tmp/d4.txt"

echo "== D5 the key to the saved logins"
helm template berite "$chart" -n berite -f "$values" --set worker.newKey=aaaaaaaaaaaa >"$tmp/newkey.yaml"
for f in "$tmp/out.yaml 1" "$tmp/newkey.yaml 2"; do
	got=$(awk '
	function out() { n = gsub(/name: BERITE_CONNECTION_KEY\n/, "&", doc); if (doc ~ /BERITE_CONNECTION_KEY/) print (doc ~ /\nkind: Deployment\n/ && doc ~ /\n  name: berite-worker\n/ ? "worker" : "other"), n; doc = "\n" }
	/^---/ { out(); next }
	{ doc = doc $0 "\n" }
	END { out() }' "${f% *}")
	[ "$got" = "worker ${f##* }" ] || { echo "D5: in ${f% *}, BERITE_CONNECTION_KEY is in: $got" && exit 1; }
done
! grep -q 'name: new-key' "$tmp/out.yaml" || { echo "D5: the step new-key is there without worker.newKey" && exit 1; }
steps=$(awk '/^        - name: (migrate|new-key|worker)$/ { printf "%s ", $3 }' "$tmp/newkey.yaml")
[ "$steps" = "migrate new-key worker " ] || { echo "D5: the worker's steps are: $steps" && exit 1; }
grep -qF 'args: [worker, --new-key, "aaaaaaaaaaaa"]' "$tmp/newkey.yaml" || { echo "D5: new-key runs something else" && exit 1; }
echo "D5: the worker only"

echo "== M5 Pod fields classified"
# the union over every version C2 checks: the policy is a deny-list, so a newer field must be classified too
for v in $versions; do
	curl -fsSL -o "$tmp/pod.json" "$schemas/v$v-standalone-strict/pod-v1.json"
	jq -r -f "$here/pod-fields.jq" "$tmp/pod.json"
done | LC_ALL=C sort -u >"$tmp/schema.txt"
grep -v '^#' "$here/pod-fields.txt" | cut -d' ' -f1 | LC_ALL=C sort >"$tmp/listed.txt"
if ! diff -u "$tmp/listed.txt" "$tmp/schema.txt"; then
	echo "M5: pod-fields.txt and the $versions Pod schemas differ (+ = a field nobody classified): decide on it" && exit 1
fi
# each checked or forbidden field must appear in the policy by its CEL path (c = a container, m = a volume mount,
# v = a volume), not just by its last word, which other fields share
grep -E ' (checked|forbidden)$' "$here/pod-fields.txt" | while read -r path class; do
	case $path in
	spec.containers.volumeMounts.*) pre=m f=${path#spec.containers.volumeMounts.} ;;
	spec.containers.*) pre=c f=${path#spec.containers.} ;;
	spec.volumes.*) pre=v f=${path#spec.volumes.} ;;
	spec.*) pre='object\.spec' f=${path#spec.} ;;
	metadata.*) pre='(object|o)\.metadata' f=${path#metadata.} ;;
	esac
	grep -qE "(^|[^A-Za-z0-9_.])$pre\.$(printf %s "$f" | sed 's/\./\\./g')([^A-Za-z0-9_]|$)" "$chart/templates/admission-policy.yaml" ||
		{ echo "M5: $path is $class but the policy never names it by its CEL path" && exit 1; }
done
echo "M5: $(wc -l <"$tmp/schema.txt") fields, all classified"

# L4 needs an API server with the chart installed, so CI (no cluster) skips it: BERITE_CHECK_CONTEXT=<kube context>.
# Reviewed allow-list: the type checker can't see into quantity maps, so 'limits', 'requests' and 'sizeLimit' on Pod
# come back undefined although they work at run time (the memory/cpu and emptyDir cases are denied as they should be).
# 'schedulingGroup' and 'evictionResponders' are Pod fields from 1.36 and 1.37: an older cluster's checker doesn't
# know them, and has() on them is false there at run time. 'workloadRef' is the reverse: 1.35's alpha field, which 1.36
# replaced with schedulingGroup, so a 1.36+ checker doesn't know it (still denied, for 1.35).
if [ -n "${BERITE_CHECK_CONTEXT:-}" ]; then
	echo "== L4 policy type checking ($BERITE_CHECK_CONTEXT)"
	# to a file first: in a pipe a kubectl error would give jq no input and "0 warnings"
	kubectl --context "$BERITE_CHECK_CONTEXT" get validatingadmissionpolicy -l app.kubernetes.io/name=berite -o json >"$tmp/vap.json"
	n=$(jq '[.items[] | select(.status.typeChecking)] | length' "$tmp/vap.json")
	[ "$n" -eq 2 ] || { echo "L4: want 2 type-checked policies, got $n" && exit 1; }
	jq -r '.items[] | .metadata.name as $n | (.status.typeChecking.expressionWarnings // [])[] | "\($n) \(.fieldRef) \(.warning)"' "$tmp/vap.json" >"$tmp/warn.txt"
	if grep 'ERROR' "$tmp/warn.txt" | grep -vE "undefined field '(limits|requests|sizeLimit|schedulingGroup|evictionResponders|workloadRef)'$"; then
		echo "L4: type-checking warnings outside the reviewed allow-list" && exit 1
	fi
	echo "L4: $(grep -c 'ERROR' "$tmp/warn.txt" || true) warnings, all in the allow-list (limits, requests, sizeLimit, schedulingGroup, evictionResponders, workloadRef)"
fi
