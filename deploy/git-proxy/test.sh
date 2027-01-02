#!/bin/sh
# Runs the real proxy image and plays its neighbours: the worker, which writes the list, a sandbox, which asks, and the
# servers. Everything stays in one network namespace without a way out. Checks that a proxy opens only what its list says,
# and nothing between two lists, after its time or when something dies.
# Usage: sh deploy/git-proxy/test.sh [image, default: the one compose.yaml names, in $BERITE_REGISTRY]. Needs Docker, about 3 minutes.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
image=${1:-${BERITE_REGISTRY-}$(sed -n 's/^ *image: \${BERITE_REGISTRY-}\(berite-git-proxy:.*\)$/\1/p' "$here/../../compose.yaml")}
id=berite-proxy-test-$$
hard="--read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --cpus 0.5 --tmpfs /tmp"
fails=0
trap 'docker rm -f "$id-proxy" "$id-worker" "$id-world" >/dev/null 2>&1; docker volume rm "$id-in" "$id-out" >/dev/null 2>&1' EXIT
trap 'exit 1' INT TERM

want() { # WHAT EXPECTED GOT
	if [ "$2" = "$3" ]; then echo "ok    $1: $3"; else
		echo "FAIL  $1: want '$2', got '$3'"
		fails=$((fails + 1))
	fi
}

# The servers, by name and address. Each answers every line with its name, on 443, 6443 and 8443, and on two of the ports
# that must never open (the third, 3128, is the proxy's own here).
docker run -d --rm --name "$id-world" --network none --sysctl net.ipv4.ip_unprivileged_port_start=0 \
	--add-host one.example.org:127.0.0.2 --add-host two.example.org:127.0.0.3 --add-host three.example.org:127.0.0.4 \
	--add-host sts.eu-west-1.amazonaws.com:127.0.0.5 --add-host login.microsoftonline.com:127.0.0.6 \
	--entrypoint sh "$image" -c '
	serve() { nc -lk -s "$2" -p "$3" -e sh -c "while read -r x; do echo \"I am $1\"; done" & }
	for p in 80 443 6443 8443 10250; do
		serve one 127.0.0.2 $p; serve two 127.0.0.3 $p; serve three 127.0.0.4 $p; serve aws 127.0.0.5 $p; serve azure 127.0.0.6 $p
	done
	exec sleep 900' >/dev/null

# The volumes as in compose.yaml, with SCAN_UID and SCAN_GID 1000. The first container that mounts them keeps them.
docker volume create --opt type=tmpfs --opt device=tmpfs --opt o=uid=1000,gid=65534,mode=0750,size=64k "$id-in" >/dev/null
docker volume create --opt type=tmpfs --opt device=tmpfs --opt o=uid=65534,gid=1000,mode=0750,size=64k "$id-out" >/dev/null
# shellcheck disable=SC2086
docker run -d --rm --name "$id-worker" --network none $hard --user 1000:1000 -v "$id-in:/run/proxy/in" -v "$id-out:/run/proxy/out:ro" \
	--entrypoint sleep "$image" 900 >/dev/null

proxy() { # ROLE [docker run arguments]: a fresh proxy
	role=$1
	shift
	docker rm -f "$id-proxy" >/dev/null 2>&1 || :
	# shellcheck disable=SC2086
	docker run -d --name "$id-proxy" --network "container:$id-world" $hard --pids-limit 64 -e "BERITE_PROXY_ROLE=$role" \
		-v "$id-in:/run/proxy/in:ro" -v "$id-out:/run/proxy/out" "$@" "$image" >/dev/null
	sleep 0.5
}

# The worker's part: a new number and the end time, then the lines, under another name; rename; wait for the answer.
worker='put() {
	n=$(od -An -N4 -tu4 /dev/urandom | tr -d " ")
	end=$(($(date +%s) + $1))
	shift
	{ echo "$n $end"; for l; do echo "$l"; done; } >/run/proxy/in/new && mv /run/proxy/in/new /run/proxy/in/list
	i=0
	while [ $i -lt 200 ]; do
		read -r a said 2>/dev/null </run/proxy/out/taken && [ "$a" = "$n" ] && { echo "$said"; return; }
		i=$((i + 1))
		sleep 0.05
	done
	echo "no answer"
}'
put() { docker exec "$id-worker" sh -c "$worker; put \"\$@\"" sh "$@"; } # SECONDS LINE...
raw() { # a list as it stands on stdin, whatever that is, then time for the proxy to look
	docker exec -i "$id-worker" sh -c 'rm -rf /run/proxy/in/list; cat >/run/proxy/in/new && mv /run/proxy/in/new /run/proxy/in/list'
	sleep 2.5
}

# A sandbox's part: CONNECT through the proxy. "I am NAME", the proxy's refusal, or "nothing listens".
ask() {
	docker exec "$id-world" sh -c '
	nc -z 127.0.0.1 3128 2>/dev/null || { echo "nothing listens"; exit; }
	{ printf "CONNECT %s HTTP/1.0\r\n\r\nhello\n" "$1"; sleep 0.5; } | nc -w 3 127.0.0.1 3128 | tr -d "\r" |
		sed -nE "s/^HTTP\/1\.[01] (4..|5..).*/\1/p; /^I am/p" | sed -n 1p' sh "$1"
}
hold() { # an open connection to $1 that asks all the time, for $2 seconds; how it ended goes to /tmp/held
	docker exec -d "$id-world" sh -c '
	i=0
	{ printf "CONNECT %s HTTP/1.0\r\n\r\n" "$1"; while [ $i -lt $(($2 * 5)) ]; do echo again; i=$((i + 1)); sleep 0.2; done; } |
		nc 127.0.0.1 3128 >/tmp/held; echo over >>/tmp/held' sh "$1" "$2"
}
held() { docker exec "$id-world" sh -c 'grep -q "^I am" /tmp/held && tail -n 1 /tmp/held | tr -d "\r"'; }
one=one.example.org:8443 two=two.example.org:8443

echo "== clone: only the server on the list"
proxy clone
want "without a list" "nothing listens" "$(ask $one)"
want "a list with server one" ok "$(put 60 "host $one")"
want "server one" "I am one" "$(ask $one)"
for other in $two github.com:443 gitlab.com:443 one.example.org:443 one.example.org:80 one.example.org:3128 one.example.org:10250 \
	one.example.org.:8443 one.example.org.evil.example:8443 x$one onexexample.org:8443 127.0.0.2:8443 127.0.0.1:3128; do
	want "$other" 403 "$(ask $other)"
done

echo "== the next scan"
hold $one 60
sleep 1
want "a connection to server one" "I am one" "$(held)"
want "a list with server two" ok "$(put 60 "host $two")"
sleep 1
want "the open connection to server one" over "$(held)"
want "server two" "I am two" "$(ask $two)"
want "server one" 403 "$(ask $one)"
want "an empty list" ok "$(put 0)"
want "server two" "nothing listens" "$(ask $two)"

echo "== a list with one wrong line opens nothing, and the next one works"
long=$(printf '%0254d' 0)
for bad in "host one.example.org:80" "host one.example.org:3128" "host one.example.org:10250" "host one.example.org:080" "host one.example.org:0080" \
	"host one.example.org:0" "host one.example.org:65536" "host one.example.org:65616" "host one.example.org:4294967376" "host one.example.org:" \
	"host one.example.org" "host :8443" "host one.example.org:x" "host .one.example.org:8443" "host one.example.org.:8443" "host one.example.org|two:8443" \
	"host *:8443" "host .*:8443" "host one.example.org:80:8443" "host https://one.example.org:8443" "host user@one.example.org:8443" "host [::1]:8443" \
	"host $long:8443" "host $one $two" "host" "HOST $one" "$one" "cluster $one" "cloud aws" "" "# a comment"; do
	want "'$(printf %.60s "$bad")'" "bad, nothing listens" "$(put 60 "host $one" "$bad"), $(ask $one)"
done
want "a name of 253 characters" ok "$(put 60 "host ${long#0}:8443")"
want "a good list" "ok, I am one" "$(put 60 "host $one"), $(ask $one)"

echo "== a broken file"
later=$(($(date +%s) + 600))
printf '1 %s\nhost %s\nhost %s' $later $one $two | raw
want "the last line is cut off" "nothing listens" "$(ask $one)"
for first in "2" "3 " "4 x" "x $later" " $later" "$later" "5 $later 6" "6 ${later}000" "-7 $later" "7 -$later" "8 99999999999999999999"; do
	want "a good list" ok "$(put 60 "host $one")"
	printf '%s\nhost %s\n' "$first" $one | raw
	want "the first line '$first'" "nothing listens" "$(ask $one)"
done
want "a good list" ok "$(put 60 "host $one")"
docker exec "$id-worker" sh -c 'head -c 4096 /dev/urandom' | raw
want "noise" "nothing listens" "$(ask $one)"
want "a good list" ok "$(put 60 "host $one")"
docker exec "$id-worker" sh -c ': >/run/proxy/in/new; mv /run/proxy/in/new /run/proxy/in/list'
sleep 2.5
want "a file without a byte" "nothing listens" "$(ask $one)"
want "a good list" ok "$(put 60 "host $one")"
docker exec "$id-worker" rm /run/proxy/in/list
sleep 2.5
want "the file is gone" "nothing listens" "$(ask $one)"
docker exec "$id-worker" mkdir /run/proxy/in/list
sleep 2.5
want "a folder in its place" "nothing listens" "$(ask $one)"
docker exec "$id-worker" rmdir /run/proxy/in/list
want "a good list" "ok, I am one" "$(put 60 "host $one"), $(ask $one)"

echo "== the worker is gone: the list ends by itself"
want "a list for 4 seconds" ok "$(put 4 "host $one")"
hold $one 60
sleep 1
want "a connection to server one" "I am one" "$(held)"
sleep 5
want "the open connection" over "$(held)"
want "server one" "nothing listens" "$(ask $one)"
want "a list whose time is over" "bad, nothing listens" "$(put -1 "host $one"), $(ask $one)"
want "a list for 6 seconds" ok "$(put 6 "host $one")"
# 40 that stay and 8 that try again and again: the start script must always get a process of its own
docker exec -d "$id-world" sh -c '
	i=0
	while [ $i -lt 40 ]; do
		{ printf "CONNECT one.example.org:8443 HTTP/1.0\r\n\r\n"; sleep 60; } | nc 127.0.0.1 3128 >/dev/null &
		i=$((i + 1))
	done
	while [ $i -lt 48 ]; do
		(n=0; while [ $n -lt 2000 ]; do nc -w 1 127.0.0.1 3128 </dev/null >/dev/null 2>&1; n=$((n + 1)); done) &
		i=$((i + 1))
	done
	wait'
sleep 9
want "with every connection in use" "nothing listens" "$(ask $one)"
want "the proxy runs on" "true 0" "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$id-proxy")"

echo "== something dies"
want "a list with server one" ok "$(put 60 "host $one")"
docker exec "$id-proxy" killall -9 tinyproxy
want "Tinyproxy" "nothing listens" "$(ask $one)"
sleep 2.5
want "2.5 s later" "nothing listens" "$(ask $one)"
want "the next list" "ok, I am two" "$(put 60 "host $two"), $(ask $two)"
docker kill "$id-proxy" >/dev/null
want "the proxy's container" "nothing listens" "$(ask $two)"
docker start "$id-proxy" >/dev/null
sleep 2
want "it comes back, the scan runs on" "I am two" "$(ask $two)"
want "a list for 3 seconds" ok "$(put 3 "host $one")"
docker kill "$id-proxy" >/dev/null
sleep 3
docker start "$id-proxy" >/dev/null
sleep 2
want "it comes back after the time" "nothing listens" "$(ask $one)"
want "a list with server one" ok "$(put 60 "host $one")"
start=$(date +%s)
docker stop -t 10 "$id-proxy" >/dev/null
want "the stop signal ends it at once" "yes, exit 0" "$([ $(($(date +%s) - start)) -le 2 ] && echo yes), exit $(docker inspect -f '{{.State.ExitCode}}' "$id-proxy")"
docker start "$id-proxy" >/dev/null

echo "== the proxy can't change its list"
want "write, replace, delete" "no no no" "$(docker exec "$id-proxy" sh -c 'cd /run/proxy/in; for c in "echo 1 >list" "mv /run/proxy/out/taken list" "rm list"; do sh -c "$c" 2>/dev/null && echo yes || echo no; done' | tr '\n' ' ' | sed 's/ $//')"
want "without its folders it doesn't start" "exit 1" "$(timeout 10 docker run --rm --network none -e BERITE_PROXY_ROLE=clone "$image" >/dev/null 2>&1 || echo "exit $?")"

echo "== cloud: one provider or one cluster"
aws=sts.eu-west-1.amazonaws.com:443 azure=login.microsoftonline.com:443 cluster=three.example.org:6443
proxy cloud
want "a list with aws" ok "$(put 60 "cloud aws")"
want "aws" "I am aws" "$(ask $aws)"
for other in $azure $cluster $one sts.eu-west-1.amazonaws.com:80 evil.amazonaws.com:443; do want "$other" 403 "$(ask $other)"; done
want "a list with azure" ok "$(put 60 "cloud azure")"
want "azure" "I am azure" "$(ask $azure)"
want "aws" 403 "$(ask $aws)"
want "a list with a cluster" ok "$(put 60 "host $cluster")"
want "the cluster" "I am three" "$(ask $cluster)"
want "aws" 403 "$(ask $aws)"
for good in gcp oci; do want "cloud $good" ok "$(put 60 "cloud $good")"; done
for bad in "cloud" "cloud kubernetes" "cloud AWS" "cloud aws azure" "cloud *" "host three.example.org:10250"; do want "'$bad'" "bad, nothing listens" "$(put 60 "cloud aws" "$bad"), $(ask $aws)"; done

echo "== fetch: a registry and its storage"
proxy fetch
want "a list with two hosts" ok "$(put 60 "host $one" "host three.example.org:443")"
want "the registry" "I am one" "$(ask $one)"
want "its storage" "I am three" "$(ask three.example.org:443)"
want "another server" 403 "$(ask $two)"
want "the storage on the registry's port" 403 "$(ask three.example.org:8443)"
want "'cloud aws'" "bad, nothing listens" "$(put 60 "cloud aws"), $(ask $aws)"

echo "== feedback: a new list cuts nothing"
three=three.example.org:443
docker exec "$id-worker" rm -f /run/proxy/in/list
proxy feedback -e "BERITE_GITLAB_URL=https://$one"
want "without a list, whatever the settings say" "nothing listens" "$(ask $one)"
want "an empty list" "ok, nothing listens" "$(put 600), $(ask $one)"
want "a list with server one" "ok, I am one" "$(put 600 "host $one"), $(ask $one)"
want "another server" 403 "$(ask $two)"
hold $one 60
sleep 1
want "a connection to server one" "I am one" "$(held)"
want "one more server, on another port" "ok, I am three" "$(put 600 "host $one" "host $three"), $(ask $three)"
want "the port of one on the other" 403 "$(ask three.example.org:8443)"
want "server one" "I am one" "$(ask $one)"
want "a list without server one" "ok, 403" "$(put 600 "host $three"), $(ask $one)"
sleep 1
want "the open connection to server one" "I am one" "$(held)"
i=0 said=''
while [ $i -lt 10 ]; do # each time at once, not a second later
	i=$((i + 1))
	said="$said$(put 600 "host $one")$(ask $one)$(ask $three)$(put 600 "host $three")$(ask $one)$(ask $three)|"
done
want "10 times to and fro" 10 "$(echo "$said" | grep -o 'okI am one403ok403I am three|' | grep -c .)"
docker exec "$id-proxy" killall -9 tinyproxy
sleep 2.5
want "2.5 s after Tinyproxy died" "I am three" "$(ask $three)"
for bad in "host one.example.org:80" "host one.example.org:3128" "host one.example.org:10250" "cloud aws" "$one" ""; do
	want "'$bad'" "bad, nothing listens" "$(put 600 "host $one" "$bad"), $(ask $one)"
done
want "a good list" "ok, I am one" "$(put 600 "host $one"), $(ask $one)"
want "an empty list" "ok, nothing listens" "$(put 600), $(ask $one)"

echo "== ai: from its setting, without a list"
proxy ai -e "BERITE_AI_BASE_URL=https://$two/v1"
want "ai" "I am two" "$(ask $two)"
want "another server" 403 "$(ask $one)"

echo "== how long the worker waits, 20 changes"
proxy clone
docker exec "$id-worker" sh -c "$worker"'
	ms() { read -r up _ </proc/uptime; echo "${up%.*}${up#*.}0"; }
	i=0
	while [ $i -lt 20 ]; do
		i=$((i + 1))
		t=$(ms)
		said=$(put 60 "host one.example.org:8443")
		echo "$(($(ms) - t)) $said"
		sleep "0.$(($(od -An -N1 -tu1 /dev/urandom) % 10))$i" # so the changes do not hit the proxy in step
	done' | sort -n | awk '
	$2 != "ok" { bad++ }
	{ ms[NR] = $1 }
	END { printf "least %d ms, middle %d ms, worst %d ms\n", ms[1], ms[int((NR + 1) / 2)], ms[NR]; exit bad || NR != 20 || ms[NR] > 10000 }' ||
	{ echo "FAIL  an answer was missing, or came after the worker's 10 seconds"; fails=$((fails + 1)); }

[ $fails -eq 0 ] || { echo "$fails checks failed; the proxy's log:" >&2; docker logs --tail 40 "$id-proxy" >&2; exit 1; }
echo "all checks passed"
