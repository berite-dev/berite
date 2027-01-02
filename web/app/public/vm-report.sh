#!/bin/sh
# Sends this server's operating system, running kernel and installed packages to Berite, and nothing else.
# /etc/berite-vm.conf, readable by root only, has the address and the token Berite showed when the VM was added:
#   BERITE_URL=https://berite.example.org
#   BERITE_TOKEN=brt_...
set -eu
. "${BERITE_VM_CONF:-/etc/berite-vm.conf}"
umask 077
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

{
  (. /etc/os-release && printf 'os\t%s\t%s\n' "$ID" "${VERSION_ID-}")
  printf 'kernel\t%s\n' "$(uname -r)"
  newest=$(ls /boot/vmlinuz-* 2>/dev/null | sort -V | tail -n 1)
  if [ -n "$newest" ] && [ "$newest" != "/boot/vmlinuz-$(uname -r)" ]; then echo reboot; fi
  if command -v dpkg-query >/dev/null; then
    dpkg-query -W -f='deb\t${Package}\t${db:Status-Abbrev}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'
  else
    module=
    if rpm --querytags | grep -qx MODULARITYLABEL; then module='\t%{MODULARITYLABEL}'; fi # CentOS 7's rpm has none
    rpm -qa --qf 'rpm\t%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}'"$module"'\n'
  fi
} >"$dir/report"

# the token goes in through a pipe: every user can read a command's arguments
code=$(printf 'header = "Authorization: Bearer %s"\n' "$BERITE_TOKEN" |
  curl -sS -K - -H 'Content-Type: text/plain' --data-binary "@$dir/report" --max-time 60 -o "$dir/answer" -w '%{http_code}' "${BERITE_URL%/}/v1/vms/report")
cat "$dir/answer"
echo
[ "$code" = 202 ]
