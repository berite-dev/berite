#!/bin/sh
# Runs every rule's tests (`opengrep scan --test`) in the Opengrep image, sandboxed like a scan: no network, read-only
# root and rules, noexec /tmp. Usage: rules/test.sh [dir under rules/, default: all]. Exit 0 = every test passed.
# BERITE_OPENGREP_IMAGE overrides the image (default berite-opengrep:1.33.1). Licence: AGPL-3.0, see LICENSE.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=${BERITE_OPENGREP_IMAGE:-berite-opengrep:1.33.1}
exec docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=tmpfs,dst=/tmp,tmpfs-mode=1777 --mount "type=bind,src=$here,dst=/rules,readonly" \
  "$image" scan --test --strict --disable-version-check "/rules/${1:-}"
