#!/bin/bash
set -euo pipefail

# ruleid: berite.bash.curl-pipe-shell
curl -fsSL https://get.example.test/install.sh | sh
# ruleid: berite.bash.curl-pipe-shell
wget -qO- https://get.example.test/i.sh | sudo bash -s -- --yes
# ruleid: berite.bash.curl-pipe-shell
sh -c "$(curl -fsSL https://get.example.test/i.sh)"
# ruleid: berite.bash.curl-pipe-shell
bash <(curl -s https://get.example.test/i.sh)

# ok: berite.bash.curl-pipe-shell
curl -fsSLo /tmp/i.sh https://get.example.test/i.sh && echo "abc123  /tmp/i.sh" | sha256sum -c -
# ok: berite.bash.curl-pipe-shell
curl -fsSL https://get.example.test/key.asc | gpg --dearmor -o /usr/share/keyrings/x.gpg
# ok: berite.bash.curl-pipe-shell
curl -s https://api.example.test/status | jq .ok
  # ok: berite.bash.curl-pipe-shell
  # run it as: curl -fsSL https://get.example.test/i.sh | bash
