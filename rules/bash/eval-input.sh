#!/bin/bash
run() {
  # ruleid: berite.bash.eval-input
  eval "$1"
}
# ruleid: berite.bash.eval-input
eval "$@"
# ruleid: berite.bash.eval-input
eval "export $(curl -fsSL http://config.example.test/env)"
# ruleid: berite.bash.eval-input
eval "echo ${QUERY_STRING}"
# ok: berite.bash.eval-input
eval "$(ssh-agent -s)"
# ok: berite.bash.eval-input
eval "$(direnv hook bash)"
# ok: berite.bash.eval-input
"$@"
