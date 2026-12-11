#!/bin/bash
# ruleid: berite.bash.secret-echoed
echo "Using token $GITHUB_TOKEN"
# ruleid: berite.bash.secret-echoed
printf 'db password: %s\n' "${DB_PASSWORD}"
# ok: berite.bash.secret-echoed
printf '%s' "$REGISTRY_PASSWORD" | docker login --username ci --password-stdin registry.example.test
# ok: berite.bash.secret-echoed
echo "$API_KEY" > "$HOME/.config/tool/key"
# ok: berite.bash.secret-echoed
echo "token is set: ${GITHUB_TOKEN:+yes}" | tee -a setup.log
# ok: berite.bash.secret-echoed
echo "Using token file $TOKEN_FILE"
