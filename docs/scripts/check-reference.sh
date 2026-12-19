#!/bin/sh
# Check that the docs' references match the code: every BERITE_* setting the code reads is in run/configuration.md
# and every one documented there is still read by the code,
# and every HTTP route registered in cmd/berite/main.go is in api/*.md. Run from the repo root: sh docs/scripts/check-reference.sh
set -eu
fail=0
# BERITE_AWS_REGION and BERITE_IMAGE_MAX only appear in code comments, not as settings, and a name ending in _ is a
# prefix (BERITE_CHAT_*). Tests' own variables aren't settings.
for v in $(grep -rhoE --exclude='*_test.go' 'BERITE_[A-Z0-9_]+' cmd internal | sort -u | grep -vxE 'BERITE_AWS_REGION|BERITE_IMAGE_MAX|.*_'); do
  grep -q "\`$v\`" docs/run/configuration.md || { echo "missing setting: $v"; fail=1; }
done
# And the other way: no setting in the docs that the code no longer reads.
for v in $(grep -oE '`BERITE_[A-Z0-9_]+`' docs/run/configuration.md | tr -d '`' | sort -u); do
  grep -rqw "$v" cmd internal || { echo "setting no longer in the code: $v"; fail=1; }
done
# Routes: `mux.HandleFunc("METHOD /path", ...)` and `mux.Handle(...)`; the docs write paths the same way.
routes=$(grep -oE 'mux\.Handle(Func)?\("(GET|POST|PATCH|DELETE) /v1/[^"]*"' cmd/berite/main.go | sed -E 's/.*"([^"]*)"/\1/')
while IFS= read -r r; do
  grep -qF "\`$r\`" docs/api/*.md || { echo "missing route: $r"; fail=1; }
done <<EOF
$routes
EOF
[ "$fail" = 0 ] && echo "reference OK: $(grep -rhoE --exclude='*_test.go' 'BERITE_[A-Z0-9_]+' cmd internal | sort -u | wc -l) names, $(grep -cE 'mux\.Handle(Func)?\("(GET|POST|PATCH|DELETE) /v1/' cmd/berite/main.go) routes"
exit "$fail"
