#!/bin/sh
# D67-08 timing check: the shared format! source regex must stay linear. Scans a ~200 KB handler of
# `vec![format!("x", 1, 2), …]` (no `, ident.` argument) plus a planted command injection with the adapter's flags in
# the Opengrep image; fails if the scan takes 30 s or more or the plant is not reported (the quadratic regex took
# 273 s here). Usage: rules/rust/timing.sh (Docker as for rules/test.sh). Licence: AGPL-3.0, see LICENSE.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
image=${BERITE_OPENGREP_IMAGE:-berite-opengrep:2.0.0}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
{
  printf 'async fn h(q: web::Query<String>) -> HttpResponse {\n    let v = vec![\n'
  yes '    format!("x", 1, 2),' | head -n 8500
  printf '    ];\n    HttpResponse::Ok().body(v.len().to_string())\n}\n'
} > "$d/main.rs"
printf 'async fn plant(path: web::Path<String>) -> HttpResponse {\n    let tool = path.into_inner();\n    let out = std::process::Command::new(&tool).output().unwrap();\n    HttpResponse::Ok().body(out.stdout)\n}\n' > "$d/plant.rs"
chmod -R a+rX "$d"
t0=$(date +%s)
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=tmpfs,dst=/tmp,tmpfs-mode=1777 -e HOME=/tmp -e TMPDIR=/tmp \
  --mount "type=bind,src=$d,dst=/src,readonly" --mount "type=bind,src=$here,dst=/rules,readonly" \
  "$image" scan --config /rules --json --no-rewrite-rule-ids --disable-nosem \
  --x-ignore-semgrepignore-files --no-git-ignore --taint-intrafile --jobs 2 --timeout 10 --max-memory 700 /src \
  > "$d/out.json" 2> /dev/null || true
secs=$(( $(date +%s) - t0 ))
echo "$(wc -c < "$d/main.rs") bytes scanned in ${secs} s"
grep -q '"berite.rust.command-injection"' "$d/out.json" || { echo "FAIL: planted command injection not reported"; exit 1; }
[ "$secs" -lt 30 ] || { echo "FAIL: ${secs} s >= 30 s"; exit 1; }
echo "ok"
