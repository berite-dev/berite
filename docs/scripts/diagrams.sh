#!/bin/sh
# Writes the light variant of each docs/assets/diagrams/*-dark.svg (edit only the dark file, then run this).
# Colours: the Vault blue tokens of docs/stylesheets/berite.css (slate → default scheme).
set -eu
cd "$(dirname "$0")/../assets/diagrams"
for f in *-dark.svg; do
  sed -e 's/#0a1020/#f3f6fb/g' -e 's/#111a2e/#ffffff/g' -e 's/#93a4bd/#4a5873/g' -e 's/#e6edf3/#0a1020/g' -e 's/#6ea8ff/#1f5fd1/g' \
    "$f" > "${f%-dark.svg}-light.svg"
done
ls ./*-light.svg
