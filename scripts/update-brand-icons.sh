#!/bin/zsh
# Simple Icons を npm から取り、crates/brand-icons/domains.txt に載せたサービスのロゴだけを
# crates/brand-icons/src/data.rs に書き出す。使い方: scripts/update-brand-icons.sh [版]
set -euo pipefail
VERSION=${1:-16.41.0}
ROOT=${0:A:h:h}
WORK=$(mktemp -d)
trap '/bin/rm -rf "$WORK"' EXIT
( cd "$WORK" && npm pack "simple-icons@$VERSION" --silent >/dev/null && tar xzf "simple-icons-$VERSION.tgz" )
python3 -I "$ROOT/scripts/brand_icons_gen.py" "$WORK/package" "$ROOT/crates/brand-icons" "$VERSION"
