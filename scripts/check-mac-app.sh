#!/bin/bash
# できあがった NoHack.app の同梱プログラムが、実際に起動できることを確かめる（macOS）。
# 署名の検証と公証は通っても、起動だけ拒否されることがあるので、動かして見る。
#
# 使い方: scripts/check-mac-app.sh <NoHack.app>
set -euo pipefail
APP="${1:?NoHack.app の場所を渡してください}"
failed=0
fail() { echo "NG: $*" >&2; failed=1; }

for b in nohack-mcp nohack-native-host; do
  file="$APP/Contents/MacOS/$b"
  if [ ! -x "$file" ]; then fail "$b がありません"; continue; fi
  codesign --verify --strict "$file" || fail "$b の署名が正しくありません"
  if codesign -d --entitlements - "$file" 2>/dev/null | grep -qE 'application-identifier|keychain-access-groups'; then
    fail "$b にアプリの権限が付いています（macOS が起動を拒否します）"
  fi
done

# 窓口は、入力が終われば 0 で終わる。中継は、manifest を出して終わる。
"$APP/Contents/MacOS/nohack-mcp" </dev/null >/dev/null || fail "nohack-mcp が起動できません（終了コード $?）"
"$APP/Contents/MacOS/nohack-native-host" manifest >/dev/null || fail "nohack-native-host が起動できません（終了コード $?）"

[ "$failed" = 0 ] && echo "OK: 同梱プログラムは起動できます"
exit "$failed"
