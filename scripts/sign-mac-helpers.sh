#!/bin/bash
# 同梱するプログラム（nohack-mcp、nohack-native-host）を、権限（entitlements）なしで署名する（macOS の配布用）。
#
# この 2 つは、アプリとソケットで話すだけで、キーチェーンを使わない。アプリと同じ権限を付けると、
# プロビジョニングプロファイルを持てない単体のプログラムは、macOS が起動した瞬間に止める（exit 137）。
# Tauri の externalBin で同梱するとアプリの権限が付くので、macOS では externalBin を使わず、
# ここで署名したものを bundle.macOS.files で入れる（tauri.macos.release.conf.json。Tauri は署名し直さない）。
#
# 使い方: scripts/sign-mac-helpers.sh <署名の名前>   （先に scripts/build-sidecars.sh universal-apple-darwin）
#   "-" を渡すと、証明書なし（ad-hoc）で署名する（手元での形の確認用）。
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IDENTITY="${1:?署名の名前を渡してください}"
TIMESTAMP="--timestamp"; [ "$IDENTITY" = "-" ] && TIMESTAMP="--timestamp=none"
for b in nohack-mcp nohack-native-host; do
  file="$ROOT/apps/desktop/src-tauri/binaries/$b-universal-apple-darwin"
  codesign --force --options runtime "$TIMESTAMP" --identifier "$b" --sign "$IDENTITY" "$file"
  codesign --verify --strict "$file"
done
