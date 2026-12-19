#!/bin/bash
# NoHack の Mac の自動入力の拡張（NoHackAutofill.appex）を作る（macOS）。
#
# ほかのパスワードマネージャーの「ほかのアプリに書き出す」で、書き出し先に NoHack を出すためのもの。
# アプリの Contents/PlugIns に入れる（tauri.macos.release.conf.json）。
#
# 使い方: scripts/build-mac-autofill.sh <版> [署名の名前 プロファイル チームID]
#   署名の 3 つを渡すと、Developer ID で署名する（配布用）。渡さなければ署名しない（形の確認用）。
#   できあがり: apps/desktop/src-tauri/plugins/NoHackAutofill.appex
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:?版を渡してください（例: 0.1.0）}"
IDENTITY="${2:-}"
PROFILE="${3:-}"
TEAM="${4:-}"
SRC="$ROOT/apps/desktop/macos"
OUT="$ROOT/apps/desktop/src-tauri/plugins"
WORK="$(mktemp -d)"
trap '/bin/rm -rf "$WORK"' EXIT

(cd "$SRC" && xcodegen generate --quiet)
xcodebuild -project "$SRC/NoHackMac.xcodeproj" -scheme NoHackAutofill -configuration Release \
  -derivedDataPath "$WORK/dd" ARCHS="arm64 x86_64" ONLY_ACTIVE_ARCH=NO \
  MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="$VERSION" \
  CODE_SIGNING_ALLOWED=NO build -quiet

mkdir -p "$OUT"
/bin/rm -rf "$OUT/NoHackAutofill.appex"
/bin/cp -R "$WORK/dd/Build/Products/Release/NoHackAutofill.appex" "$OUT/"
APPEX="$OUT/NoHackAutofill.appex"

if [ -n "$IDENTITY" ]; then
  : "${PROFILE:?プロファイルを渡してください}" "${TEAM:?チーム ID を渡してください}"
  /bin/cp -f "$PROFILE" "$APPEX/Contents/embedded.provisionprofile"
  cat > "$WORK/entitlements.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$TEAM.com.moontechnica.nohack.autofill</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>com.apple.security.app-sandbox</key><true/>
<key>com.apple.developer.authentication-services.autofill-credential-provider</key><true/>
</dict></plist>
PLIST
  codesign --force --options runtime --timestamp --sign "$IDENTITY" --entitlements "$WORK/entitlements.plist" "$APPEX"
  codesign --verify --strict "$APPEX"
fi
echo "できました: $APPEX"
