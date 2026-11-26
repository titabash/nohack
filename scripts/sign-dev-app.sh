#!/bin/bash
# 開発用に署名したデスクトップアプリを作る（macOS）。
#
# iCloud キーチェーンなど、署名とプロビジョニングプロファイルが要る機能を手元で試すためのもの。
# 配布用ではない（公証もしない）。
#
# 前提:
#   - キーチェーンに "Apple Development" の証明書がある
#   - この Mac を含む macOS 用の開発プロファイルがある
#     （~/Library/Developer/Xcode/UserData/Provisioning Profiles。Xcode の自動署名で作られる）
#
# 使い方: scripts/sign-dev-app.sh   → target/signed/NoHack.app
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUNDLE_ID="com.moontechnica.nohack"
OUT="$ROOT/target/signed"
APP="$OUT/NoHack.app"
PROFILES="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"

# この Mac で使える macOS 用の開発プロファイルを探し、チーム ID を読み取る。
# 1 行目にプロファイルのパス、2 行目にチーム ID を出す。
FOUND="$(python3 - "$PROFILES" "$BUNDLE_ID" <<'PY'
import datetime, glob, os, plistlib, subprocess, sys
profiles, bundle_id = sys.argv[1], sys.argv[2]
for path in sorted(glob.glob(os.path.join(profiles, "*.provisionprofile"))):
    try:
        data = subprocess.run(["security", "cms", "-D", "-i", path], capture_output=True, check=True).stdout
        p = plistlib.loads(data)
    except Exception:
        continue
    ent = p.get("Entitlements", {})
    team = (p.get("TeamIdentifier") or [""])[0]
    app_id = ent.get("com.apple.application-identifier", "")
    covers = app_id in (f"{team}.*", f"{team}.{bundle_id}")
    if "OSX" in p.get("Platform", []) and covers and p["ExpirationDate"] > datetime.datetime.now():
        print(path)
        print(team)
        break
PY
)"
PROFILE="$(printf '%s\n' "$FOUND" | sed -n 1p)"
TEAM="$(printf '%s\n' "$FOUND" | sed -n 2p)"
if [ -z "$PROFILE" ] || [ -z "$TEAM" ]; then
  echo "macOS 用の開発プロファイルが見つかりません。Xcode の自動署名で作成してください。" >&2
  exit 1
fi

echo "== 画面とアプリ本体をビルド"
(cd "$ROOT/apps/desktop/ui" && trunk build --release >/dev/null)
(cd "$ROOT" && cargo build -p desktop)

echo "== アプリの形にまとめる"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$ROOT/target/debug/desktop" "$APP/Contents/MacOS/desktop"
cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
<key>CFBundleName</key><string>NoHack</string>
<key>CFBundleDisplayName</key><string>NoHack</string>
<key>CFBundleExecutable</key><string>desktop</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>0.0.0</string>
<key>CFBundleShortVersionString</key><string>0.0.0</string>
</dict></plist>
PLIST

# 権限。チーム ID はプロファイルから取るので、リポジトリには入れない。
ENTITLEMENTS="$OUT/entitlements.plist"
cat > "$ENTITLEMENTS" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$TEAM.$BUNDLE_ID</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>com.apple.security.get-task-allow</key><true/>
<key>keychain-access-groups</key><array><string>$TEAM.$BUNDLE_ID</string></array>
</dict></plist>
PLIST

echo "== 署名"
codesign --force --sign "Apple Development" --entitlements "$ENTITLEMENTS" "$APP"
codesign --verify --strict "$APP"
echo "できました: $APP"
