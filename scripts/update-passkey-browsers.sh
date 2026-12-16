#!/bin/bash
# パスキーで「ページの場所」を名乗ってよいブラウザの一覧を、Android アプリに組み込み直す。
#   scripts/update-passkey-browsers.sh [ダウンロード済みの apps.json]
# 元は Google が公開している一覧。引数が無ければ、取りに行く。
# 開発用ビルド（userdebug）の署名は外す。製品版のブラウザだけを信じるため。
set -euo pipefail
cd "$(dirname "$0")/.."

SOURCE=https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json
out=apps/android/app/src/main/assets/passkey_privileged_apps.json
src="${1:-}"
if [ -z "$src" ]; then
  tmp="$(mktemp -d)"
  trap '/bin/rm -rf "$tmp"' EXIT
  src="$tmp/apps.json"
  curl -sS -f -L --max-time 60 -o "$src" "$SOURCE"
fi

mkdir -p "$(dirname "$out")"
python3 -I - "$src" "$out" <<'PY'
import json, re, sys

source, out = sys.argv[1], sys.argv[2]
apps = []
for app in json.load(open(source))["apps"]:
    if app.get("type") != "android":
        continue
    name = app["info"]["package_name"]
    if not re.fullmatch(r"[A-Za-z0-9_.]+", name):
        sys.exit(f"パッケージ名が正しくありません: {name!r}")
    signatures = []
    for s in app["info"]["signatures"]:
        if s.get("build") != "release":
            continue
        fingerprint = s["cert_fingerprint_sha256"]
        if not re.fullmatch(r"([0-9A-F]{2}:){31}[0-9A-F]{2}", fingerprint):
            sys.exit(f"署名の形が正しくありません: {name} {fingerprint!r}")
        signatures.append({"build": "release", "cert_fingerprint_sha256": fingerprint})
    if signatures:
        apps.append({"type": "android", "info": {"package_name": name, "signatures": signatures}})
if len(apps) < 20:
    sys.exit(f"一覧が少なすぎます（{len(apps)} 件）。元のファイルを確かめてください。")
with open(out, "w") as f:
    json.dump({"apps": apps}, f, indent=1)
    f.write("\n")
print(f"{out}: {len(apps)} 件")
PY
