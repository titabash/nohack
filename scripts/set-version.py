#!/usr/bin/env python3
"""配布物の版を揃える。リリースの CI がタグから呼ぶ（手元で試すときも使える）。

    scripts/set-version.py 1.2.3 [--android-code 1020399]

書き換えるもの: ワークスペースの Cargo.toml、デスクトップの tauri.conf.json、拡張の manifest.json、
Android の apps/android/version.properties。プレリリース（1.2.3-beta.1）は、版に数字しか使えない所では
1.2.3 にする（拡張は version_name に元の表記を残す）。
"""
import json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def main() -> None:
    args = sys.argv[1:]
    if not args or not re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?", args[0]):
        sys.exit("使い方: set-version.py 1.2.3 [--android-code N]")
    version = args[0]
    core = version.split("-", 1)[0]
    code = None
    if "--android-code" in args:
        code = int(args[args.index("--android-code") + 1])

    cargo = ROOT / "Cargo.toml"
    text = cargo.read_text(encoding="utf-8")
    text, n = re.subn(r'(\[workspace\.package\]\s*\nversion = )"[^"]*"', rf'\1"{version}"', text, count=1)
    assert n == 1, "Cargo.toml の [workspace.package] version が見つかりません"
    cargo.write_text(text, encoding="utf-8")

    conf = ROOT / "apps/desktop/src-tauri/tauri.conf.json"
    data = json.loads(conf.read_text(encoding="utf-8"))
    data["version"] = version
    conf.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    manifest = ROOT / "apps/browser-extension/extension/manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["version"] = core
    if core != version:
        data["version_name"] = version
    else:
        data.pop("version_name", None)
    manifest.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    props = ROOT / "apps/android/version.properties"
    old = dict(l.split("=", 1) for l in props.read_text(encoding="utf-8").splitlines() if "=" in l) if props.exists() else {}
    props.write_text(f"versionName={version}\nversionCode={code if code is not None else old.get('versionCode', '1')}\n", encoding="utf-8")
    print(f"version {version}" + (f" (android {code})" if code is not None else ""))

if __name__ == "__main__":
    main()
