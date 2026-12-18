#!/usr/bin/env python3
"""リリースの配布物を集めて、決まった名前で置く。リリースの CI が使う。

    collect-release.py desktop <ターゲット> <版> <出力先>
    collect-release.py android - <版> <出力先>
    collect-release.py extension - <版> <出力先>
    collect-release.py manifest - <版> <配布物の置き場> --repo owner/name --tag v1.2.3

manifest は、デスクトップアプリの自動更新が読む latest.json と、全ファイルの SHA256SUMS.txt を作る。
"""
import datetime
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def one(pattern: str, base: Path) -> Path:
    found = sorted(base.glob(pattern))
    if len(found) != 1:
        sys.exit(f"{base}/{pattern} がちょうど 1 つではありません: {found}")
    return found[0]


def copy(src: Path, out: Path, name: str) -> None:
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, out / name)
    print(f"{name}  ({src.stat().st_size} bytes)")


def desktop(target: str, version: str, out: Path) -> None:
    bundle = ROOT / "target" / target / "release" / "bundle"
    if "windows" in target:
        setup = one("nsis/*-setup.exe", bundle)
        copy(setup, out, f"NoHack-{version}-windows-x64-setup.exe")
        copy(setup.with_name(setup.name + ".sig"), out, f"NoHack-{version}-windows-x64-setup.exe.sig")
        tools = [(ROOT / "apps/desktop/src-tauri/binaries" / f"{b}-{target}.exe", f"{b}.exe") for b in ("nohack-mcp", "nohack-native-host")]
        arch = "windows-x64"
    else:
        copy(one("dmg/*.dmg", bundle), out, f"NoHack-{version}-macos-universal.dmg")
        app = one("macos/*.app.tar.gz", bundle)
        copy(app, out, f"NoHack-{version}-macos-universal.app.tar.gz")
        copy(app.with_name(app.name + ".sig"), out, f"NoHack-{version}-macos-universal.app.tar.gz.sig")
        tools = [(ROOT / "apps/desktop/src-tauri/binaries" / f"{b}-{target}", b) for b in ("nohack-mcp", "nohack-native-host")]
        arch = "macos-universal"
    # AI の窓口と拡張の中継を、単体でも置く（アプリにも同梱している）。
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out / f"nohack-tools-{version}-{arch}.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for src, name in tools:
            info = zipfile.ZipInfo(name)
            info.external_attr = 0o755 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, src.read_bytes())
    print(f"nohack-tools-{version}-{arch}.zip")


def android(version: str, out: Path) -> None:
    apk = one("app/build/outputs/apk/release/*.apk", ROOT / "apps/android")
    copy(apk, out, f"NoHack-{version}-android.apk")


def extension(version: str, out: Path) -> None:
    src = ROOT / "apps/browser-extension/extension"
    out.mkdir(parents=True, exist_ok=True)
    name = f"NoHack-{version}-chrome-extension.zip"
    with zipfile.ZipFile(out / name, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(src.rglob("*")):
            if path.is_file() and not path.name.startswith("."):
                z.write(path, path.relative_to(src).as_posix())
    print(name)


def manifest(version: str, base: Path, repo: str, tag: str) -> None:
    url = f"https://github.com/{repo}/releases/download/{tag}"
    platforms = {}
    win = base / f"NoHack-{version}-windows-x64-setup.exe"
    if win.exists():
        platforms["windows-x86_64"] = {"signature": (base / (win.name + ".sig")).read_text(encoding="utf-8").strip(), "url": f"{url}/{win.name}"}
    mac = base / f"NoHack-{version}-macos-universal.app.tar.gz"
    if mac.exists():
        entry = {"signature": (base / (mac.name + ".sig")).read_text(encoding="utf-8").strip(), "url": f"{url}/{mac.name}"}
        platforms["darwin-aarch64"] = entry
        platforms["darwin-x86_64"] = entry
    notes = (ROOT / "scripts/release-notes.md").read_text(encoding="utf-8").strip() if (ROOT / "scripts/release-notes.md").exists() else ""
    latest = {
        "version": version,
        "notes": notes,
        "pub_date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platforms": platforms,
    }
    (base / "latest.json").write_text(json.dumps(latest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"latest.json: {sorted(platforms)}")
    lines = []
    for path in sorted(base.iterdir()):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
    (base / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 4:
        sys.exit(__doc__)
    kind, target, version, out = args[0], args[1], args[2], Path(args[3])
    if kind == "desktop":
        desktop(target, version, out)
    elif kind == "android":
        android(version, out)
    elif kind == "extension":
        extension(version, out)
    elif kind == "manifest":
        repo = args[args.index("--repo") + 1]
        tag = args[args.index("--tag") + 1]
        manifest(version, out, repo, tag)
    else:
        sys.exit(f"知らない種類: {kind}")


if __name__ == "__main__":
    main()
