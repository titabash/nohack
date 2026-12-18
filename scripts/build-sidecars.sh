#!/bin/bash
# デスクトップアプリに同梱するプログラム（AI の窓口 nohack-mcp、拡張の中継 nohack-native-host）を作り、
# Tauri の externalBin の置き場（apps/desktop/src-tauri/binaries/<名前>-<ターゲット>）に置く。
#
# 使い方: scripts/build-sidecars.sh <ターゲット>   例: x86_64-pc-windows-msvc / universal-apple-darwin
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?ターゲットを指定してください}"
OUT="$ROOT/apps/desktop/src-tauri/binaries"
mkdir -p "$OUT"
BINS=(nohack-mcp nohack-native-host)
EXE=""; [[ "$TARGET" == *windows* ]] && EXE=".exe"

build() { cargo build --release --target "$1" -p nohack-mcp -p nohack-native-host --manifest-path "$ROOT/Cargo.toml"; }

if [ "$TARGET" = "universal-apple-darwin" ]; then
  build aarch64-apple-darwin
  build x86_64-apple-darwin
  # Tauri は universal を作るとき、アーキテクチャごとにビルドしてから束ねるので、3 つとも要る。
  for b in "${BINS[@]}"; do
    cp -f "$ROOT/target/aarch64-apple-darwin/release/$b" "$OUT/$b-aarch64-apple-darwin"
    cp -f "$ROOT/target/x86_64-apple-darwin/release/$b" "$OUT/$b-x86_64-apple-darwin"
    lipo -create -output "$OUT/$b-$TARGET" \
      "$ROOT/target/aarch64-apple-darwin/release/$b" "$ROOT/target/x86_64-apple-darwin/release/$b"
  done
else
  build "$TARGET"
  for b in "${BINS[@]}"; do
    cp -f "$ROOT/target/$TARGET/release/$b$EXE" "$OUT/$b-$TARGET$EXE"
  done
fi
ls -la "$OUT"
