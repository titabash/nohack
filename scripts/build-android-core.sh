#!/bin/bash
# モバイル用コア（Rust）を Android 向けにビルドし、Kotlin の結び付けコードを作り直す。
#   scripts/build-android-core.sh [debug|release]
# 既定は arm64-v8a だけ。x86_64 も要るときは ABIS="arm64-v8a x86_64" を渡す。
set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."

profile="${1:-debug}"
flags=()
[ "$profile" = release ] && flags+=(--release)

SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* | sort -V | tail -1)}"
BIN="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin | head -1)"
# Keystore の鍵合意（ECDH）は Android 12（API 31）から。
API=31
out=apps/android/app/src/main/jniLibs

for abi in ${ABIS:-arm64-v8a}; do
  case "$abi" in
    arm64-v8a) target=aarch64-linux-android ;;
    x86_64) target=x86_64-linux-android ;;
    *) echo "unknown ABI: $abi" >&2; exit 2 ;;
  esac
  env_name="$(echo "$target" | tr 'a-z-' 'A-Z_')"
  cc="$BIN/${target}${API}-clang"
  # 16 KB ページの端末でも読み込めるように揃える。
  env "CARGO_TARGET_${env_name}_LINKER=$cc" \
      "CARGO_TARGET_${env_name}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
      "CC_${target//-/_}=$cc" "AR_${target//-/_}=$BIN/llvm-ar" \
    cargo rustc -p mobile-core --lib --target "$target" --crate-type cdylib ${flags[@]+"${flags[@]}"}
  mkdir -p "$out/$abi"
  "$BIN/llvm-strip" --strip-debug -o "$out/$abi/libmobile_core.so" "target/$target/$profile/libmobile_core.so"
  lib="target/$target/$profile/libmobile_core.so"
done

# 結び付けコードは、どの ABI のライブラリからでも同じものができる。
cargo run -q -p mobile-core --features bindgen --bin uniffi-bindgen -- generate \
  --library "$lib" --language kotlin --out-dir apps/android/Generated
