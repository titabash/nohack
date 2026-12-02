#!/bin/bash
# モバイル用コア（Rust）を iOS 向けにビルドし、Swift の結び付けコードを作り直す。
# Xcode のビルド前の手順から呼ばれる。手元でも実行できる。
#   scripts/build-ios-core.sh [simulator|device] [debug|release]
set -euo pipefail
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
# Xcode から呼ばれたときは、Xcode が設定する大量の環境変数がホスト向けのビルド（C のコンパイルなど）を
# 狂わせる。必要なものだけを残した環境で、自分を呼び直す。
if [ -n "${XCODE_VERSION_ACTUAL:-}" ]; then
  exec env -i HOME="$HOME" USER="${USER:-}" TMPDIR="${TMPDIR:-/tmp}" \
    PATH="$HOME/.cargo/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin" "$0" "$@"
fi
cd "$(dirname "$0")/.."

where="${1:-simulator}"
profile="${2:-debug}"
case "$where" in
  simulator) target=aarch64-apple-ios-sim ;;
  device) target=aarch64-apple-ios ;;
  *) echo "usage: $0 [simulator|device] [debug|release]" >&2; exit 2 ;;
esac
flags=()
[ "$profile" = release ] && flags+=(--release)

cargo build -p mobile-core --target "$target" ${flags[@]+"${flags[@]}"}
# 結び付けコードは、どのターゲットのライブラリからでも同じものができる。
cargo run -q -p mobile-core --features bindgen --bin uniffi-bindgen -- generate \
  --library "target/$target/$profile/libmobile_core.a" \
  --language swift --out-dir apps/ios/Generated
