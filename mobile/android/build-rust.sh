#!/usr/bin/env bash
# Build rust/ into <out>/<abi>/libentrotunnel_jni.so.
#
#   ./build-rust.sh <out-dir> [abi...]      # default: every supported ABI
#
# Called by the app's Gradle build. Needs only rustup's Android targets and an
# NDK: $ANDROID_NDK_HOME, or the newest one under the SDK.
set -euo pipefail
cd "$(dirname "$0")/rust"

OUT="${1:?usage: build-rust.sh <out-dir> [abi...]}"
shift
[ $# -gt 0 ] || set -- arm64-v8a armeabi-v7a x86_64
API=24 # keep in step with minSdk

# Gradle started from the Finder/Dock doesn't inherit the shell's PATH.
export PATH="$HOME/.cargo/bin:$PATH"

SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)}"
BIN="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin 2>/dev/null | head -1)"
[ -n "$BIN" ] || { echo "NDK not found; set ANDROID_NDK_HOME" >&2; exit 1; }

target_of() {
  case "$1" in
    arm64-v8a) echo aarch64-linux-android ;;
    armeabi-v7a) echo armv7-linux-androideabi ;;
    x86_64) echo x86_64-linux-android ;;
    *) echo "unsupported ABI: $1" >&2; exit 1 ;;
  esac
}

ARGS=()
for abi in "$@"; do
  t="$(target_of "$abi")"
  ARGS+=(--target "$t")
  # NDK compiler names say "armv7a" where Rust says "armv7".
  cc="$BIN/${t/armv7-/armv7a-}$API-clang"
  env="$(echo "$t" | tr a-z- A-Z_)"
  export "CARGO_TARGET_${env}_LINKER=$cc" "CC_${t//-/_}=$cc" "AR_${t//-/_}=$BIN/llvm-ar"
done
cargo build --release --locked --lib "${ARGS[@]}"

for abi in "$@"; do
  mkdir -p "$OUT/$abi"
  cp "target/$(target_of "$abi")/release/libentrotunnel_jni.so" "$OUT/$abi/"
done
