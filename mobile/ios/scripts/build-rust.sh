#!/bin/bash
# Build the Rust core for the platform Xcode is building, into
# build/rust/<platform>/libentrotunnel_ios.a. Run by the RustCore target; also
# usable by hand:  PLATFORM_NAME=iphonesimulator CONFIGURATION=Debug scripts/build-rust.sh
set -euo pipefail
cd "$(dirname "$0")/../rust"
# Xcode puts its toolchain's bare `cc` first in PATH; without SDKROOT (see below)
# it cannot link host build scripts. /usr/bin/cc finds the macOS SDK by itself.
export PATH="$HOME/.cargo/bin:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
command -v cargo >/dev/null || { echo "error: cargo not found; install Rust from https://rustup.rs"; exit 1; }

case "${PLATFORM_NAME:-iphonesimulator}" in
  iphoneos) TRIPLE=aarch64-apple-ios ;;
  iphonesimulator) TRIPLE=aarch64-apple-ios-sim ;;
  *) echo "error: unsupported platform $PLATFORM_NAME"; exit 1 ;;
esac
rustc --print target-libdir --target "$TRIPLE" | xargs test -d || {
  echo "error: missing Rust target; run: rustup target add $TRIPLE"; exit 1; }

# Xcode exports SDKROOT for the target platform, which breaks host build scripts.
unset SDKROOT
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

# Always optimized: an unoptimized core is ~10x larger and slow at crypto.
cargo build --release --lib --target "$TRIPLE" --locked
OUT="../build/rust/${PLATFORM_NAME:-iphonesimulator}"
mkdir -p "$OUT"
SRC="target/$TRIPLE/release/libentrotunnel_ios.a"
cmp -s "$SRC" "$OUT/libentrotunnel_ios.a" || cp "$SRC" "$OUT/libentrotunnel_ios.a"
