#!/usr/bin/env bash
# Build libironcrypto_ffi.a for iOS devices and the arm64 simulator, and
# bundle both with the header and module map as ios/IronCryptoFFI.xcframework.
# Needs macOS with Xcode's command-line tools.
#
#   scripts/build-ios.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
out="${CARGO_TARGET_DIR:-$repo/target}"

for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    cargo build --manifest-path "$repo/Cargo.toml" -p ic-ffi --release --target "$target"
done

headers="$(mktemp -d)"
cp "$repo/crates/ic-ffi/include/ironcrypto_ffi.h" "$headers/"
cp "$here/ios/IronCryptoFFI/module.modulemap" "$headers/"

rm -rf "$here/ios/IronCryptoFFI.xcframework"
xcodebuild -create-xcframework \
    -library "$out/aarch64-apple-ios/release/libironcrypto_ffi.a" -headers "$headers" \
    -library "$out/aarch64-apple-ios-sim/release/libironcrypto_ffi.a" -headers "$headers" \
    -output "$here/ios/IronCryptoFFI.xcframework"
