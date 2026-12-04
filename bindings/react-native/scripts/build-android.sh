#!/usr/bin/env bash
# Build libironcrypto_ffi.so, with the JNI entry points, for the Android ABIs
# the module ships, and copy each into android/src/main/jniLibs/<abi>/.
#
#   ANDROID_NDK_HOME=/path/to/ndk scripts/build-android.sh
#
# Release profile: the workspace sets panic = "abort", LTO and overflow
# checks. API level 24 is the minimum the module declares.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
: "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the NDK directory}"
api=24

case "$(uname -s)" in
    Linux) host=linux-x86_64; ext="" ;;
    Darwin) host=darwin-x86_64; ext="" ;;
    MINGW*|MSYS*|CYGWIN*) host=windows-x86_64; ext=".cmd" ;;
    *) echo "unknown host $(uname -s)" >&2; exit 1 ;;
esac
bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host/bin"

build() {
    local target="$1" clang="$2" abi="$3"
    local var
    var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_LINKER"
    export "$var=$bin/${clang}${api}-clang${ext}"
    cargo build --manifest-path "$repo/Cargo.toml" -p ic-ffi --features jni \
        --release --target "$target"
    mkdir -p "$here/android/src/main/jniLibs/$abi"
    cp "${CARGO_TARGET_DIR:-$repo/target}/$target/release/libironcrypto_ffi.so" \
        "$here/android/src/main/jniLibs/$abi/"
}

build aarch64-linux-android aarch64-linux-android arm64-v8a
build x86_64-linux-android x86_64-linux-android x86_64
