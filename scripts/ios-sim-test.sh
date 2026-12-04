#!/usr/bin/env bash
#
# Run the workspace's tests inside an iOS simulator. macOS with Xcode only.
#
# NOT YET RUN: written on a machine with no Mac (docs/PLATFORMS.md). The iOS
# targets are cross-compiled and their compiled code is read by the
# constant-time gate there; nothing has executed on iOS. The first run of this
# script is the first iOS evidence, and anything it finds is a finding.
#
# What it establishes when it passes: the tests -- the self-tests, the vector
# suites, the property tests -- pass compiled for aarch64-apple-ios-sim and run
# by an Apple core under the simulator's iOS userland: Security.framework's
# SecRandomCopyBytes as the entropy source, sysctl `hw.optional.arm.FEAT_*` as
# the feature detection. The simulator runs the binary natively on the Mac's
# own core, so this is function on Apple silicon; it is not an iPhone, and
# says nothing about an A-series core's timing.
#
# Needs: macOS on Apple silicon, Xcode with an iOS simulator runtime, and
# `rustup target add aarch64-apple-ios-sim`.
#
# Usage:
#   scripts/ios-sim-test.sh                     # every crate
#   scripts/ios-sim-test.sh -p ic-fips          # anything cargo test takes
#   IC_IOS_SIM_DEVICE=<udid> scripts/ios-sim-test.sh
#
# Cargo runs each test binary through scripts/ios-sim-runner.sh, which hands
# it to `xcrun simctl spawn`. The simulator shares the Mac's filesystem, so
# the vector files and the source-reading tests find their paths as on the
# host, and no test is skipped.
#
# On a device (aarch64-apple-ios) a binary must be signed and run inside an
# app; this does not do that. `cargo build --target aarch64-apple-ios` builds
# the library for one, and an Xcode test target that links it is the way to
# run it there.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [ "$(uname -s)" != Darwin ]; then
    echo "needs macOS with Xcode: the iOS simulator runs only there" >&2
    exit 1
fi
if [ "$(uname -m)" != arm64 ]; then
    echo "needs Apple silicon: aarch64-apple-ios-sim binaries run natively on it" >&2
    exit 1
fi
if ! rustup target list --installed 2>/dev/null | grep -qx aarch64-apple-ios-sim; then
    echo "rustup target add aarch64-apple-ios-sim" >&2
    exit 1
fi

udid="${IC_IOS_SIM_DEVICE:-}"
if [ -z "$udid" ]; then
    # The first available iPhone of the newest iOS runtime installed.
    udid="$(xcrun simctl list devices available --json | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
runtimes = sorted((r for r in devices if ".iOS-" in r),
                  key=lambda r: [int(p) for p in r.rsplit(".iOS-", 1)[1].split("-")])
for runtime in reversed(runtimes):
    for d in devices[runtime]:
        if d.get("isAvailable") and d["name"].startswith("iPhone"):
            print(d["udid"])
            sys.exit(0)
')"
fi
if [ -z "$udid" ]; then
    echo "no available iPhone simulator; create one in Xcode, or set IC_IOS_SIM_DEVICE" >&2
    exit 1
fi
state="$(xcrun simctl list devices --json | python3 -c '
import json, sys
for ds in json.load(sys.stdin)["devices"].values():
    for d in ds:
        if d["udid"] == sys.argv[1]:
            print(d["state"])
' "$udid")"
booted_here=0
if [ "$state" != Booted ]; then
    xcrun simctl boot "$udid"
    booted_here=1
fi
trap '[ "$booted_here" -eq 1 ] && xcrun simctl shutdown "$udid" || true' EXIT

printf 'simulator    %s\n' "$(xcrun simctl list devices | grep "$udid" | sed 's/^ *//')"
printf 'macOS        %s on %s\n' "$(sw_vers -productVersion)" "$(sysctl -n machdep.cpu.brand_string)"
printf 'xcode        %s\n' "$(xcodebuild -version | head -1)"
printf 'rustc        %s\n' "$(rustc --version)"

export IC_IOS_SIM_UDID="$udid"
export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="$PWD/scripts/ios-sim-runner.sh"
if [ $# -eq 0 ]; then
    set -- --workspace
fi
cargo test --target aarch64-apple-ios-sim "$@"
