#!/usr/bin/env bash
#
# Cargo's runner for aarch64-apple-ios-sim: run one test binary in the
# simulator scripts/ios-sim-test.sh booted. See that script; NOT YET RUN.
#
# `simctl spawn` passes the child only the variables named SIMCTL_CHILD_<name>,
# so the ones the tests read -- CARGO_MANIFEST_DIR for the vector files, IC_*
# for the slow suites, RUST_* for backtraces -- are forwarded under that
# prefix. The child's working directory is not cargo's; the tests find their
# files from CARGO_MANIFEST_DIR or fixed paths, not from it.

set -euo pipefail

while IFS='=' read -r name _; do
    case "$name" in
        CARGO_*|IC_*|RUST_*) export "SIMCTL_CHILD_$name=${!name}" ;;
    esac
done < <(env)

exe="$1"
shift
exec xcrun simctl spawn "${IC_IOS_SIM_UDID:-booted}" "$exe" "$@"
