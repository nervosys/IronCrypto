#!/usr/bin/env bash
#
# The build with the experimental information-theoretic constructions,
# `--cfg ic_experimental`: `ic_core::its` (the one-time-pad channel, its
# Wegman-Carter authentication and the Toeplitz extractor), the restriction
# to them, `ironcrypto::resilience` and `ic resilience`. See docs/RESILIENCE.md.
#
# A cfg rather than a Cargo feature, as for `ic_approved_only`: a feature that
# any dependency turned on would turn the code on for the whole build, and the
# ontology and self-tests, which report what the build contains, could not
# follow it. So nothing else in this repository's checks builds it, and it is
# checked here: clippy and the tests of the crates it touches, in their own
# target directory, because RUSTFLAGS is part of what Cargo fingerprints.
#
# A second pass adds `--cfg ic_information_only`, a build restricted to those
# constructions from its first instruction, and runs the test that needs it.
#
# In its own script so that scripts/check.sh and CI run the same steps.

set -euo pipefail

: "${CARGO_TARGET_DIR:=target}"
base_target="$CARGO_TARGET_DIR"
base_rustflags="${RUSTFLAGS:-}"
base_rustdocflags="${RUSTDOCFLAGS:-}"

export CARGO_TARGET_DIR="$base_target/experimental"
export RUSTFLAGS="$base_rustflags --cfg ic_experimental"
export RUSTDOCFLAGS="$base_rustdocflags --cfg ic_experimental"

packages=(-p ic-core -p ic-ontology -p ic-fips -p ironcrypto -p ic-cli)

echo "-- clippy, --cfg ic_experimental"
cargo clippy "${packages[@]}" --all-targets -- -D warnings
echo "-- tests, --cfg ic_experimental"
cargo test "${packages[@]}"

echo "-- restricted from the start, --cfg ic_experimental --cfg ic_information_only"
export RUSTFLAGS="$base_rustflags --cfg ic_experimental --cfg ic_information_only"
export RUSTDOCFLAGS="$base_rustdocflags --cfg ic_experimental --cfg ic_information_only"
cargo test -p ic-core --test resilience
