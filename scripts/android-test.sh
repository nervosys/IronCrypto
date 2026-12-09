#!/usr/bin/env bash
#
# Build the workspace's test binaries for Android, push them to a device or
# emulator over adb, run them there, and total the results.
#
# Executed on an Android 16 QPR2 (API 36.1) x86_64 emulator (natively for
# x86_64-linux-android, and translated via libndk_translation.so for
# aarch64-linux-android); no physical phone has been tested yet
# (docs/PLATFORMS.md).
#
# What it establishes: the tests -- known-answer self-tests, vector suites,
# property tests -- pass when the code is compiled for Android and executed by
# that device's CPU and kernel, with bionic as the C library. What it does not
# establish: anything about timing. An arm64 binary run on an x86-64 emulator
# goes through the image's ARM translator (libndk_translation), which proves
# what the code computes and nothing about how long it takes; docs/PLATFORMS.md
# records which runs were native and which translated.
#
# Needs:
#   - the Android NDK, found from ANDROID_NDK_HOME, ANDROID_NDK_ROOT, or the
#     newest ndk/<version> under ANDROID_HOME, ANDROID_SDK_ROOT or the SDK's
#     default place on Windows, macOS and Linux;
#   - adb, on PATH or in the SDK's platform-tools;
#   - rustup target add aarch64-linux-android x86_64-linux-android;
#   - one device attached (`adb devices`), or ANDROID_SERIAL naming one.
#     A phone needs USB debugging on; nothing is installed, the binaries run
#     from /data/local/tmp and are removed afterwards.
#
# Usage:
#   scripts/android-test.sh                    # the device's own ABI, every crate
#   scripts/android-test.sh --target aarch64-linux-android
#   scripts/android-test.sh -p ic-fips -p ic-cipher
#   scripts/android-test.sh --features ic-cipher/aarch64-crypto,ic-hash/aarch64-crypto
#   scripts/android-test.sh --keep             # leave the files on the device
#
# The linker comes from the NDK through CARGO_TARGET_<TRIPLE>_LINKER, set
# here, so nothing machine-specific is written into the repository. API level
# 21 is the floor (ANDROID_API overrides it): Rust's own minimum, and the
# library calls nothing newer -- OS entropy is getrandom(2) through syscall(2),
# not bionic's API-28 wrapper.
#
# Tests that read the source tree (repository hygiene, the ontology's citations
# of its own docs) open paths fixed at compile time on the build machine, which
# do not exist on a phone. The 26 tests observed failing for that reason on the
# emulator are skipped by name below (pass IC_ANDROID_NO_SKIP=1 to run them).
# They run on every host build. Vector files are pushed and found through
# IC_TEST_VECTORS.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

target=""
keep=0
cargo_args=()
while [ $# -gt 0 ]; do
    case "$1" in
        --target) target="$2"; shift 2 ;;
        --keep) keep=1; shift ;;
        -p|--package|--features) cargo_args+=("$1" "$2"); shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

# --- the SDK, the NDK and adb ------------------------------------------------
sdk=""
for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" \
    "${LOCALAPPDATA:+$LOCALAPPDATA/Android/Sdk}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
    if [ -n "$d" ] && [ -d "$d" ]; then sdk="$d"; break; fi
done
ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$ndk" ] && [ -n "$sdk" ] && [ -d "$sdk/ndk" ]; then
    ndk="$sdk/ndk/$(ls "$sdk/ndk" | sort -V | tail -1)"
fi
if [ -z "$ndk" ] || [ ! -d "$ndk/toolchains/llvm/prebuilt" ]; then
    echo "Android NDK not found; set ANDROID_NDK_HOME" >&2
    exit 1
fi
host_tag="$(ls "$ndk/toolchains/llvm/prebuilt" | head -1)"
ndk_bin="$ndk/toolchains/llvm/prebuilt/$host_tag/bin"

adb="$(command -v adb || true)"
if [ -z "$adb" ] && [ -n "$sdk" ]; then
    for a in "$sdk/platform-tools/adb" "$sdk/platform-tools/adb.exe"; do
        if [ -x "$a" ]; then adb="$a"; break; fi
    done
fi
if [ -z "$adb" ]; then
    echo "adb not found; put platform-tools on PATH" >&2
    exit 1
fi
adb_() { MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "$adb" "$@"; }
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

devices="$(adb_ devices | tr -d '\r' | awk 'NR > 1 && $2 == "device" { print $1 }')"
if [ -z "${ANDROID_SERIAL:-}" ]; then
    count="$(printf '%s\n' "$devices" | grep -c . || true)"
    if [ "$count" -ne 1 ]; then
        echo "$count devices attached; attach one, or set ANDROID_SERIAL:" >&2
        printf '%s\n' "$devices" >&2
        exit 1
    fi
    ANDROID_SERIAL="$devices"
fi
export ANDROID_SERIAL
shell() { adb_ shell "$@" < /dev/null | tr -d '\r'; }

# --- what the device is --------------------------------------------------------
abi="$(shell getprop ro.product.cpu.abi)"
if [ -z "$target" ]; then
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android ;;
        x86_64) target=x86_64-linux-android ;;
        *) echo "device ABI $abi: no target for it here; pass --target" >&2; exit 1 ;;
    esac
fi
case "$target" in
    aarch64-linux-android) dev_abi=arm64-v8a ;;
    x86_64-linux-android) dev_abi=x86_64 ;;
    *) echo "unsupported target $target" >&2; exit 2 ;;
esac
translated=""
if [ "$dev_abi" != "$abi" ]; then
    bridge="$(shell getprop ro.dalvik.vm.native.bridge)"
    if ! shell getprop ro.product.cpu.abilist | tr ',' '\n' | grep -qx "$dev_abi"; then
        echo "device ($abi) cannot run $dev_abi binaries" >&2
        exit 1
    fi
    translated=" -- TRANSLATED by ${bridge:-a native bridge}: function evidence, not timing"
fi

sdk_ver="$(shell getprop ro.build.version.sdk)"
sdk_full="$(shell getprop ro.build.version.sdk_full)"
sdk_label="$sdk_ver"
if [ -n "$sdk_full" ] && [ "$sdk_full" != "$sdk_ver" ]; then
    sdk_label="$sdk_full"
fi
printf '=== device %s ===\n' "$ANDROID_SERIAL"
printf 'model        %s %s\n' "$(shell getprop ro.product.manufacturer)" "$(shell getprop ro.product.model)"
printf 'android      %s (API %s), build %s\n' "$(shell getprop ro.build.version.release)" \
    "$sdk_label" "$(shell getprop ro.build.fingerprint)"
printf 'kernel       %s\n' "$(shell uname -r)"
printf 'abi          %s (abilist %s)\n' "$abi" "$(shell getprop ro.product.cpu.abilist)"
printf 'running      %s%s\n' "$target" "$translated"
printf 'ndk          %s\n' "$(sed -n 's/^Pkg.Revision *= *//p' "$ndk/source.properties" 2>/dev/null)"
printf 'rustc        %s\n' "$(rustc --version)"

# --- build ---------------------------------------------------------------------
api="${ANDROID_API:-21}"
triple_env="$(printf '%s' "$target" | tr 'a-z-' 'A-Z_')"
linker="$ndk_bin/$target$api-clang"
if [ -f "$linker.cmd" ]; then linker="$linker.cmd"; fi
if [ ! -f "$linker" ]; then
    echo "no linker $linker (is API $api in this NDK?)" >&2
    exit 1
fi
export "CARGO_TARGET_${triple_env}_LINKER=$linker"

features=()
for ((k = 0; k < ${#cargo_args[@]}; k++)); do
    if [ "${cargo_args[$k]}" = --features ]; then
        features=(--features "${cargo_args[$((k + 1))]}")
    fi
done
if ! printf '%s\n' "${cargo_args[@]+"${cargo_args[@]}"}" | grep -qxE -- '-p|--package'; then
    cargo_args=(--workspace "${cargo_args[@]+"${cargo_args[@]}"}")
fi
logs="${IC_ANDROID_LOGS:-$(mktemp -d)}"
mkdir -p "$logs"
list="$logs/binaries.tsv"

# Cargo's JSON messages: the executables built, one per line, as
# "<name>\t<path>". Compiler diagnostics go to stderr as cargo prints them.
executables() {
    python -c '
import json, sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(newline="\n")
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable"):
        if m["profile"]["test"] or sys.argv[1] == "bin":
            print(m["target"]["name"] + "\t" + m["executable"])
    elif m.get("reason") == "compiler-message":
        sys.stderr.write(m["message"].get("rendered") or "")
' "$1"
}

printf '\n=== build ===\n'
cargo test --no-run --target "$target" "${cargo_args[@]}" --message-format=json \
    | executables test > "$list"
echo "$(wc -l < "$list") test binaries"
ic_exe="$(cargo build -p ic-cli --bin ic --target "$target" "${features[@]+"${features[@]}"}" --message-format=json \
    | executables bin | cut -f2 | tail -1)"

# --- push ----------------------------------------------------------------------
dir=/data/local/tmp/ironcrypto-test
shell rm -rf "$dir"
shell mkdir -p "$dir/bin"
printf '\n=== push ===\n'
adb_ push "$(native testvectors)" "$dir/" > /dev/null
while IFS=$'\t' read -r -u 3 name exe; do
    adb_ push "$(native "$exe")" "$dir/bin/$(basename "$exe")" < /dev/null > /dev/null
done 3< "$list"
adb_ push "$(native "$ic_exe")" "$dir/bin/ic" > /dev/null
shell chmod 755 "$dir/bin/*"
echo "pushed to $dir; logs in $logs"

# --- the module's own self-tests, as an app would see them ----------------------
# `ic selftest` runs the power-on self-test: every known-answer test
# (ic_fips TEST_COUNT of them) and the integrity check. `ic rand` draws
# from the DRBG, seeded from the OS entropy source. `ic capabilities` says
# which backends this CPU selected.
printf '\n=== ic selftest, capabilities, rand ===\n'
selftest_ok=1
shell "$dir/bin/ic selftest --json" > "$logs/selftest.json" || selftest_ok=0
python -c '
import json, sys
r = json.load(open(sys.argv[1]))
failed = [o["algorithm"] for o in r["outcomes"] if not o["passed"]]
print("self-tests  %d passed, %d failed; integrity check %s; all passed %s"
      % (r["passed"], r["failed"], "passed" if r["integrityCheck"] else "FAILED", r["allPassed"]))
if failed:
    print("failed:", ", ".join(failed))
sys.exit(0 if r["allPassed"] and r["integrityCheck"] else 1)
' "$(native "$logs/selftest.json")" || selftest_ok=0
shell "$dir/bin/ic capabilities --json" > "$logs/capabilities.json"
python -c '
import json, sys
c = json.load(open(sys.argv[1]))
print("backend     %s (module %s)" % (c["backend"], c["moduleState"]))
print("present     " + ", ".join(x["id"] for x in c["capabilities"] if x["present"]))
' "$(native "$logs/capabilities.json")"
random="$(shell "$dir/bin/ic rand 32")"
printf 'rand 32     %s\n' "$random"
if ! printf '%s' "$random" | grep -qxE '[0-9a-f]{64}'; then
    echo "ic rand did not return 32 random bytes" >&2
    selftest_ok=0
fi

# Tests that read the build machine's source tree; see the header. Each one
# was observed failing on the Android 16 QPR2 (API 36.1) emulator solely
# because the workspace source tree is not on the device (and runs on every
# host build). Set IC_ANDROID_NO_SKIP=1 to run them too.
skips=(
    # ic-core/tests/avx512_clobbers.rs: scans workspace .rs files
    --skip undeclared_avx512_writes_are_never_inlined
    # ic-ontology/src/{frameworks,standards}.rs: checks repo paths
    --skip frameworks::tests::evidence_points_at_real_files
    --skip standards::tests::every_met_requirement_points_at_code_that_exists
    # ironcrypto/tests/api_hygiene.rs: parses workspace Rust sources
    --skip fixed_base_multiplication_goes_through_its_funnel
    --skip key_holding_types_do_not_derive_debug_or_equality
    --skip public_predicates_cannot_be_ignored
    --skip secret_bearing_types_wipe_on_drop
    # ironcrypto/tests/examples_compile.rs: checks crates/<name> dirs on disk
    --skip no_example_names_a_crate_that_no_longer_exists
    # ironcrypto/tests/dit_coverage.rs: parses workspace Rust sources
    --skip every_armv8_kernel_call_runs_under_the_dit_guard
    # ic-ffi/tests/header.rs: reads include/ironcrypto_ffi.h & Kotlin bindings
    --skip every_header_constant_is_the_rust_constant
    --skip every_header_function_is_the_rust_function
    --skip every_kotlin_external_is_a_jni_entry_point
    --skip the_comparison_notices_a_changed_declaration
    # ironcrypto/tests/rules_agree.rs: reads AGENTS.md & ironcrypto/src/lib.rs
    --skip agents_md_lists_every_intent
    --skip agents_md_lists_the_shipped_rules
    --skip the_crate_documentation_lists_the_shipped_rules
    # ironcrypto/tests/provenance.rs: reads docs/FIPS.md
    --skip available_algorithms_are_not_described_as_unverified
    --skip experimental_algorithms_are_recorded_as_unverified
    --skip the_document_does_not_claim_validation
    # ic-cli/src/{sbom,main}.rs: reads Cargo.toml, workflows, README.md, docs/
    --skip sbom::tests::ci_and_the_local_gate_run_the_same_checks
    --skip sbom::tests::every_crate_publishes_together
    --skip sbom::tests::every_std_feature_reaches_every_dependency_that_has_one
    --skip sbom::tests::no_crate_documents_a_status_the_ontology_contradicts
    --skip sbom::tests::the_bill_of_materials_matches_the_workspace
    --skip sbom::tests::the_declared_licence_is_the_workspace_licence
    --skip tests::documented_output_is_what_the_commands_print
)
if [ "${IC_ANDROID_NO_SKIP:-0}" = 1 ]; then
    skips=()
fi

# --- run -----------------------------------------------------------------------
passed=0 failed=0 ignored=0 filtered=0 binaries=0 bad="" unexercised=0
while IFS=$'\t' read -r -u 3 name exe; do
    base="$(basename "$exe")"
    log="$logs/$base.log"
    printf '\n=== %s (%s) ===\n' "$name" "$base"
    shell "cd $dir && IC_TEST_VECTORS=$dir/testvectors RUST_BACKTRACE=1 ./bin/$base --show-output ${skips[*]+"${skips[*]}"} 2>&1; echo \"exit=\$?\"" \
        > "$log"
    grep -E "^test result:|^test .* FAILED$|panicked|^exit=" "$log" || true
    status="$(sed -n 's/^exit=//p' "$log" | tail -1)"
    while read -r p f i fl; do
        passed=$((passed + p)) failed=$((failed + f)) ignored=$((ignored + i)) filtered=$((filtered + fl))
    done < <(sed -n 's/^test result: [A-Za-z]*\. \([0-9]*\) passed; \([0-9]*\) failed; \([0-9]*\) ignored; [0-9]* measured; \([0-9]*\) filtered out.*/\1 \2 \3 \4/p' \
        "$log")
    # A backend test that found its instructions absent says so and passes;
    # counted, so a pass that never reached the backend is visible.
    n="$(grep -cE "not exercised|extension not available|skipping" "$log" || true)"
    unexercised=$((unexercised + n))
    binaries=$((binaries + 1))
    if [ "$status" != 0 ]; then
        bad="$bad $name"
    fi
done 3< "$list"

if [ "$keep" -eq 0 ]; then
    shell rm -rf "$dir"
fi

printf '\n=== %s on %s (API %s)%s ===\n' "$target" "$ANDROID_SERIAL" \
    "$sdk_label" "$translated"
printf 'self-tests: %s\n' "$([ "$selftest_ok" -eq 1 ] && echo passed || echo FAILED)"
printf '%d test binaries: %d passed, %d failed, %d ignored, %d filtered out\n' \
    "$binaries" "$passed" "$failed" "$ignored" "$filtered"
printf '%d lines reporting a backend not exercised\n' "$unexercised"
printf 'logs: %s\n' "$logs"
if [ -n "$bad" ] || [ "$selftest_ok" -ne 1 ]; then
    printf 'FAILED:%s\n' "$bad" >&2
    exit 1
fi
