# Platforms

What each target has been shown to do, and by what. "Built" means the
compiler accepted it. "Gated" means `scripts/check-ct.py` read its compiled
probes (docs/CONSTANT_TIME.md). "Executed" means a test binary ran, and the
entry says where and how. Anything not listed under a target was not
verified on it.

## Phones

Four targets, for an Android or iOS app (IronChat's messenger first). All
four build with and without `std`, and all four are gated. None has
executed: no test binary has run on Android or on iOS, on a device, an
emulator or a simulator. The run scripts are written and not yet run.

| Target | Built | Gated | Executed |
| --- | --- | --- | --- |
| `x86_64-linux-android` | `std` and `no_std` | 247 probes, 0 failures | **not executed**; `scripts/android-test.sh` is written for it, not yet run |
| `aarch64-linux-android` | `std` and `no_std`; ARMv8 backends | 68 probes, 0 failures | **not executed**; `scripts/android-test.sh` is written for it, not yet run |
| `aarch64-apple-ios` | `std` and `no_std`; ARMv8 backends | 68 probes, 0 failures | **not executed**: no Mac, no device |
| `aarch64-apple-ios-sim` | `std` and `no_std`; ARMv8 backends | 68 probes, 0 failures | **not executed**: no Mac; `scripts/ios-sim-test.sh` is written for one, not yet run |

Toolchain: rustc 1.100.0; Android NDK r27c (27.2.12479018), linking at API
level 21. `scripts/check.sh` builds all four on every full run, and
`check-ct.py` requires them, so a machine without the targets fails the
gate rather than skipping it:

    rustup target add aarch64-linux-android x86_64-linux-android aarch64-apple-ios aarch64-apple-ios-sim

### What is platform-specific

Nothing else in the library depends on the OS. Three things do:

- **OS entropy** (`ic_core::entropy`, under `ic_drbg::Rng::from_os`).
  - Android uses the `getrandom(2)` system call through `syscall(2)`. It
    blocks until the kernel pool is initialised and needs no file
    descriptor. bionic's own `getrandom` wrapper is not used, because it
    exists only from API 28. Where the call is missing (ENOSYS, before
    Linux 3.17) or a seccomp policy refuses it (EPERM), `/dev/urandom` is
    used instead. A test, `android_uses_the_system_call`, fails if Android
    ever takes the fallback. It runs only on Android, so it has not yet run.
  - iOS (and tvOS, watchOS, visionOS) uses `SecRandomCopyBytes`, which links
    Security.framework. Apple documents that call for apps. `getentropy` is
    in libSystem too, but App Store submissions have been rejected over it,
    which is why the getrandom crate moved off it on iOS.
  - macOS keeps `/dev/urandom`.
- **CPU features** (`ic_core::cpu`), detected by `std::arch::is_aarch64_feature_detected!`.
  - On Android, `std` reads `getauxval(AT_HWCAP)`, and it knows the
    Exynos 9810's mismatched cores.
  - On iOS, `std` reads `sysctlbyname("hw.optional.arm.FEAT_*")`.
  - Nothing in this repository reads `/proc/cpuinfo`.
  - The iOS targets' baseline already includes AES and SHA-2, so their
    detection folds to a constant.
- **`PSTATE.DIT`** (`ic_core::dit`). It is set around the ARMv8 backends
  where `cpu::has_dit()` says the core has FEAT_DIT. On Android and iOS that
  is a run-time answer from the same detection: the auxv bit, or
  `hw.optional.arm.FEAT_DIT`. Neither iOS target has `dit` in its compiled
  baseline (apple-a7), so a `no_std` iOS build never sets the mode. Whether
  a given iPhone reports FEAT_DIT was not observed: nothing has run on one.

Android needs no `.cargo/config.toml`. The NDK's clang is the linker only
for binaries (tests, `ic`), and `scripts/android-test.sh` sets
`CARGO_TARGET_<TRIPLE>_LINKER` itself. To link by hand:

    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/<host>/bin/aarch64-linux-android21-clang
    export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/<host>/bin/x86_64-linux-android21-clang

On Windows the wrappers are `.cmd` files, and cargo runs them as they are.
A library dependency (an app's `cdylib` or `staticlib`) needs only what the
app's own build already sets.

### Android

Built and gated, not executed. No Android emulator or device was used for
this record, so nothing here has run on bionic or on an Android kernel.

- **`x86_64-linux-android`.** `cargo build --workspace --lib`,
  `cargo clippy --workspace --lib -- -D warnings` and the `no_std` facade
  build. The compiled probes were read: 247 probes, 0 failures.
- **`aarch64-linux-android`.** The same, plus the ARMv8 backends build.
  68 probes, 0 failures.
- **Test code.** It type-checks for `x86_64-linux-android`
  (`cargo check --workspace --tests --target x86_64-linux-android`, which
  needs no linker; type-checking is not running). For
  `aarch64-linux-android` it does not yet: an X448 test in `ic-ec` that
  needs the x86-64 assembly is not gated to x86-64, so `ic-ec`'s tests fail
  to compile on every aarch64 target, Linux and iOS included. Until that is
  fixed, `scripts/android-test.sh` cannot build for arm64.

`scripts/android-test.sh` is written for this, and has not yet run. It
builds the test binaries and `ic` with the NDK's clang as the linker,
pushes them over adb to `/data/local/tmp`, runs `ic selftest`,
`ic capabilities`, `ic rand 32` and every test binary there, totals the
results, and removes the files. It says when an arm64 binary ran translated
on an x86-64 emulator image, through its native bridge: that is evidence of
what the code computes, not of how long it takes. With one emulator or
phone attached (USB debugging on):

    rustup target add aarch64-linux-android x86_64-linux-android
    scripts/android-test.sh                    # the device's own ABI
    scripts/android-test.sh --target aarch64-linux-android
    scripts/android-test.sh -p ic-fips

Its list of tests to skip is empty. Tests that read the build machine's
source tree will fail on a device for that reason alone, and the first run
shows which they are; each is listed then, and not before. That run is the
first Android evidence, and what it finds should be recorded here.

Not verified on Android, at all:

- that `getrandom(2)` through `syscall(2)` links and returns bytes, and
  that the `/dev/urandom` fallback is not taken;
- that the `getauxval` detection reports what the backends expect;
- that DIT is set on a core with FEAT_DIT;
- the self-tests;
- the vector suites;
- any timing.

### iOS

Built and gated, never executed. No Mac was available. The simulator runs
only on macOS, and a device needs a signed app. So:

- **`aarch64-apple-ios`.** `cargo build --workspace --lib` and the
  `no_std` facade build, the ARMv8 backends included. The compiled probes
  were read: 68 probes, 0 failures. Mach-O is translated for the checker by
  `macho_to_elf`, and NEON is printed in generic syntax.
- **`aarch64-apple-ios-sim`.** The same. The test code does not yet
  type-check for it, for the `ic-ec` reason given under Android, so
  `scripts/ios-sim-test.sh` would stop at the build. That script boots a
  simulator and runs `cargo test --target aarch64-apple-ios-sim` through
  `scripts/ios-sim-runner.sh`, which hands each test binary to
  `xcrun simctl spawn`. The simulator shares the Mac's filesystem, so the
  vector files and the source-reading tests find their paths and no test
  is skipped. On an Apple-silicon Mac with Xcode:

      rustup target add aarch64-apple-ios-sim
      scripts/ios-sim-test.sh              # or: scripts/ios-sim-test.sh -p ic-fips

  This is untested. Its first run is the first iOS evidence, and what it
  finds should be recorded here.

Not verified on iOS, at all:

- that `SecRandomCopyBytes` links and returns bytes;
- that the sysctl detection reports what the backends expect;
- that DIT is set on a core with FEAT_DIT;
- the self-tests;
- the vector suites;
- any timing.

A simulator run would settle all of these except timing, and only for the
Mac's core, not an A-series one.

### The ARMv8 backends on phones

The ARM AES, PMULL GHASH and SHA-2 backends are off by default. With the
`ic-cipher/aarch64-crypto` and `ic-hash/aarch64-crypto` features on, and
`std`, they are chosen at run time where `ic_core::cpu` reports the
extension. On the three aarch64 phone targets:

- **Built.** `scripts/check.sh` builds `ic-cipher` and `ic-hash` with both
  features for each, on every full run.
- **Gated.** Their probes are among the 68 read on each target. The
  three loops were read in the iOS output and have the linux-gnu shapes
  (docs/CONSTANT_TIME.md, "The phones").
- **Not executed** on any phone, emulator or simulator. Away from the
  phones, `scripts/test-aarch64.sh` runs them under QEMU on Linux; that is
  not a phone, and says nothing about an Android or Apple core.
