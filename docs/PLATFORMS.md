# Platforms

What each target has been shown to do, and by what. "Built" means the
compiler accepted it. "Gated" means `scripts/check-ct.py` read its compiled
probes (docs/CONSTANT_TIME.md). "Executed" means a test binary ran, and the
entry says where and how. Anything not listed under a target was not
verified on it.

## Phones

Four targets, for an Android or iOS app (IronChat's messenger first). All
four build with and without `std`, and all four are gated. Both Android
targets have executed on an Android 16 QPR2 (API 36.1) x86_64 emulator
(`x86_64-linux-android` natively; `aarch64-linux-android` translated via
`libndk_translation.so`). Neither Android target has run on a physical
phone, and neither iOS target has executed anywhere.

| Target | Built | Gated | Executed |
| --- | --- | --- | --- |
| `x86_64-linux-android` | `std` and `no_std` | 324 probes, 0 failures | **emulator (native, 2026-12-10)**: Android 16 QPR2 (API 36.1) x86_64 emulator; 159/159 self-tests + integrity, 124 test binaries (2,285 passed, 0 failed, 51 ignored, 26 source-tree skipped) plus 15 release-mode `std`/`no_std` residue and stack-scrub binaries (33 passed, 0 failed); no physical phone |
| `aarch64-linux-android` | `std` and `no_std`; ARMv8 backends | 107 probes, 0 failures | **emulator (translated, 2026-12-10)**: same API 36.1 x86_64 emulator via `libndk_translation.so`; default features 159/159 self-tests + integrity, 124 test binaries (2,110 passed, 0 failed, 38 ignored, 26 source-tree skipped); with `aarch64-crypto` 10 test binaries across `ic-core`/`ic-cipher`/`ic-hash`/`ic-fips` (308 passed, 0 failed, 3 ignored, 1 skipped; ARMv8 AES and PMULL GHASH exercised, SHA-2 and DIT absent); function evidence only, no arm64 CPU or physical phone |
| `aarch64-apple-ios` | `std` and `no_std`; ARMv8 backends | 107 probes, 0 failures | **not executed**: no Mac, no device |
| `aarch64-apple-ios-sim` | `std` and `no_std`; ARMv8 backends | 107 probes, 0 failures | **not executed**: no Mac; `scripts/ios-sim-test.sh` is written for one, not yet run |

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
    ever takes the fallback. It passed on both `x86_64-linux-android` and
    `aarch64-linux-android` (translated) on the Android 16 QPR2 (API 36.1)
    emulator (2026-12-08, 2026-12-09, and 2026-12-10).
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

Built, gated, and executed on an Android emulator (2026-12-08; re-verified
2026-12-09 on `integrate-0.9b` `e25ff3e` plus the two `ic-mldsa` fixes below;
re-verified 2026-12-10 after 0.10.0 Wave 1 changes on `integrate-0.10a`
`7e22baa`, and 2026-12-10/11 after Waves 2-4 on `integrate-0.10d` `77d2d5f`
plus the three fixes below); **no physical phone** has been tested.

Emulator environment: Android 16 QPR2 (API 36.1), system image
`system-images/android-36.1/google_apis_playstore/x86_64/`, model
`Google sdk_gphone64_x86_64`, build
`google/sdk_gphone64_x86_64/emu64xa:16/BE4B.251210.005/14574095:user/release-keys`,
kernel `6.12.38-android16-5-gbb9513914902-ab13996879`, Android Emulator
`37.1.11.0`, on an `AMD Ryzen 9 9900X 12-Core Processor` host, built with
`rustc 1.100.0` (`0ef1bc386 2026-11-09`) and Android NDK r27c (`27.2.12479018`)
linking at API level 21.

- **`x86_64-linux-android` (native on the emulator).** `cargo build --workspace --lib`,
  `cargo clippy --workspace --lib -- -D warnings`, the `no_std` facade
  build, and 324 constant-time probes (66 checked for cleared vector
  registers, 0 failures). Executed via `scripts/android-test.sh`:
  - `ic selftest`: 159 passed, 0 failed; integrity check passed.
  - `ic capabilities`: `hardware-accelerated` (`fastBulkSymmetric: true`,
    `fips-validated: false`); the emulator exposes the host CPU's x86-64
    extensions (AES-NI, PCLMULQDQ, AVX2, BMI2+ADX, SHA-NI, VAES, VPCLMULQDQ,
    AVX-512VL/IFMA), selecting `aes Aesni, ghash carry-less`, `chacha20 Zmm`,
    `poly1305` AVX2/IFMA, `sha-256 SHA-NI`, `sha-512 AVX2 with BMI2`, and
    `keccak x4 AVX-512VL`.
  - `ic rand 32`: returned 32 random bytes from `ic_drbg`;
    `ic_core::entropy::tests::android_uses_the_system_call` passed,
    confirming `getrandom(2)` through `syscall(2)` succeeded without falling
    back to `/dev/urandom`.
  - Workspace tests: all 124 test binaries across all 26 crates exited 0 —
    **2,285 passed, 0 failed, 51 ignored, 26 filtered out** (plus `ic-ec`'s
    harness-less `cold_tables` binary, which exited 0; 0 lines reporting an
    unexercised backend with `--show-output`). Covers the 0.10.0 Wave 1
    changes (`ic-mldsa` held-matrix PCT and AVX2 rounding/packing, `ic-mlkem`
    AVX2 `decode_decompress`/`byte_encode` and scheduled paths, `ic-ec` fused
    251-step X25519 ladder, DAG-scheduled projective P-256 IFMA, and P-521
    IFMA, `ic-cipher` short-message ChaCha20-Poly1305, and `ic-rsa` fused
    dual 1024-bit IFMA window kernel and AVX-512F `select`), along with all
    `vregs` vector-residue, `stack_scrub`, Base64url, `ic-json`, NIST EC
    keygen/verify, `ic-mldsa` `PreparedSigningKey` ACVP + Wycheproof, and
    `ic-hpke` suites.
  - Release-mode residue and stack-scrub checks (`--release --target
    x86_64-linux-android`) across the five Wave 1 modified crates (`ic-mldsa`,
    `ic-mlkem`, `ic-ec`, `ic-cipher`, `ic-rsa`): 15 test binaries exited 0 —
    **33 passed, 0 failed** (25 `std` tests covering `no_std_residue`
    release-only dead-stack scans for `ic-mldsa` and `ic-rsa`, `ecdsa_residue`,
    `stack_scrub` including `ic-mlkem`'s deep 64 KiB release
    `keygen_deterministic` window, and `--lib` `vregs` residue and short
    ChaCha20 wipe tests; plus 8 `--no-default-features` tests covering
    `ic-mldsa` `no_std_residue`, `ic-ec` `no_std_residue` and `ecdsa_residue`,
    and `ic-rsa` `no_std_residue`).
- **`aarch64-linux-android` (translated on the same API 36.1 x86_64 emulator).**
  The same build, `clippy --lib`, and `no_std` checks, plus the ARMv8 backends
  build and 107 constant-time probes (0 failures). Executed via
  `scripts/android-test.sh --target aarch64-linux-android`, where standalone
  arm64 ELF binaries ran through `libndk_translation.so`
  (`ndk_translation_program_runner_binfmt_misc_arm64`) — **function evidence
  only, not timing or native arm64 CPU behaviour**:
  - Default features (`aarch64-crypto` off): `ic selftest` 159 passed,
    0 failed, integrity check passed; `ic capabilities` reported
    `portable-constant-time` (`fips-validated: false`); `ic rand 32` and
    `android_uses_the_system_call` passed; all 124 test binaries across all
    26 crates exited 0 — **2,110 passed, 0 failed, 38 ignored, 26 filtered
    out** (plus `cold_tables` exited 0; 0 unexercised backend lines).
  - With `--features ic-cipher/aarch64-crypto,ic-hash/aarch64-crypto` on
    `ic-core`, `ic-cipher`, `ic-hash`, `ic-fips`: `ic selftest` 159 passed,
    0 failed, integrity check passed; `ic capabilities` reported
    `hardware-accelerated` (`fips-validated: false`, `aes-gcm default path:
    aes Armv8, ghash carry-less`); 10 test binaries exited 0 — **308 passed,
    0 failed, 3 ignored, 1 filtered out**, with **2 lines reporting a backend
    not exercised**. Probing `getauxval(AT_HWCAP)` under
    `libndk_translation.so` returned `0x19b` (`FP | ASIMD | AES | PMULL |
    CRC32 | ATOMICS`, `AT_HWCAP2 = 0x0`): ARMv8 AES and PMULL GHASH
    executed and passed under translation, whereas `FEAT_SHA2`,
    `FEAT_SHA512`, and `FEAT_DIT` were not advertised, so ARMv8 SHA-256 and
    SHA-512 fell back to portable (not exercised) and `ic_core::dit::Guard`
    was inert.
- **What the Android runs found and fixed.** Running the full workspace on
  Android uncovered genuine issues on bionic and in the test harness:
  - In unoptimised builds, `<[u8] as ic_core::Zeroize>::zeroize` moved its
    40-byte `ChunksExactMut` iterator through `memcpy` in `into_remainder`,
    and bionic's 40-byte `memcpy` loaded its overlapping tail (ending in
    `chunk_size = 8`) into `xmm2`, leaving `0x8` in `ymm2[1]` whenever a
    wipe ran on drop after `vregs::Wipe` (`ic-cipher` XTS/ChaCha/Poly1305
    and `ic-mldsa` signing). Rewriting `<[u8] as Zeroize>::zeroize` as an
    indexed loop over 8-byte volatile stores removed the iterator copy.
  - `ccm_seal`/`ccm_open` and `Ocb::seal`/`Ocb::open` in `ic-cipher` lacked
    an outer `vregs::Wipe` guard (unlike `gcm`, `gcm_siv`, and `siv`),
    leaving post-block-cipher iterator residue (`0x10`) in `ymm2`; both now
    hold `vregs::Wipe`.
  - Four `vregs::residue_after` tests (`ic-ec` Ed25519/X25519 and `ic-kdf`
    Argon2) wrote their outputs into `std::thread_local!` *after* the crypto
    call; on Android API 21, emulated TLS (`pthread_getspecific`) left
    bionic's `pthread_key_t` (`0x800000XX00000000`) in `xmm2[1]`. They now
    pass `&mut out` via `residue_after`'s `ctx` pointer.
  - `ic-mldsa` `PreparedSigningKey::new` and `new_streamed` now hold an
    outer `vregs::Wipe` guard (dropped after `ScrubOnDrop`), and
    `sign::tests::operations_leave_no_vector_residue` inspects the returned
    `Result<PreparedSigningKey, Error>` in place rather than moving the
    ~17 KiB key out through `.unwrap()` after `new` returns — on Android
    bionic, moving the key via `memcpy` refilled `xmm0`/`xmm1`/`xmm5`/`xmm6`/
    `xmm7` with secret NTT coefficients after `new`'s wipe had already run
    (confirmed by break-checking without `vregs::Wipe` on the emulator).
  - Four bundled vector tests (`ic-kdf` SSH `ssh.rsp`, `ic-mldsa` and
    `ic-mlkem` IronProof NTT reference JSON, and `ic-mldsa`
    `prepared_signing_vectors.rs`) ignored `IC_TEST_VECTORS`; all four now
    honour it and execute on Android.
  - `scripts/android-test.sh` needed Git Bash path-conversion guards for
    `adb`, Unix newlines from Python on Windows, stdin redirection on
    `adb shell` so the binary loop runs past the first test binary, unique
    per-binary log names, and `--show-output` so the unexercised-backend
    counter actually sees passing tests' notices.
  - The 2026-12-10 `integrate-0.10a` (`7e22baa`) re-verification passed with
    zero failures across all three `scripts/android-test.sh` runs and the
    release-mode `std`/`no_std` residue and stack-scrub checks, requiring no
    code changes.
  - The `integrate-0.10d` (`77d2d5f`) re-verification failed three tests in
    the release-mode residue run (`x86_64-linux-android`, System V AMD64),
    each fixed and then passing:
    - `ic-cipher`'s AES-NI CTR paths (`ctr_be_xor`, `ctr_le32_xor`,
      `ctr32_xor`, `ctr32_xor_enc`) held the counter block's words live
      across `ctr_run`'s tail `memcpy`/`zeroize`, which spilled them to dead
      stack (`gcm::tests::no_path_leaves_the_nonce_in_dead_stack`). The
      closure now reads the counter itself.
    - `ic-hpke`'s `Context` let `Result<Context, Error>`'s 24-byte `Error`
      overlay fall on the ChaCha20-Poly1305 key, which LLVM then moved
      field by field and spilled outside `WipedSlot`
      (`pq_one_shots_leave_no_key_schedule_output`, `no_std`). `Context` is
      now `#[repr(C)]` with its public `seq`/`suite`/`kdf` first and the
      cipher in a 32-byte-aligned wrapper after them.
    - `ic-cipher`'s `the_aesni_mode_paths_leave_no_vector_residue` captured
      its outputs through `std::thread_local!` after the crypto call, the
      emulated-TLS harness fault fixed for four other tests in 0.9.0; it
      now passes them through `residue_after`'s `ctx` pointer.
    After the fixes: native `x86_64-linux-android` 159/159 self-tests +
    integrity, 124 test binaries (**2,309 passed, 0 failed**, 52 ignored, 26
    source-tree skipped, 0 unexercised backends) and 20 release-mode
    `std`/`no_std` residue and stack-scrub binaries (**95 passed, 0
    failed**); translated `aarch64-linux-android` default features 159/159
    + integrity, 124 test binaries (**2,133 passed, 0 failed**, 39 ignored,
    26 skipped); with `aarch64-crypto` on `ic-core`/`ic-cipher`/`ic-hash`/
    `ic-fips` 10 test binaries (**308 passed, 0 failed**, 3 ignored, 1
    skipped; ARMv8 SHA-256 and SHA-512 not exercised under translation, as
    before).

`scripts/android-test.sh` builds the test binaries and `ic` with the NDK's
clang as the linker, pushes them over adb to `/data/local/tmp`, runs
`ic selftest`, `ic capabilities`, `ic rand 32` and every test binary there,
totals the results, and removes the files. It notes when an arm64 binary
runs translated on an x86-64 emulator image through its native bridge: that
is evidence of what the code computes, not of how long it takes. With one
emulator or phone attached (USB debugging on):

    rustup target add aarch64-linux-android x86_64-linux-android
    scripts/android-test.sh                    # the device's own ABI
    scripts/android-test.sh --target aarch64-linux-android
    scripts/android-test.sh -p ic-fips

The 26 host-only tests that read the build machine's source tree (workspace
hygiene, SBOM, provenance, header/Kotlin parity, ontology file citations)
are skipped by name in `scripts/android-test.sh` (pass `IC_ANDROID_NO_SKIP=1`
to run them); all 26 run on every host build.

Still **not verified** on Android:

- any physical phone or native arm64 Android CPU (both emulator runs ran on
  an x86-64 host; the `aarch64-linux-android` run was translated by
  `libndk_translation.so`);
- ARMv8 SHA-256 and SHA-512 backends on Android (`libndk_translation.so`
  does not advertise `FEAT_SHA2` or `FEAT_SHA512`);
- `PSTATE.DIT` set on a core with `FEAT_DIT` (`libndk_translation.so` does
  not advertise `FEAT_DIT`, so the guard ran only its inert path);
- any timing or side-channel measurement on a phone.

### iOS

Built and gated, never executed. No Mac was available. The simulator runs
only on macOS, and a device needs a signed app. So:

- **`aarch64-apple-ios`.** `cargo build --workspace --lib` and the
  `no_std` facade build, the ARMv8 backends included. The compiled probes
  were read: 107 probes, 0 failures. Mach-O is translated for the checker by
  `macho_to_elf`, and NEON is printed in generic syntax.
- **`aarch64-apple-ios-sim`.** The same, and the test code type-checks for
  it. `scripts/ios-sim-test.sh` has not run. That script boots a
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
- **Gated.** Their probes are among the 107 read on each target. The
  three loops were read in the iOS output and have the linux-gnu shapes
  (docs/CONSTANT_TIME.md, "The phones").
- **Partially executed under translation on Android; not executed on any
  physical phone, native arm64 Android CPU, or iOS simulator/device.** On
  the Android 16 QPR2 (API 36.1) x86_64 emulator under
  `libndk_translation.so` (`AT_HWCAP = 0x19b`), the ARMv8 AES and PMULL
  GHASH backends executed and passed (2026-12-08, 2026-12-09, and 2026-12-10);
  `FEAT_SHA2`, `FEAT_SHA512`, and `FEAT_DIT` were not advertised by the
  translator, so the ARMv8 SHA-2 backends fell back to portable and
  `PSTATE.DIT` was inert. Away from the phones, `scripts/test-aarch64.sh`
  runs all of them (including SHA-2 and `FEAT_DIT`) under QEMU on Linux;
  neither QEMU nor `libndk_translation.so` is a physical Android or Apple core.
