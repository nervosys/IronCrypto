# The C ABI: `ic-ffi`

`crates/ic-ffi` is IronCrypto's first binding for callers that are not Rust.
It exists so that a React Native app on Android or iOS can sign with
ML-DSA-87 and ECDSA P-384 from IronCrypto instead of carrying a third-party
JavaScript library. It is a binding, not an algorithm: every operation is a
call into `ic-mldsa`, `ic-ec`, `ic-sig` or `ic-drbg`, and the crate adds
argument checking, status codes and wiping. It has no dependency outside the
workspace, no build script and no C.

The declarations are `crates/ic-ffi/include/ironcrypto_ffi.h`, written by
hand. The React Native module over it is `bindings/react-native/`, which is
unbuilt, untested and unpublished; its README says what that means.

## What it offers

| group | functions |
|---|---|
| version | `ic_ffi_abi_version`, `ic_ffi_version`, `ic_ffi_capabilities` |
| randomness | `ic_random_seed`: 32 bytes from `ic_drbg::Rng::from_os()` |
| ML-DSA-87 | `ic_mldsa87_keypair`, `ic_mldsa87_public_key`, `ic_mldsa87_sign` (from the seed), `ic_mldsa87_sign_expanded` (from FIPS 204's expanded key), `ic_mldsa87_verify`; hedged by default, `IC_SIGN_DETERMINISTIC` on request |
| ECDSA P-384 | `ic_p384_generate`, `ic_p384_public_key` (SEC1 uncompressed), `ic_p384_public_key_compressed`, `ic_p384_sign` (RFC 6979, SHA-384, low-s, `r \|\| s`), `ic_p384_verify` (either key form; high-s accepted, as FIPS 186-5 has it) |
| both, side by side | `ic_mldsa87_p384_sign`, `ic_mldsa87_p384_verify`: two independent signatures over one message, both required |
| composite | `ic_composite_generate`, `ic_composite_public_key`, `ic_composite_sign`, `ic_composite_verify`: `id-MLDSA87-ECDSA-P384-SHA512` from draft-ietf-lamps-pq-composite-sigs-19, through `ic_sig::composite`; absent (`IC_ERR_UNSUPPORTED`) from an approved-only build |

The side-by-side pair is what an application should use. The ontology's
ML-DSA-87 entry carries a critical constraint -- deploy it beside a classical
signature and require both -- and the pair makes that the default call. The
composite's entry carries another: its component keys are generated for it
and used nowhere else. So the ABI offers only `ic_composite_generate`, and no
way to assemble a composite key from keys that already sign on their own.

## Keys

An ML-DSA-87 key is its 32-byte seed, FIPS 204's `xi`. `ic_mldsa87_sign`
regenerates the expanded key from it on every call -- about the cost of one
more signature -- and wipes it, so the 4896-byte expanded key never needs to
exist outside a call.

A P-384 key is its 48-byte big-endian scalar. Seed bytes become a scalar by
the rule `ic_sig::composite::generate` uses: the 48 bytes are the scalar if
they lie in `[1, n-1]`, and are refused with `IC_ERR_INVALID` otherwise, so
that the caller draws again. Nothing is reduced modulo `n`, which would bias
the key. `ic_p384_generate` draws, and redraws a value out of range (about
`2^-190` per draw). A test confirms the boundary: `0`, `n` and `n+1` are
refused, `1` and `n-1` accepted, and `n-1` yields the negation of the
generator, which pins `n` to the group order.

## The rules of the boundary

- Every buffer is the caller's, a pointer and an explicit length, and every
  fixed size has an `IC_*_LEN` constant. A length that is not the one
  required is refused with `IC_ERR_LENGTH` before anything is computed.
  Nothing is allocated on one side and freed on the other; the only pointer
  returned is `ic_ffi_version`'s, to a static string.
- Every fallible call returns `int32_t`: `IC_OK` or a negative `IC_ERR_*`. A
  verification returns `IC_OK` only for a signature that verifies.
- A null pointer is refused with `IC_ERR_NULL`; a message or context may be
  null when its length is zero.
- An output that overlaps an input or another output is refused with
  `IC_ERR_OVERLAP` -- before either is made into a Rust slice, since a shared
  and an exclusive slice over the same bytes may not exist at once.
- Expanded keys, hedging randomness and intermediate values are held in
  `ic_core::Zeroizing`. An output that would have held a secret, or a
  signature, is zeroed when the call fails.
- `unsafe` is confined to this crate, and each block carries a `// SAFETY:`
  comment that `scripts/check-safety-comments.py` checks for.

## No panic crosses the boundary

1. Nothing panics on caller input. Lengths are checked before slices are
   made; the conversions after the check map failure to `IC_ERR_INTERNAL`
   instead of unwrapping; and outside its tests the crate denies
   `clippy::unwrap_used`, `expect_used`, `panic` and `indexing_slicing`.
2. With `std`, every entry point runs inside `std::panic::catch_unwind`, so
   a panic from a library bug becomes `IC_ERR_PANIC`. A unit test panics
   inside the guard and checks the status.
3. Since Rust 1.81 a panic that reaches the edge of an `extern "C"` function
   aborts instead of unwinding into the caller, so even without `std` it is
   never undefined behaviour. The workspace's minimum is 1.87, and its
   release profile sets `panic = "abort"`, which mobile builds keep.

## JNI

With the `jni` feature, `src/jni.rs` adds the native methods of
`ai.nervosys.ironcrypto.IronCryptoNative`, declared by hand as
`ironkeys-android` declares its JNI: the function table is padding plus the
five slots used (`NewStringUTF`, `GetArrayLength`, `GetByteArrayRegion`,
`SetByteArrayRegion`, `ExceptionCheck`). The slot offsets -- 167, 171, 200,
208 and 228 pointers, in a table of 233 -- were confirmed against NDK
27.2.12479018's `jni.h` with `_Static_assert(offsetof(...))` under that NDK's
clang for aarch64, x86_64, armv7a and i686 at API 30, and a unit test checks
the same offsets against the Rust declaration. Each method copies its arrays
in, calls the same operation as the C function of that name, copies outputs
back (zeroed if the call failed) and wipes the copies. The methods are run in
the unit tests against a stand-in for the VM's table and compared with the C
entry points; the real JVM is not exercised.

## How the header is kept true

`tests/header.rs` parses the header and `src/lib.rs` as text. Every
`#define IC_*` must be in the crate's `CONSTANTS` table with the same value,
and the table must name every `pub const IC_*` in `lib.rs`. Every declared
function must be a `#[unsafe(no_mangle)] extern "C"` function of the same
name, parameter names, parameter types and return type, under a fixed
Rust-to-C type mapping, and the reverse. A third test confirms the parser
notices a changed type, a renamed function and a changed value. The Kotlin
`external fun`s are held to `src/jni.rs` the same way.

What the test cannot check is a C compiler's reading of the header. When it
was written, a C file calling all 20 declared functions was compiled with
NDK 27.2's clang as C99 and as C++17, with `-Wall -Wextra -pedantic
-Werror`, for aarch64, x86_64 and armv7a Android at API 30, and linked as
C99 against the aarch64 and x86_64 Android static libraries, which resolves
every declared symbol. The Android shared libraries export the 20 C
functions and the 19 JNI methods, and need only `libc.so` and `libdl.so`.

## Tests

On top of the crates' own tests, `crates/ic-ffi/tests/` calls the
`extern "C"` functions with raw pointers:

- `abi.rs`: each of the 17 fallible functions succeeds on valid arguments,
  refuses each of its pointers when null and each fixed length off by one
  either way or zero, and leaves its outputs zeroed after a refusal;
  overlaps, unknown flags and contexts over 255 bytes are refused; every
  function agrees with `ic_mldsa`, `ic_ec` and `ic_sig` in both directions;
  P-384 signatures are low-s and equal to `ic_ec`'s RFC 6979 signature
  normalized, over 48 messages of which at least 10 were high-s before.
- `vectors.rs`: RFC 6979 A.2.6 for P-384 with SHA-384 (both published `s`
  values are high, so the FFI's output is the published `r` and `n - s`, and
  the published signatures verify); all 25 NIST ACVP ML-DSA-87 key
  generations and the 15 deterministic signatures; all 241 Wycheproof
  ML-DSA-87 verify cases, including seven of the wrong length that the Rust
  API cannot be handed and the FFI must refuse with `IC_ERR_LENGTH`; all 96
  Wycheproof ML-DSA-87 sign-from-seed cases (74 reproduced byte for byte;
  the 17 external-mu cases are not offered by this ABI); and the composite
  draft's Appendix E case for `id-MLDSA87-ECDSA-P384-SHA512`.
- `header.rs`: as above.

Break checks, each made in `src/ops.rs`, each failing tests, and each
restored byte for byte (the file's SHA-256 compared before and after):

| break | tests that failed |
|---|---|
| ML-DSA-87 verification ignores `sign87::verify`'s result | `mldsa87_agrees_with_ic_mldsa_both_ways`, `the_pair_is_both_signatures_and_requires_both`, `wycheproof_mldsa87_verify` |
| the signature-length check removed from `ic_mldsa87_sign` | `every_wrong_length_is_refused_and_outputs_are_zeroed`, and the JNI `null_and_wrong_length_arrays_are_refused_and_outputs_zeroed` |
| P-384 signing without `normalize_s` | `p384_agrees_with_ic_ec_both_ways_and_signs_low_s`, `rfc6979_a26_p384_sha384` |

## Targets

The static library was built for `aarch64-linux-android`,
`x86_64-linux-android`, `aarch64-apple-ios` and `aarch64-apple-ios-sim`, and
the shared library with the `jni` feature for both Android targets, linked
by NDK 27.2's clang at API 24. The iOS libraries were compiled on Windows and
not linked into an app; nothing was run on a device or emulator.

The `no_std` core builds as an rlib for `thumbv7em-none-eabihf`
(`cargo rustc -p ic-ffi --no-default-features --lib --crate-type rlib`).
Without `std` there is no operating-system seed, so the calls that draw
randomness -- `ic_random_seed`, `ic_p384_generate`, hedged ML-DSA signing and
the composite's generation and signing -- return `IC_ERR_UNSUPPORTED`, and
`IC_CAP_OS_RANDOM` is clear; deriving keys from a caller's seed,
deterministic signing and every verification still work. The staticlib and
cdylib forms need a panic handler and a global allocator, which `std`
provides; a bare-metal caller links the rlib and supplies its own.

## Not claimed

This crate holds no CMVP certificate and claims no FIPS validation. The
composite is an Internet-Draft, compiled out of approved-only builds.
