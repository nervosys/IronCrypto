//! A stable C ABI over IronCrypto's signatures, for callers that are not Rust:
//! first a React Native app on Android and iOS, through
//! `bindings/react-native/`.
//!
//! It offers ML-DSA-87 (FIPS 204), ECDSA over P-384 with SHA-384 (FIPS 186-5,
//! RFC 6979), the two signed side by side as independent signatures, the
//! RFC 10073 composite `id-MLDSA87-ECDSA-P384-SHA512` from
//! [`ic_sig::composite`], seeds from [`ic_drbg::Rng::from_os`], and a version
//! and capability query. It implements no cryptography: every operation is a
//! call into `ic-mldsa`, `ic-ec`, `ic-sig` or `ic-drbg`, and this crate checks
//! the arguments, maps the result to a status code and wipes what it held.
//! The C declarations are `include/ironcrypto_ffi.h`, written by hand, and
//! `tests/header.rs` holds that file and this one to each other.
//!
//! # The rules of the boundary
//!
//! - **Caller buffers, explicit lengths.** Every input and output is a
//!   pointer and a length, and every fixed size has an `IC_*_LEN` constant.
//!   A length that is not the one required is refused with
//!   [`IC_ERR_LENGTH`] before anything is computed. Nothing is allocated on
//!   one side and freed on the other; the only pointer returned,
//!   [`ic_ffi_version`]'s, is to a static string.
//! - **Integer status codes.** Every fallible call returns an `int32_t`:
//!   [`IC_OK`], or a negative `IC_ERR_*`. A verification returns `IC_OK`
//!   only for a signature that verifies, and every other value means reject.
//! - **Null pointers are refused** with [`IC_ERR_NULL`]. A message or context
//!   may be null only when its length is zero.
//! - **Outputs must not overlap inputs or each other**, which Rust's slices
//!   require; an overlap is detected and refused with [`IC_ERR_OVERLAP`].
//! - **Secrets are wiped before return**: expanded ML-DSA keys, hedging
//!   randomness and intermediate signatures are held in
//!   [`ic_core::Zeroizing`], and an output that would have held a secret is
//!   zeroed when the call fails.
//!
//! # No panic crosses the boundary
//!
//! Three layers, any one of which suffices:
//!
//! 1. **Nothing here panics on caller input.** Every length is checked before
//!    a slice is made, conversions after the check map failure to
//!    [`IC_ERR_INTERNAL`] rather than unwrapping, and outside its tests the
//!    crate denies `clippy::unwrap_used`, `expect_used`, `panic` and
//!    `indexing_slicing`, so a new call that could panic is a build failure.
//! 2. **With `std`, every entry point runs inside
//!    `std::panic::catch_unwind`**, so a panic from below -- a library bug --
//!    becomes [`IC_ERR_PANIC`] at the boundary instead of unwinding through
//!    it.
//! 3. **The ABI itself aborts.** Since Rust 1.81, a panic that reaches the
//!    edge of an `extern "C"` function aborts the process rather than
//!    unwinding into the caller, so it is never undefined behaviour; the
//!    workspace's declared minimum is 1.87. The workspace's release profile
//!    also sets `panic = "abort"`, which a mobile build should keep.
//!
//! # Key handling
//!
//! An ML-DSA-87 key is its 32-byte seed (FIPS 204 `xi`), from which
//! [`ic_mldsa87_sign`] regenerates the expanded key on every call and wipes
//! it after; [`ic_mldsa87_keypair`] writes the expanded FIPS 204 encoding for
//! a caller that needs it. A P-384 key is its 48-byte scalar. A seed becomes
//! a P-384 scalar by IronCrypto's rule, the one [`ic_sig::composite::generate`]
//! applies: the 48 bytes are the scalar if they lie in `[1, n-1]`, and are
//! refused with [`IC_ERR_INVALID`] otherwise, so that the caller draws again;
//! nothing is reduced modulo `n`. [`ic_p384_generate`] draws and redraws.
//!
//! Keep the seed and the scalar in the platform keystore: on Android, wrapped
//! by an Android Keystore key; on iOS, in the Keychain with
//! `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. No platform keystore has
//! ML-DSA and the Secure Enclave signs with P-256 only, so the keystore
//! protects the keys at rest and they are used here.
//!
//! # ML-DSA alone is not a deployment
//!
//! The ontology's entry for ML-DSA-87 carries a critical constraint: sign
//! with a classical scheme alongside it and require both to verify.
//! [`ic_mldsa87_p384_sign`] and [`ic_mldsa87_p384_verify`] do exactly that
//! and are the calls an application should reach for; the single-algorithm
//! calls are there for protocols that carry the two signatures separately.
//! The composite carries its own constraint: its component keys must be
//! generated for it and used nowhere else, so this ABI offers only
//! [`ic_composite_generate`], not a way to assemble one from existing keys.
//!
//! This crate holds no CMVP certificate and claims no validation.
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![warn(clippy::all)]
// A C signature is pointer and length pairs, so the side-by-side calls take
// a dozen arguments; a struct across the boundary would be a second ABI to
// keep in step.
#![allow(clippy::too_many_arguments)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

#[cfg(feature = "jni")]
pub mod jni;
mod ops;

use core::ffi::c_char;

// -- Status codes ------------------------------------------------------------

/// Success; for a verification, the signature verified.
pub const IC_OK: i32 = 0;
/// A required pointer was null, or an optional one was null with a non-zero
/// length.
pub const IC_ERR_NULL: i32 = -1;
/// A buffer was not the length the call requires.
pub const IC_ERR_LENGTH: i32 = -2;
/// An input was structurally unacceptable: a P-384 scalar of zero or not
/// below the group order, a malformed key, a context over 255 bytes, or an
/// unknown flag bit.
pub const IC_ERR_INVALID: i32 = -3;
/// The signature did not verify.
pub const IC_ERR_VERIFY: i32 = -4;
/// The operating system's entropy source failed, or this build has none.
pub const IC_ERR_RANDOM: i32 = -5;
/// The operation is not in this build.
pub const IC_ERR_UNSUPPORTED: i32 = -6;
/// The module is in its error state, or a self-test failed; nothing more will
/// succeed in this process.
pub const IC_ERR_MODULE: i32 = -7;
/// The module's policy refuses the operation: a hardness assumption switched
/// off, or approved mode.
pub const IC_ERR_REFUSED: i32 = -8;
/// An output buffer overlaps an input or another output.
pub const IC_ERR_OVERLAP: i32 = -9;
/// An internal invariant failed: a library bug.
pub const IC_ERR_INTERNAL: i32 = -10;
/// A panic was caught at the boundary: a library bug.
pub const IC_ERR_PANIC: i32 = -11;

// -- Flags -------------------------------------------------------------------

/// Sign with fresh randomness from the operating system: ML-DSA's hedged
/// variant, the default.
pub const IC_SIGN_HEDGED: u32 = 0;
/// Sign deterministically: ML-DSA with all-zero randomness. Use it
/// deliberately, for reproducible output; hedged is the better default.
pub const IC_SIGN_DETERMINISTIC: u32 = 1;

// -- Capabilities --------------------------------------------------------------

/// [`ic_ffi_capabilities`]: ML-DSA-87.
pub const IC_CAP_MLDSA87: u32 = 1 << 0;
/// [`ic_ffi_capabilities`]: ECDSA P-384 with SHA-384.
pub const IC_CAP_ECDSA_P384: u32 = 1 << 1;
/// [`ic_ffi_capabilities`]: the two side by side, both required.
pub const IC_CAP_MLDSA87_P384_PAIR: u32 = 1 << 2;
/// [`ic_ffi_capabilities`]: the RFC 10073 composite. Absent from an
/// approved-only build.
pub const IC_CAP_COMPOSITE_MLDSA87_P384: u32 = 1 << 3;
/// [`ic_ffi_capabilities`]: an operating-system entropy source, so hedged
/// signing and key generation work. Absent without `std`.
pub const IC_CAP_OS_RANDOM: u32 = 1 << 4;
/// [`ic_ffi_capabilities`]: the JNI entry points are compiled in.
pub const IC_CAP_JNI: u32 = 1 << 5;
/// [`ic_ffi_capabilities`]: built with `--cfg ic_approved_only`.
pub const IC_CAP_APPROVED_ONLY: u32 = 1 << 6;

// -- Lengths -------------------------------------------------------------------

/// The ABI's version. It changes only when a declaration in the header
/// changes incompatibly.
pub const IC_FFI_ABI_VERSION: u32 = 1;
/// A seed from [`ic_random_seed`], and an ML-DSA-87 key's seed.
pub const IC_SEED_LEN: usize = 32;
/// An ML-DSA-87 seed (FIPS 204 `xi`).
pub const IC_MLDSA87_SEED_LEN: usize = ic_mldsa::sign87::SEED_LEN;
/// An ML-DSA-87 public key.
pub const IC_MLDSA87_PUBLIC_KEY_LEN: usize = ic_mldsa::sign87::PUBLIC_KEY_LEN;
/// An ML-DSA-87 expanded secret key, FIPS 204's encoding.
pub const IC_MLDSA87_SECRET_KEY_LEN: usize = ic_mldsa::sign87::SECRET_KEY_LEN;
/// An ML-DSA-87 signature.
pub const IC_MLDSA87_SIGNATURE_LEN: usize = ic_mldsa::sign87::SIGNATURE_LEN;
/// The longest ML-DSA or composite context.
pub const IC_MAX_CONTEXT_LEN: usize = 255;
/// A P-384 private scalar, big-endian.
pub const IC_P384_SCALAR_LEN: usize = 48;
/// A P-384 public key, SEC1 uncompressed: `0x04 || X || Y`.
pub const IC_P384_PUBLIC_KEY_LEN: usize = 97;
/// A P-384 public key, SEC1 compressed: `0x02` or `0x03`, then `X`.
pub const IC_P384_PUBLIC_KEY_COMPRESSED_LEN: usize = 49;
/// An ECDSA P-384 signature, fixed-width `r || s` (JOSE's ES384 form).
pub const IC_P384_SIGNATURE_LEN: usize = 96;
/// A composite private key: the ML-DSA seed, then an RFC 5915
/// `ECPrivateKey`.
pub const IC_COMPOSITE_PRIVATE_KEY_LEN: usize = 96;
/// A composite public key: the ML-DSA key, then the uncompressed point.
pub const IC_COMPOSITE_PUBLIC_KEY_LEN: usize = 2689;
/// The longest composite signature; its ECDSA half is DER, so a signature
/// may be shorter, and [`ic_composite_sign`] reports the length it wrote.
pub const IC_COMPOSITE_MAX_SIGNATURE_LEN: usize = 4731;

// The composite lengths are written out above so that the header can state
// them as numbers; these hold them to ic_sig's.
const _: () = {
    use ic_sig::composite::Composite::MlDsa87EcdsaP384Sha512 as C;
    assert!(C.private_key_len() == IC_COMPOSITE_PRIVATE_KEY_LEN);
    assert!(C.public_key_len() == IC_COMPOSITE_PUBLIC_KEY_LEN);
    assert!(C.signature_len() == IC_COMPOSITE_MAX_SIGNATURE_LEN);
    assert!(IC_MLDSA87_SEED_LEN == IC_SEED_LEN);
    use ic_core::traits::SignatureScheme;
    type E = ic_ec::p384::EcdsaP384Sha384;
    assert!(<E as SignatureScheme>::PRIVATE_KEY_LEN == IC_P384_SCALAR_LEN);
    assert!(<E as SignatureScheme>::PUBLIC_KEY_LEN == IC_P384_PUBLIC_KEY_LEN);
    assert!(<E as SignatureScheme>::SIGNATURE_LEN == IC_P384_SIGNATURE_LEN);
};

/// Every constant the header defines, by name, with its value.
///
/// For `tests/header.rs`, which requires the header's `#define`s to be
/// exactly these and this table to name every `IC_` constant in this file.
#[doc(hidden)]
pub const CONSTANTS: &[(&str, i64)] = &[
    ("IC_OK", IC_OK as i64),
    ("IC_ERR_NULL", IC_ERR_NULL as i64),
    ("IC_ERR_LENGTH", IC_ERR_LENGTH as i64),
    ("IC_ERR_INVALID", IC_ERR_INVALID as i64),
    ("IC_ERR_VERIFY", IC_ERR_VERIFY as i64),
    ("IC_ERR_RANDOM", IC_ERR_RANDOM as i64),
    ("IC_ERR_UNSUPPORTED", IC_ERR_UNSUPPORTED as i64),
    ("IC_ERR_MODULE", IC_ERR_MODULE as i64),
    ("IC_ERR_REFUSED", IC_ERR_REFUSED as i64),
    ("IC_ERR_OVERLAP", IC_ERR_OVERLAP as i64),
    ("IC_ERR_INTERNAL", IC_ERR_INTERNAL as i64),
    ("IC_ERR_PANIC", IC_ERR_PANIC as i64),
    ("IC_SIGN_HEDGED", IC_SIGN_HEDGED as i64),
    ("IC_SIGN_DETERMINISTIC", IC_SIGN_DETERMINISTIC as i64),
    ("IC_CAP_MLDSA87", IC_CAP_MLDSA87 as i64),
    ("IC_CAP_ECDSA_P384", IC_CAP_ECDSA_P384 as i64),
    ("IC_CAP_MLDSA87_P384_PAIR", IC_CAP_MLDSA87_P384_PAIR as i64),
    (
        "IC_CAP_COMPOSITE_MLDSA87_P384",
        IC_CAP_COMPOSITE_MLDSA87_P384 as i64,
    ),
    ("IC_CAP_OS_RANDOM", IC_CAP_OS_RANDOM as i64),
    ("IC_CAP_JNI", IC_CAP_JNI as i64),
    ("IC_CAP_APPROVED_ONLY", IC_CAP_APPROVED_ONLY as i64),
    ("IC_FFI_ABI_VERSION", IC_FFI_ABI_VERSION as i64),
    ("IC_SEED_LEN", IC_SEED_LEN as i64),
    ("IC_MLDSA87_SEED_LEN", IC_MLDSA87_SEED_LEN as i64),
    (
        "IC_MLDSA87_PUBLIC_KEY_LEN",
        IC_MLDSA87_PUBLIC_KEY_LEN as i64,
    ),
    (
        "IC_MLDSA87_SECRET_KEY_LEN",
        IC_MLDSA87_SECRET_KEY_LEN as i64,
    ),
    ("IC_MLDSA87_SIGNATURE_LEN", IC_MLDSA87_SIGNATURE_LEN as i64),
    ("IC_MAX_CONTEXT_LEN", IC_MAX_CONTEXT_LEN as i64),
    ("IC_P384_SCALAR_LEN", IC_P384_SCALAR_LEN as i64),
    ("IC_P384_PUBLIC_KEY_LEN", IC_P384_PUBLIC_KEY_LEN as i64),
    (
        "IC_P384_PUBLIC_KEY_COMPRESSED_LEN",
        IC_P384_PUBLIC_KEY_COMPRESSED_LEN as i64,
    ),
    ("IC_P384_SIGNATURE_LEN", IC_P384_SIGNATURE_LEN as i64),
    (
        "IC_COMPOSITE_PRIVATE_KEY_LEN",
        IC_COMPOSITE_PRIVATE_KEY_LEN as i64,
    ),
    (
        "IC_COMPOSITE_PUBLIC_KEY_LEN",
        IC_COMPOSITE_PUBLIC_KEY_LEN as i64,
    ),
    (
        "IC_COMPOSITE_MAX_SIGNATURE_LEN",
        IC_COMPOSITE_MAX_SIGNATURE_LEN as i64,
    ),
];

// -- Argument handling -------------------------------------------------------

/// Run one entry point's body. With `std` a panic is caught here and
/// becomes [`IC_ERR_PANIC`]; see the crate documentation for why one cannot
/// cross the boundary in any build.
fn catch<T>(body: impl FnOnce() -> Result<T, i32>) -> Result<T, i32> {
    #[cfg(feature = "std")]
    {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).unwrap_or(Err(IC_ERR_PANIC))
    }
    #[cfg(not(feature = "std"))]
    {
        body()
    }
}

/// [`catch`], returning the status.
pub(crate) fn guard(body: impl FnOnce() -> Result<(), i32>) -> i32 {
    match catch(body) {
        Ok(()) => IC_OK,
        Err(code) => code,
    }
}

/// [`catch`], returning a length on success and a status otherwise.
#[cfg(feature = "jni")]
pub(crate) fn guard_value(body: impl FnOnce() -> Result<usize, i32>) -> i32 {
    match catch(body) {
        Ok(n) => i32::try_from(n).unwrap_or(IC_ERR_INTERNAL),
        Err(code) => code,
    }
}

/// An argument's pointer and length, checked for null and for size but not
/// yet made into a slice: overlaps are refused first, because a shared and
/// an exclusive slice over the same bytes may not exist at once.
#[derive(Clone, Copy)]
struct Span {
    ptr: *const u8,
    len: usize,
}

impl Span {
    fn checked(ptr: *const u8, len: usize, may_be_null: bool) -> Result<Self, i32> {
        if ptr.is_null() {
            return if may_be_null && len == 0 {
                Ok(Self { ptr, len: 0 })
            } else {
                Err(IC_ERR_NULL)
            };
        }
        // from_raw_parts requires it; no real buffer is this long.
        if len > isize::MAX as usize {
            return Err(IC_ERR_LENGTH);
        }
        Ok(Self { ptr, len })
    }

    fn overlaps(self, other: Span) -> bool {
        if self.len == 0 || other.len == 0 {
            return false;
        }
        let (a, b) = (self.ptr as usize, other.ptr as usize);
        // Each range is a caller's buffer, so neither wraps the address
        // space; saturating keeps that an assumption rather than an overflow.
        a < b.saturating_add(other.len) && b < a.saturating_add(self.len)
    }

    /// The bytes, to read.
    ///
    /// # Safety
    ///
    /// Unless `len` is zero, `ptr` must be valid for reads of `len` bytes
    /// for `'a`, and not written meanwhile.
    unsafe fn bytes<'a>(self) -> &'a [u8] {
        if self.len == 0 {
            return &[];
        }
        // SAFETY: non-null (`checked` refuses null with a non-zero length),
        // `len` fits an isize, and the caller guarantees the rest.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// The bytes, to write.
    ///
    /// # Safety
    ///
    /// Unless `len` is zero, `ptr` must be valid for writes of `len` bytes
    /// for `'a`, and nothing else may read or write them meanwhile.
    unsafe fn bytes_mut<'a>(self) -> &'a mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        // SAFETY: as for `bytes`, with exclusive access from the caller.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.cast_mut(), self.len) }
    }
}

/// An input that must be present.
fn input(ptr: *const u8, len: usize) -> Result<Span, i32> {
    Span::checked(ptr, len, false)
}

/// An input that may be null when empty: a message or a context.
fn optional(ptr: *const u8, len: usize) -> Result<Span, i32> {
    Span::checked(ptr, len, true)
}

/// An output buffer.
fn output(ptr: *mut u8, len: usize) -> Result<Span, i32> {
    Span::checked(ptr.cast_const(), len, false)
}

/// Refuse an output that overlaps any other argument.
fn disjoint(outputs: &[Span], inputs: &[Span]) -> Result<(), i32> {
    for (i, out) in outputs.iter().enumerate() {
        let others = outputs.iter().skip(i + 1).chain(inputs.iter());
        for other in others {
            if out.overlaps(*other) {
                return Err(IC_ERR_OVERLAP);
            }
        }
    }
    Ok(())
}

// -- Version and capabilities ------------------------------------------------

static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// The ABI version, [`IC_FFI_ABI_VERSION`].
#[unsafe(no_mangle)]
pub extern "C" fn ic_ffi_abi_version() -> u32 {
    IC_FFI_ABI_VERSION
}

/// The library version, such as `"0.5.0"`: a static, NUL-terminated string
/// the caller must not free.
#[unsafe(no_mangle)]
pub extern "C" fn ic_ffi_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// What this build provides, as `IC_CAP_*` bits.
#[unsafe(no_mangle)]
pub extern "C" fn ic_ffi_capabilities() -> u32 {
    let mut caps = IC_CAP_MLDSA87 | IC_CAP_ECDSA_P384 | IC_CAP_MLDSA87_P384_PAIR;
    if cfg!(not(ic_approved_only)) {
        caps |= IC_CAP_COMPOSITE_MLDSA87_P384;
    }
    if cfg!(feature = "std") {
        caps |= IC_CAP_OS_RANDOM;
    }
    if cfg!(feature = "jni") {
        caps |= IC_CAP_JNI;
    }
    if cfg!(ic_approved_only) {
        caps |= IC_CAP_APPROVED_ONLY;
    }
    caps
}

// -- Randomness ----------------------------------------------------------------

/// Fill `out` with a fresh [`IC_SEED_LEN`]-byte seed from
/// `ic_drbg::Rng::from_os()`: an ML-DSA-87 key.
///
/// # Safety
///
/// `out` must be null or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_random_seed(out: *mut u8, out_len: usize) -> i32 {
    guard(|| {
        let out = output(out, out_len)?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let out = unsafe { out.bytes_mut() };
        ops::random_seed(out)
    })
}

// -- ML-DSA-87 -------------------------------------------------------------------

/// Generate the ML-DSA-87 key pair of `seed`: the public key and FIPS 204's
/// expanded secret key. The key generation's pairwise consistency test runs;
/// on any failure both outputs are zeroed.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `seed` for reads and
/// `pk` and `sk` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_keypair(
    seed: *const u8,
    seed_len: usize,
    pk: *mut u8,
    pk_len: usize,
    sk: *mut u8,
    sk_len: usize,
) -> i32 {
    guard(|| {
        let seed = input(seed, seed_len)?;
        let pk = output(pk, pk_len)?;
        let sk = output(sk, sk_len)?;
        disjoint(&[pk, sk], &[seed])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (seed, pk, sk) = unsafe { (seed.bytes(), pk.bytes_mut(), sk.bytes_mut()) };
        ops::mldsa87_keypair(seed, pk, sk)
    })
}

/// Write the ML-DSA-87 public key of `seed`.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `seed` for reads and
/// `pk` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_public_key(
    seed: *const u8,
    seed_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let seed = input(seed, seed_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[pk], &[seed])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (seed, pk) = unsafe { (seed.bytes(), pk.bytes_mut()) };
        ops::mldsa87_public_key(seed, pk)
    })
}

/// Sign `msg` under `ctx` with the ML-DSA-87 key whose seed is `seed`.
///
/// `flags` is [`IC_SIGN_HEDGED`] or [`IC_SIGN_DETERMINISTIC`]; `ctx` is at
/// most [`IC_MAX_CONTEXT_LEN`] bytes, and empty unless a protocol sets one.
/// The expanded key is regenerated and wiped.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `sig` for writes and
/// the others for reads. `msg` and `ctx` may be null when their length is
/// zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_sign(
    seed: *const u8,
    seed_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    flags: u32,
    sig: *mut u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let seed = input(seed, seed_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let sig = output(sig, sig_len)?;
        disjoint(&[sig], &[seed, msg, ctx])?;
        let (seed, msg, ctx, sig) =
            // SAFETY: each pointer is valid for its length, as this function's
            // `# Safety` requires of the caller, and `disjoint` has refused any
            // overlap between an output and another argument.
            unsafe { (seed.bytes(), msg.bytes(), ctx.bytes(), sig.bytes_mut()) };
        ops::mldsa87_sign_seed(seed, msg, ctx, flags, sig)
    })
}

/// Sign as [`ic_mldsa87_sign`] does, with FIPS 204's expanded secret key
/// rather than the seed.
///
/// # Safety
///
/// As for [`ic_mldsa87_sign`], with `sk` in place of `seed`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_sign_expanded(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    flags: u32,
    sig: *mut u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let sk = input(sk, sk_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let sig = output(sig, sig_len)?;
        disjoint(&[sig], &[sk, msg, ctx])?;
        let (sk, msg, ctx, sig) =
            // SAFETY: each pointer is valid for its length, as this function's
            // `# Safety` requires of the caller, and `disjoint` has refused any
            // overlap between an output and another argument.
            unsafe { (sk.bytes(), msg.bytes(), ctx.bytes(), sig.bytes_mut()) };
        ops::mldsa87_sign_expanded(sk, msg, ctx, flags, sig)
    })
}

/// Verify an ML-DSA-87 signature over `msg` under `ctx`. [`IC_OK`] only if
/// it verifies.
///
/// # Safety
///
/// Each pointer must be null or valid for reads of its length. `msg` and
/// `ctx` may be null when their length is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let pk = input(pk, pk_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let sig = input(sig, sig_len)?;
        // SAFETY: each pointer is valid for reads of its length, as this
        // function's `# Safety` requires of the caller.
        let (pk, msg, ctx, sig) = unsafe { (pk.bytes(), msg.bytes(), ctx.bytes(), sig.bytes()) };
        ops::mldsa87_verify(pk, msg, ctx, sig)
    })
}

// -- ECDSA P-384 -------------------------------------------------------------------

/// Draw a P-384 private scalar from `ic_drbg::Rng::from_os()`, redrawing a
/// value outside `[1, n-1]`, and write it with its uncompressed public key.
/// On failure both outputs are zeroed.
///
/// # Safety
///
/// Each pointer must be null or valid for writes of its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_p384_generate(
    scalar: *mut u8,
    scalar_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let scalar = output(scalar, scalar_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[scalar, pk], &[])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (scalar, pk) = unsafe { (scalar.bytes_mut(), pk.bytes_mut()) };
        ops::p384_generate(scalar, pk)
    })
}

/// Write the SEC1 uncompressed public key of a P-384 scalar, or of a 48-byte
/// seed taken as one. A scalar of zero, or not below the group order, is
/// refused with [`IC_ERR_INVALID`]: draw again rather than reduce.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `scalar` for reads and
/// `pk` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_p384_public_key(
    scalar: *const u8,
    scalar_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let scalar = input(scalar, scalar_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[pk], &[scalar])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (scalar, pk) = unsafe { (scalar.bytes(), pk.bytes_mut()) };
        ops::p384_public_key(scalar, pk, false)
    })
}

/// Write the SEC1 compressed public key of a P-384 scalar, as
/// [`ic_p384_public_key`] does the uncompressed one.
///
/// # Safety
///
/// As for [`ic_p384_public_key`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_p384_public_key_compressed(
    scalar: *const u8,
    scalar_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let scalar = input(scalar, scalar_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[pk], &[scalar])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (scalar, pk) = unsafe { (scalar.bytes(), pk.bytes_mut()) };
        ops::p384_public_key(scalar, pk, true)
    })
}

/// Sign `msg` with ECDSA over P-384 and SHA-384: the nonce by RFC 6979, and
/// the signature rewritten to low-`s` by `ic_ec`'s `normalize_s`, so that it
/// is the one form of the two that verify. Writes `r || s`.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `sig` for writes and
/// the others for reads. `msg` may be null when `msg_len` is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_p384_sign(
    scalar: *const u8,
    scalar_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *mut u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let scalar = input(scalar, scalar_len)?;
        let msg = optional(msg, msg_len)?;
        let sig = output(sig, sig_len)?;
        disjoint(&[sig], &[scalar, msg])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (scalar, msg, sig) = unsafe { (scalar.bytes(), msg.bytes(), sig.bytes_mut()) };
        ops::p384_sign(scalar, msg, sig)
    })
}

/// Verify an ECDSA P-384 SHA-384 signature, `r || s`, under a public key in
/// either SEC1 form. Both low- and high-`s` verify, as FIPS 186-5 has it.
/// [`IC_OK`] only if it verifies.
///
/// # Safety
///
/// Each pointer must be null or valid for reads of its length. `msg` may be
/// null when `msg_len` is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_p384_verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let pk = input(pk, pk_len)?;
        let msg = optional(msg, msg_len)?;
        let sig = input(sig, sig_len)?;
        // SAFETY: each pointer is valid for reads of its length, as this
        // function's `# Safety` requires of the caller.
        let (pk, msg, sig) = unsafe { (pk.bytes(), msg.bytes(), sig.bytes()) };
        ops::p384_verify(pk, msg, sig)
    })
}

// -- ML-DSA-87 and ECDSA P-384, side by side -----------------------------------

/// Sign `msg` twice, independently: ML-DSA-87 under `ctx`, as
/// [`ic_mldsa87_sign`] does, and ECDSA P-384 with SHA-384, as
/// [`ic_p384_sign`] does. Both signatures or neither: on failure both
/// outputs are zeroed.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, the signatures for
/// writes and the others for reads. `msg` and `ctx` may be null when their
/// length is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_p384_sign(
    mldsa_seed: *const u8,
    mldsa_seed_len: usize,
    p384_scalar: *const u8,
    p384_scalar_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    flags: u32,
    mldsa_sig: *mut u8,
    mldsa_sig_len: usize,
    p384_sig: *mut u8,
    p384_sig_len: usize,
) -> i32 {
    guard(|| {
        let seed = input(mldsa_seed, mldsa_seed_len)?;
        let scalar = input(p384_scalar, p384_scalar_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let mldsa_sig = output(mldsa_sig, mldsa_sig_len)?;
        let p384_sig = output(p384_sig, p384_sig_len)?;
        disjoint(&[mldsa_sig, p384_sig], &[seed, scalar, msg, ctx])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (seed, scalar, msg, ctx, mldsa_sig, p384_sig) = unsafe {
            (
                seed.bytes(),
                scalar.bytes(),
                msg.bytes(),
                ctx.bytes(),
                mldsa_sig.bytes_mut(),
                p384_sig.bytes_mut(),
            )
        };
        ops::pair_sign(seed, scalar, msg, ctx, flags, mldsa_sig, p384_sig)
    })
}

/// Verify both signatures [`ic_mldsa87_p384_sign`] makes. [`IC_OK`] only if
/// both verify; each is checked whatever the other's result.
///
/// # Safety
///
/// Each pointer must be null or valid for reads of its length. `msg` and
/// `ctx` may be null when their length is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_mldsa87_p384_verify(
    mldsa_pk: *const u8,
    mldsa_pk_len: usize,
    p384_pk: *const u8,
    p384_pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    mldsa_sig: *const u8,
    mldsa_sig_len: usize,
    p384_sig: *const u8,
    p384_sig_len: usize,
) -> i32 {
    guard(|| {
        let mldsa_pk = input(mldsa_pk, mldsa_pk_len)?;
        let p384_pk = input(p384_pk, p384_pk_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let mldsa_sig = input(mldsa_sig, mldsa_sig_len)?;
        let p384_sig = input(p384_sig, p384_sig_len)?;
        // SAFETY: each pointer is valid for reads of its length, as this
        // function's `# Safety` requires of the caller.
        let (mldsa_pk, p384_pk, msg, ctx, mldsa_sig, p384_sig) = unsafe {
            (
                mldsa_pk.bytes(),
                p384_pk.bytes(),
                msg.bytes(),
                ctx.bytes(),
                mldsa_sig.bytes(),
                p384_sig.bytes(),
            )
        };
        ops::pair_verify(mldsa_pk, p384_pk, msg, ctx, mldsa_sig, p384_sig)
    })
}

// -- Composite ML-DSA-87 + ECDSA P-384 ---------------------------------------------

/// Generate a fresh `id-MLDSA87-ECDSA-P384-SHA512` key pair through
/// `ic_sig::composite::generate`, both components from
/// `ic_drbg::Rng::from_os()`. On failure both outputs are zeroed.
/// [`IC_ERR_UNSUPPORTED`] in an approved-only build.
///
/// # Safety
///
/// Each pointer must be null or valid for writes of its length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_composite_generate(
    sk: *mut u8,
    sk_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let sk = output(sk, sk_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[sk, pk], &[])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (sk, pk) = unsafe { (sk.bytes_mut(), pk.bytes_mut()) };
        ops::composite_generate(sk, pk)
    })
}

/// Write the public key of a composite private key.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `sk` for reads and
/// `pk` for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_composite_public_key(
    sk: *const u8,
    sk_len: usize,
    pk: *mut u8,
    pk_len: usize,
) -> i32 {
    guard(|| {
        let sk = input(sk, sk_len)?;
        let pk = output(pk, pk_len)?;
        disjoint(&[pk], &[sk])?;
        // SAFETY: each pointer is valid for its length, as this function's
        // `# Safety` requires of the caller, and `disjoint` has refused any
        // overlap between an output and another argument.
        let (sk, pk) = unsafe { (sk.bytes(), pk.bytes_mut()) };
        ops::composite_public_key(sk, pk)
    })
}

/// Sign `msg` under `ctx` with a composite private key, through
/// `ic_sig::composite::sign`: ML-DSA's half hedged, ECDSA's by RFC 6979.
///
/// `sig_cap` must be at least [`IC_COMPOSITE_MAX_SIGNATURE_LEN`]; the
/// length written, which can be less, goes to `*sig_written`. Once the
/// arguments are accepted `*sig_written` is always written, 0 on failure.
///
/// # Safety
///
/// Each pointer must be null or valid for its length, `sig` for writes of
/// `sig_cap` bytes, `sig_written` for the write of one `size_t`, and the
/// others for reads. `msg` and `ctx` may be null when their length is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_composite_sign(
    sk: *const u8,
    sk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *mut u8,
    sig_cap: usize,
    sig_written: *mut usize,
) -> i32 {
    guard(|| {
        let sk = input(sk, sk_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let sig = output(sig, sig_cap)?;
        let written = output(sig_written.cast(), core::mem::size_of::<usize>())?;
        disjoint(&[sig, written], &[sk, msg, ctx])?;
        // SAFETY: `sig_written` is non-null (checked as `written`), the
        // caller guarantees it writable, and it overlaps no other argument.
        unsafe { sig_written.write_unaligned(0) };
        let (sk, msg, ctx, sig) =
            // SAFETY: each pointer is valid for its length, as this function's
            // `# Safety` requires of the caller, and `disjoint` has refused any
            // overlap between an output and another argument.
            unsafe { (sk.bytes(), msg.bytes(), ctx.bytes(), sig.bytes_mut()) };
        let n = ops::composite_sign(sk, msg, ctx, sig)?;
        // SAFETY: as for the write of 0 above.
        unsafe { sig_written.write_unaligned(n) };
        Ok(())
    })
}

/// Verify a composite signature over `msg` under `ctx`. [`IC_OK`] only if
/// both halves verify.
///
/// # Safety
///
/// Each pointer must be null or valid for reads of its length. `msg` and
/// `ctx` may be null when their length is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ic_composite_verify(
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    guard(|| {
        let pk = input(pk, pk_len)?;
        let msg = optional(msg, msg_len)?;
        let ctx = optional(ctx, ctx_len)?;
        let sig = input(sig, sig_len)?;
        // SAFETY: each pointer is valid for reads of its length, as this
        // function's `# Safety` requires of the caller.
        let (pk, msg, ctx, sig) = unsafe { (pk.bytes(), msg.bytes(), ctx.bytes(), sig.bytes()) };
        ops::composite_verify(pk, msg, ctx, sig)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_overlap_as_ranges_do() {
        let at = |start: usize, len: usize| Span {
            ptr: start as *const u8,
            len,
        };
        let a = at(100, 10);
        assert!(a.overlaps(at(109, 1)));
        assert!(a.overlaps(at(95, 6)));
        assert!(!a.overlaps(at(110, 5)));
        assert!(!a.overlaps(at(90, 10)));
        assert!(!a.overlaps(at(105, 0)), "empty");
    }

    #[cfg(feature = "std")]
    #[test]
    fn a_panic_becomes_a_status() {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let code = guard(|| panic!("a library bug"));
        std::panic::set_hook(prev);
        assert_eq!(code, IC_ERR_PANIC);
    }

    #[test]
    fn the_version_is_the_crate_version_and_terminated() {
        // SAFETY: ic_ffi_version returns a static NUL-terminated string.
        let v = unsafe { core::ffi::CStr::from_ptr(ic_ffi_version()) };
        assert_eq!(v.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
    }
}
