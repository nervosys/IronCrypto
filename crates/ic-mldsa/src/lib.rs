//! ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204) post-quantum signatures, each
//! checked against NIST's ACVP vectors.
//!
//! [`sign`] is ML-DSA-65: key generation, signing and verification, the
//! pre-hash variants, and a deterministic variant alongside the hedged one.
//! [`sign44`] and [`sign87`] are the same scheme at the other two parameter
//! sets, with the same functions, and each is checked against its own ACVP
//! cases: 25 key generation and 30 signatures apiece.
//! Beneath it sit `Z_q[X]/(X^256 + 1)` with `q = 8380417`, the number-theoretic
//! transform over it, the rejection-bound check the signing loop turns on, the
//! rounding and hint machinery of FIPS 204 algorithms 35 through 40, and the
//! bit packing of algorithms 16 through 21.
//!
//! The assembled scheme agrees with 55 of NIST's ACVP cases for ML-DSA-65 --
//! all 25 key-generation cases and all 30 signature cases, 15 deterministic and
//! 15 hedged -- and is registered `available` in the ontology. Those vectors
//! are the check on the whole; the layers beneath were each verified on their
//! own before any of them existed, and that is still worth describing.
//!
//! The layers are verified differently, and it is worth being precise about
//! which is which. The NTT is checked against schoolbook multiplication and the
//! packing against a bit-at-a-time reference — in both cases an independent
//! computation of the same thing. The rounding functions are checked against
//! their defining equations, which admit exactly one answer each, so for those
//! a published vector could only confirm what the equations already fix.
//!
//! What those checks alone could not rule out was a convention misread
//! consistently across the whole crate — a byte order, a `mod±`
//! representative, an offset direction — which produces a scheme that agrees
//! with itself and with nobody else. That is exactly what the ACVP vectors
//! close: they were produced by another implementation, so a consistent misread
//! anywhere in the stack fails them.
//!
//! The foundation is worth having on its own. The NTT is the part of a lattice
//! scheme most likely to be subtly wrong, the hint functions the part most
//! likely to be subtly *asymmetric* — correct in one direction and not the
//! other — and the packing the part most likely to be self-consistently wrong,
//! where a round trip passes and nothing interoperates. All three are settled
//! before anything is built on top of them.
//!
//! # Allocation-free entry points
//!
//! With `std`, key generation, signing and verification hold the matrix `A`
//! (and, signing, the decoded secrets and the mask) on the heap: one
//! allocation per call, wiped on drop where it holds secrets, which lets `A`
//! be sampled once per signature rather than once per rejected attempt, and
//! four or eight SHAKE streams at a time. Without `std` nothing is held:
//! each entry of `A` and each row of the secrets is produced where it is
//! used.
//!
//! Each parameter set also has `_streamed` forms of its entry points --
//! `keygen_streamed`, `sign_streamed`, `sign_deterministic_streamed`,
//! `sign_prehash_streamed`, `sign_mu_streamed`, `verify_streamed`,
//! `verify_prehash_streamed` and `verify_mu_streamed` -- which take the
//! no-`std` path in every build, and so allocate nothing, with `std` or
//! without (`mu` never allocates). Use them where a heap allocation is not
//! allowed, such as a TLS engine that promises none during a handshake;
//! otherwise use the default functions, which are faster. The output is the same, byte for
//! byte: the ACVP and Wycheproof vectors run through both, and
//! `tests/no_alloc.rs` counts allocations.
//!
//! With `std`, on an AMD Ryzen 9 9900X (`bench/src/stack.rs`, medians of four
//! runs), the streamed forms against the default ones:
//!
//! | | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
//! | --- | --- | --- | --- |
//! | sign | 3.1x slower | 4.5x | 5.4x |
//! | verify | 1.3x | 1.9x | 2.3x |
//! | keygen | 2.3x | 3.1x | 4.1x |
//!
//! Signing pays most because it samples `A` again on every rejected
//! attempt, and draws each polynomial of `y` three times an attempt. Their
//! stack is a few kilobytes deeper than the default functions' (ML-DSA-87
//! signing about 26 KiB against 18, key generation 34 against 31) and stays
//! inside the region signing and key generation scrub on return.
//!
//! A caller verifying certificates by algorithm rather than calling this
//! crate directly has the same choice in `ic_sig`: `ic_sig::verify_streamed`
//! and `verify_spki_streamed` verify ML-DSA, alone or in a composite,
//! through `verify_streamed` here, and allocate nothing for any key (see
//! `ic_sig`'s "Allocation" section).

#![cfg_attr(not(feature = "std"), no_std)]
// `deny` rather than `forbid`: the AVX2 modules are allowed unsafe, for the
// assembly and the calls into it, and so is each runtime-detected call into
// them, one `#[allow(unsafe_code)]` function at a time. Unsafe anywhere else
// is a compile error.
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate and use threads, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

// AVX2 NTT and pointwise multiplication, behind runtime detection. See
// `avx2`; the kernels themselves are generated assembly, `avx2_kernels`.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod avx2;
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod avx2_kernels;
// The rounding and bound checks on AVX2, generated assembly like
// `avx2_kernels`.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod avx2_round;
// The intrinsics the kernels replaced, a second oracle for the tests.
#[cfg(all(test, target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
mod avx2_oracle;

/// The AVX2 routines, all of which see secrets in signing, for
/// `scripts/ct-audit` to read after LTO. Not API, not covered by semver.
/// Never executed.
#[cfg(all(target_arch = "x86_64", feature = "ct-probes"))]
#[allow(unsafe_code)]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod ct_probes {
    use super::avx2;

    /// The forward NTT, on `s1`, `s2`, `t0`, `y` and `c`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn ntt(c: &mut [i32; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::ntt(c) }
    }

    /// The inverse NTT, on `c * s1`, `c * s2`, `c * t0` and `w`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn inv_ntt(c: &mut [i32; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::inv_ntt(c) }
    }

    /// The pointwise product, `c` against a secret.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn pointwise(out: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::pointwise(out, a, b) }
    }

    /// The pointwise product accumulated, `A` against `y` and `s1`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn pointwise_acc(acc: &mut [i32; 256], a: &[i32; 256], b: &[i32; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::pointwise_acc(acc, a, b) }
    }

    /// `reduce32` before an inverse transform, on sums of products with
    /// `y` and `s1`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn reduce(c: &mut [i32; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::reduce(c) }
    }

    /// `w` normalised and its high bits, on `w = A y`, for `gamma2 = (q - 1) / 32`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn w1_32(w: &mut [i32; 256], w1: &mut [i32; 256]) {
        // SAFETY: AVX2, as the caller guarantees; two distinct whole arrays.
        unsafe { crate::avx2_round::w1_32(w1.as_mut_ptr(), w.as_mut_ptr()) }
    }

    /// `w` normalised and its high bits, on `w = A y`, for `gamma2 = (q - 1) / 88`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn w1_88(w: &mut [i32; 256], w1: &mut [i32; 256]) {
        // SAFETY: AVX2, as the caller guarantees; two distinct whole arrays.
        unsafe { crate::avx2_round::w1_88(w1.as_mut_ptr(), w.as_mut_ptr()) }
    }

    /// `z = y + c s1` and its bound check.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn z(z: &mut [i32; 256], cs1: &[i32; 256], f: &mut [i32; 8], k: i32) {
        let mut flags = crate::rounding::Flags(*f);
        // SAFETY: as the caller guarantees.
        unsafe { avx2::z(z, cs1, &mut flags, &avx2::Bound([k; 8])) };
        *f = flags.0;
    }

    /// `w - c s2` and the bound check on its low bits, for `gamma2 = (q - 1) / 32`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn r0_32(w: &mut [i32; 256], cs2: &[i32; 256], f: &mut [i32; 8], k: i32) {
        let mut flags = crate::rounding::Flags(*f);
        let k = avx2::Bound([k; 8]);
        // SAFETY: AVX2, as the caller guarantees; whole arrays and vectors,
        // `w` and the flags distinct from the rest.
        unsafe {
            crate::avx2_round::r0_32(
                w.as_mut_ptr(),
                cs2.as_ptr(),
                flags.0.as_mut_ptr(),
                k.0.as_ptr(),
            )
        };
        *f = flags.0;
    }

    /// `w - c s2` and the bound check on its low bits, for `gamma2 = (q - 1) / 88`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn r0_88(w: &mut [i32; 256], cs2: &[i32; 256], f: &mut [i32; 8], k: i32) {
        let mut flags = crate::rounding::Flags(*f);
        let k = avx2::Bound([k; 8]);
        // SAFETY: AVX2, as the caller guarantees; whole arrays and vectors,
        // `w` and the flags distinct from the rest.
        unsafe {
            crate::avx2_round::r0_88(
                w.as_mut_ptr(),
                cs2.as_ptr(),
                flags.0.as_mut_ptr(),
                k.0.as_ptr(),
            )
        };
        *f = flags.0;
    }

    /// The hints and the check on `c t0`, against `w - c s2`, for
    /// `gamma2 = (q - 1) / 32`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn hint_32(h: &mut [i32; 256], ct0: &[i32; 256], w: &[i32; 256], f: &mut [i32; 8]) {
        let mut flags = crate::rounding::Flags(*f);
        // SAFETY: AVX2, as the caller guarantees; whole arrays and vectors,
        // `h` and the flags distinct from the rest.
        unsafe {
            crate::avx2_round::hint_32(
                h.as_mut_ptr(),
                ct0.as_ptr(),
                w.as_ptr(),
                flags.0.as_mut_ptr(),
            )
        };
        *f = flags.0;
    }

    /// The hints and the check on `c t0`, against `w - c s2`, for
    /// `gamma2 = (q - 1) / 88`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn hint_88(h: &mut [i32; 256], ct0: &[i32; 256], w: &[i32; 256], f: &mut [i32; 8]) {
        let mut flags = crate::rounding::Flags(*f);
        // SAFETY: AVX2, as the caller guarantees; whole arrays and vectors,
        // `h` and the flags distinct from the rest.
        unsafe {
            crate::avx2_round::hint_88(
                h.as_mut_ptr(),
                ct0.as_ptr(),
                w.as_ptr(),
                flags.0.as_mut_ptr(),
            )
        };
        *f = flags.0;
    }
}

pub mod encode;
// Test-only support for IronProof's Lean proof of the NTT: a FIPS 204
// reference file from the portable transform, and a pin on the AVX2 driver.
#[cfg(test)]
mod ironproof;
// Only builds with `std` hold what the parallel samplers fill; see `lanes`.
#[cfg(any(test, feature = "std"))]
mod lanes;
pub mod poly;
pub mod rounding;
pub mod sample;
mod scheme;
pub mod sign;
pub mod sign44;
pub mod sign87;

/// [`sign44::PreparedVerifyingKey`]: an ML-DSA-44 verification key decoded
/// and expanded once, for verifying many signatures under it.
pub type MlDsa44PreparedVerifyingKey = sign44::PreparedVerifyingKey;
/// [`sign::PreparedVerifyingKey`]: an ML-DSA-65 verification key decoded and
/// expanded once, for verifying many signatures under it.
pub type MlDsa65PreparedVerifyingKey = sign::PreparedVerifyingKey;
/// [`sign87::PreparedVerifyingKey`]: an ML-DSA-87 verification key decoded
/// and expanded once, for verifying many signatures under it.
pub type MlDsa87PreparedVerifyingKey = sign87::PreparedVerifyingKey;

/// [`sign44::PreparedSigningKey`]: an ML-DSA-44 signing key decoded and
/// expanded once, for signing many messages under it.
pub type MlDsa44PreparedSigningKey = sign44::PreparedSigningKey;
/// [`sign::PreparedSigningKey`]: an ML-DSA-65 signing key decoded and
/// expanded once, for signing many messages under it.
pub type MlDsa65PreparedSigningKey = sign::PreparedSigningKey;
/// [`sign87::PreparedSigningKey`]: an ML-DSA-87 signing key decoded and
/// expanded once, for signing many messages under it.
pub type MlDsa87PreparedSigningKey = sign87::PreparedSigningKey;
