//! FrodoKEM-1344, post-quantum key encapsulation from plain learning with
//! errors, in its two salted variants: FrodoKEM-1344-SHAKE and
//! FrodoKEM-1344-AES.
//!
//! # Use it only in a hybrid
//!
//! Use FrodoKEM only in a hybrid that includes a classical (ECDH) share:
//! derive the session key from its shared secret together with an ECDH one,
//! never from FrodoKEM's alone. Its designers write that "it is RECOMMENDED
//! to use FrodoKEM in combination with a classical scheme"
//! (draft-longa-cfrg-frodokem-04, section 10, as in -03), and BSI
//! TR-02102-1 "currently only recommends the hybrid use (see Section 2.2) of
//! quantum-safe methods in combination with classical methods" (section 2.4). Both name a
//! classical partner, so pairing it with ML-KEM alone would diversify the
//! lattice assumption without meeting their wording.
//!
//! This library's hybrid is `ic_hpke::mlkem1024_frodokem1344_p384`:
//! ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH on P-384 under an SP 800-227
//! combiner. The ontology never recommends FrodoKEM on its own; it offers
//! that hybrid where a policy rules out the smaller ones, such as with
//! Module-LWE excluded.
//!
//! Why it is here: its security rests on LWE over an unstructured matrix, not
//! on the module lattices ML-KEM rests on, so it is key establishment that a
//! result against Module-LWE would not reach. It is in ISO/IEC 18033-2:2006/
//! Amd 2:2026 according to its designers (that text was not read for this
//! implementation); NIST did not select it, and it is **not FIPS approved**.
//!
//! # What was implemented, and how it is checked
//!
//! From draft-longa-cfrg-frodokem-03 (2026-06-22), whose authors say it is
//! aligned with the ISO amendment for FrodoKEM-976 and FrodoKEM-1344. Cited
//! now as draft-longa-cfrg-frodokem-04 (5 December 2026; implemented from
//! -03, with which -04 agrees on every point the implementation depends on:
//! see docs/FIPS.md). Read
//! [`VERIFICATION`] for what has been checked. In short: every one of the
//! designers' 100 known-answer cases for each variant, from
//! microsoft/PQCrypto-LWEKE, reproduced exactly (the public key, secret key,
//! ciphertext and shared secret of each), with each case's randomness drawn
//! from the NIST CTR_DRBG those files were made with.
//!
//! eFrodoKEM, the ephemeral variant without a salt, is not provided. Nor are
//! FrodoKEM-640 and FrodoKEM-976.
//!
//! # Memory
//!
//! The public matrix `A` is 1344 x 1344 entries; it is generated a few rows at
//! a time while it is multiplied and never held. What each operation holds
//! on the stack, besides the caller's key and ciphertext buffers (21,520,
//! 43,088 and 21,696 bytes), is the secret `8 x 1344` matrix in one byte per
//! entry, generated rows of `A` (one at a time without `std`, four with it),
//! and, for encapsulation and decapsulation, an `8 x 1344` product of `u16`.
//! Measured from the stack adjustments in a release build for
//! thumbv7em-none-eabihf without `std` (rustc 1.100), summing the frames of
//! this crate along the deepest call chain: decapsulation 37 KiB with SHAKE
//! and 43 KiB with AES (whose generator also holds a key schedule and a
//! row of counter blocks), encapsulation about the same, key generation 12
//! and 18 KiB. The frames of the SHAKE and AES calls below them are not
//! included. With `std`, add 8 KiB for the three extra rows. Each
//! [`SelfTest`] holds a secret key and a ciphertext besides, 64 KiB, so about
//! 108 KiB in all.
//!
//! # Example
//!
//! ```
//! use ic_frodokem::{FrodoKem1344Shake, CIPHERTEXT_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN};
//! # fn main() -> ic_core::Result<()> {
//! # let mut rng = ic_drbg::Rng::from_entropy(&[7u8; 32], b"frodokem doc")?;
//! let mut pk = vec![0u8; PUBLIC_KEY_LEN];
//! let mut sk = vec![0u8; SECRET_KEY_LEN];
//! FrodoKem1344Shake::keygen_slices(&mut rng, &mut pk, &mut sk)?;
//!
//! let mut ct = vec![0u8; CIPHERTEXT_LEN];
//! let mut sent = [0u8; 32];
//! FrodoKem1344Shake::encapsulate_slices(&mut rng, &pk, &mut ct, &mut sent)?;
//!
//! let mut received = [0u8; 32];
//! FrodoKem1344Shake::decapsulate_slices(&sk, &ct, &mut received)?;
//! assert_eq!(sent, received);
//! // Never use `sent` alone: combine it with an ECDH secret, as
//! // ic_hpke::mlkem1024_frodokem1344_p384 does.
//! # Ok(())
//! # }
//! ```
//!
//! [`SelfTest`]: ic_core::traits::SelfTest

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

// FrodoKEM is not approved, so a build with `--cfg ic_approved_only` leaves
// it out, as it leaves out every algorithm approved mode does not permit.
#[cfg(not(ic_approved_only))]
mod kem;
#[cfg(not(ic_approved_only))]
mod matrix;
#[cfg(not(ic_approved_only))]
mod variants;

#[cfg(not(ic_approved_only))]
pub use kem::{
    CIPHERTEXT_LEN, ENCAPS_RANDOMNESS_LEN, KEYGEN_RANDOMNESS_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN,
    SHARED_SECRET_LEN,
};
#[cfg(not(ic_approved_only))]
pub use variants::{FrodoKem1344Aes, FrodoKem1344Shake};

/// The secret-handling helpers, for `scripts/ct-audit` to compile and read
/// after LTO. Not API, not covered by semver.
#[cfg(all(not(ic_approved_only), feature = "ct-probes"))]
#[doc(hidden)]
pub mod ct_probes {
    /// `Sample` of one 16-bit string (section 6.5).
    pub fn sample(r: u16) -> u16 {
        crate::matrix::sample(r)
    }

    /// `dc` of one entry of `M` (section 6.3), which decapsulation applies to
    /// a value computed from the secret `S`.
    pub fn decode(c: u16) -> u8 {
        crate::matrix::decode_coeff(c)
    }

    /// Decapsulation's comparison and selection, on eight entries: the
    /// sixteen packed bytes compared with eight recomputed entries, then
    /// `k'` or `s` written to `out`.
    pub fn verify_select(
        packed: &[u8; 16],
        words: &[u16; 8],
        k: &[u8; 32],
        s: &[u8; 32],
        out: &mut [u8; 32],
    ) {
        crate::kem::select_key(crate::kem::verify(packed, words), k, s, out);
    }
}

/// What has and has not been checked.
pub const VERIFICATION: &str = "FrodoKEM-1344-SHAKE and FrodoKEM-1344-AES each against all \
                                100 known-answer cases of the designers' KAT files \
                                (microsoft/PQCrypto-LWEKE 6f92cb7), every byte of key pair, \
                                ciphertext and shared secret; the components against the \
                                draft's own rules (sampler over every input, distribution \
                                against Table 4, pack order, matrix indexing). Not FIPS \
                                approved, and not validated.";
