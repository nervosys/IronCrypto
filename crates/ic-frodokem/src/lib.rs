//! FrodoKEM, post-quantum key encapsulation from plain learning with errors:
//! all twelve parameter sets of draft-longa-cfrg-frodokem-04, section 9.
//!
//! | Size | Salted (any number of ciphertexts) | Ephemeral (fewer than 2^8 per key) |
//! |------|------------------------------------|------------------------------------|
//! | n = 640, category 1 | [`FrodoKem640Shake`], [`FrodoKem640Aes`] | [`EFrodoKem640Shake`], [`EFrodoKem640Aes`] |
//! | n = 976, category 3 | [`FrodoKem976Shake`], [`FrodoKem976Aes`] | [`EFrodoKem976Shake`], [`EFrodoKem976Aes`] |
//! | n = 1344, category 5 | [`FrodoKem1344Shake`], [`FrodoKem1344Aes`] | [`EFrodoKem1344Shake`], [`EFrodoKem1344Aes`] |
//!
//! The SHAKE and AES types of a set differ only in how the public matrix `A`
//! is generated (section 6.7); they do not interoperate. Each type carries
//! its sizes as constants (`PUBLIC_KEY_LEN` and so on); the crate-level
//! constants are FrodoKEM-1344's, the set this library's hybrid uses.
//!
//! Prefer FrodoKEM-976 or FrodoKEM-1344, salted. BSI TR-02102-1 recommends
//! those two; FrodoKEM-640 is at category 1, and its designers say
//! ISO/IEC 18033-2:2006/Amd 2 leaves it out. eFrodoKEM "MUST NOT be used in
//! applications in which a single public key may produce 2^8 ciphertexts or
//! more" (section 8), which nothing in an API can enforce: use it only where
//! each key pair is used for one exchange, or a known few.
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
//! aligned with the ISO amendment for FrodoKEM-976 and FrodoKEM-1344 (and
//! their ephemeral forms). Cited
//! now as draft-longa-cfrg-frodokem-04 (5 December 2026; implemented from
//! -03, with which -04 agrees on every point the implementation depends on:
//! see docs/FIPS.md). Read
//! [`VERIFICATION`] for what has been checked. In short: every one of the
//! designers' 100 known-answer cases for each of the twelve sets, from
//! microsoft/PQCrypto-LWEKE (`FrodoKEM/KAT/` and `eFrodoKEM/KAT/`),
//! reproduced exactly (the public key, secret key, ciphertext and shared
//! secret of each), with each case's randomness drawn from the NIST CTR_DRBG
//! those files were made with.
//!
//! One body serves every set: the arithmetic is generic over `n` and over the
//! set's `D`, `B`, seed and salt lengths, error table and SHAKE (Tables 1 to
//! 5), and eFrodoKEM is that body with an empty salt and the shorter
//! `seedSE` of Table 3. For FrodoKEM-640, q = 2^15: the arithmetic is done
//! modulo 2^16, which agrees modulo 2^15, and entries are reduced where they
//! are packed, compared and decoded.
//!
//! # Memory
//!
//! The public matrix `A` is n x n entries; it is generated a few rows at a
//! time while it is multiplied and never held. What each operation holds on
//! the stack, besides the caller's key and ciphertext buffers (21,520,
//! 43,088 and 21,696 bytes for FrodoKEM-1344), is the secret `8 x n` matrix
//! in one byte per entry, generated rows of `A` (one at a time without
//! `std`, four with it), and, for encapsulation and decapsulation, an `8 x
//! n` product of `u16`. Measured for FrodoKEM-1344 from the stack
//! adjustments in a release build for thumbv7em-none-eabihf without `std`
//! (rustc 1.100), summing the frames of this crate along the deepest call
//! chain: decapsulation 37 KiB with SHAKE and 43 KiB with AES (whose
//! generator also holds a key schedule and a row of counter blocks),
//! encapsulation about the same, key generation 12 and 18 KiB. The frames of
//! the SHAKE and AES calls below them are not included. With `std`, add
//! 8 KiB for the three extra rows. Each [`SelfTest`] holds a secret key and
//! a ciphertext besides, 64 KiB, so about 108 KiB in all. The buffers that
//! make up most of this are proportional to n, so FrodoKEM-976 and -640 need
//! roughly 976/1344 and 640/1344 of it, plus a fixed part of a few KiB;
//! that is an estimate, not a measurement.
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
mod params;
#[cfg(not(ic_approved_only))]
mod variants;

#[cfg(not(ic_approved_only))]
pub use variants::{
    EFrodoKem1344Aes, EFrodoKem1344Shake, EFrodoKem640Aes, EFrodoKem640Shake, EFrodoKem976Aes,
    EFrodoKem976Shake, FrodoKem1344Aes, FrodoKem1344Shake, FrodoKem640Aes, FrodoKem640Shake,
    FrodoKem976Aes, FrodoKem976Shake,
};

/// Bytes of a FrodoKEM-1344 public key, `seedA || b`: 21,520 (Table 6). The
/// other sets' sizes are constants of their types, such as
/// [`FrodoKem976Shake::PUBLIC_KEY_LEN`].
#[cfg(not(ic_approved_only))]
pub const PUBLIC_KEY_LEN: usize = FrodoKem1344Shake::PUBLIC_KEY_LEN;
/// Bytes of a FrodoKEM-1344 secret key, `s || seedA || b || S^T || pkh`:
/// 43,088 (Table 6).
#[cfg(not(ic_approved_only))]
pub const SECRET_KEY_LEN: usize = FrodoKem1344Shake::SECRET_KEY_LEN;
/// Bytes of a FrodoKEM-1344 ciphertext, `c1 || c2 || salt`: 21,696 (Table 6).
#[cfg(not(ic_approved_only))]
pub const CIPHERTEXT_LEN: usize = FrodoKem1344Shake::CIPHERTEXT_LEN;
/// Bytes of a FrodoKEM-1344 shared secret: 32 (Table 6).
#[cfg(not(ic_approved_only))]
pub const SHARED_SECRET_LEN: usize = FrodoKem1344Shake::SHARED_SECRET_LEN;
/// Bytes of randomness FrodoKEM-1344 key generation takes: `s || seedSE ||
/// z`, 32 + 64 + 16, drawn in that order (section 7.1, and one call in the
/// designers' `crypto_kem_keypair`).
#[cfg(not(ic_approved_only))]
pub const KEYGEN_RANDOMNESS_LEN: usize = FrodoKem1344Shake::KEYGEN_RANDOMNESS_LEN;
/// Bytes of randomness FrodoKEM-1344 encapsulation takes: `u || salt`, 32 +
/// 64 (section 7.2, one call in `crypto_kem_enc`).
#[cfg(not(ic_approved_only))]
pub const ENCAPS_RANDOMNESS_LEN: usize = FrodoKem1344Shake::ENCAPS_RANDOMNESS_LEN;

/// The secret-handling helpers, for `scripts/ct-audit` to compile and read
/// after LTO. Not API, not covered by semver. The unsuffixed ones are
/// FrodoKEM-1344's; the sampler and decoder differ per set in their table
/// and in `D` and `B`, and FrodoKEM-640's comparison in its 15-bit packing.
#[cfg(all(not(ic_approved_only), feature = "ct-probes"))]
#[doc(hidden)]
pub mod ct_probes {
    use crate::params::{Frodo1344, Frodo640, Frodo976, Params};

    /// `Sample` of one 16-bit string (section 6.5), FrodoKEM-1344's table.
    pub fn sample(r: u16) -> u16 {
        crate::matrix::sample(<Frodo1344 as Params<1344>>::T_CHI, r)
    }

    /// `Sample` with FrodoKEM-976's table.
    pub fn sample_976(r: u16) -> u16 {
        crate::matrix::sample(<Frodo976 as Params<976>>::T_CHI, r)
    }

    /// `Sample` with FrodoKEM-640's table.
    pub fn sample_640(r: u16) -> u16 {
        crate::matrix::sample(<Frodo640 as Params<640>>::T_CHI, r)
    }

    /// `dc` of one entry of `M` (section 6.3), which decapsulation applies to
    /// a value computed from the secret `S`: D = 16, B = 4.
    pub fn decode(c: u16) -> u8 {
        crate::matrix::decode_coeff(16, 4, c)
    }

    /// `dc` for FrodoKEM-976: D = 16, B = 3.
    pub fn decode_976(c: u16) -> u8 {
        crate::matrix::decode_coeff(16, 3, c)
    }

    /// `dc` for FrodoKEM-640: D = 15, B = 2.
    pub fn decode_640(c: u16) -> u8 {
        crate::matrix::decode_coeff(15, 2, c)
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
        crate::kem::select_key(crate::kem::verify(16, packed, words), k, s, out);
    }

    /// As [`verify_select`], for FrodoKEM-640: fifteen packed bytes, 15-bit
    /// entries, a 16-byte secret.
    pub fn verify_select_640(
        packed: &[u8; 15],
        words: &[u16; 8],
        k: &[u8; 16],
        s: &[u8; 16],
        out: &mut [u8; 16],
    ) {
        crate::kem::select_key(crate::kem::verify(15, packed, words), k, s, out);
    }
}

/// What has and has not been checked.
pub const VERIFICATION: &str = "All twelve sets (FrodoKEM and eFrodoKEM at 640, 976 and 1344, \
                                each with SHAKE and with AES) each against all 100 \
                                known-answer cases of the designers' KAT files \
                                (microsoft/PQCrypto-LWEKE 6f92cb7, FrodoKEM/KAT and \
                                eFrodoKEM/KAT), every byte of key pair, ciphertext and shared \
                                secret; the components against the draft's own rules (sampler \
                                over every input for each table, distributions against Table \
                                4, encoding and 15- and 16-bit pack order bit by bit, matrix \
                                indexing). Not FIPS approved, and not validated.";
