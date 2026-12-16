//! # ic-hash — FIPS 180-4 and FIPS 202 hash functions
//!
//! Pure-Rust, `no_std`, allocation-free implementations of the SHA-2 and SHA-3
//! families plus the SHAKE extendable-output functions.
//!
//! ```
//! use ic_hash::Sha256;
//! use ic_core::traits::Digest;
//!
//! let d = Sha256::digest(b"abc")?;
//! assert_eq!(
//!     ic_core::codec::hex(d.as_ref()),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! Producing output refuses with `ModuleErrorState` once the module has
//! failed, which is why `digest` returns a `Result`; see
//! [`ic_core::traits::Digest`].
//!
//! Every type here implements [`ic_core::traits::Digest`] (or [`ic_core::traits::Xof`])
//! and [`ic_core::traits::SelfTest`], so `ic-fips` can drive their known-answer
//! tests generically.
#![cfg_attr(not(feature = "std"), no_std)]
// `deny` rather than `forbid`, and the difference is the point: one module is
// allowed unsafe and every other line in this crate is a compile error. The
// allowance below marks the only place a CPU intrinsic is called. This crate
// forbade it outright until SHA-256 gained a SHA-NI backend, which was worth
// roughly seven times the throughput on hardware that has it and cannot be
// written any other way.
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

// Each `not(ic_approved_only)` below is an algorithm FIPS approved mode does
// not permit, left out of that build; see `ic_core::APPROVED_ONLY`.
#[cfg(not(ic_approved_only))]
pub mod blake2;
#[cfg(not(ic_approved_only))]
pub mod blake3;
#[cfg(not(ic_approved_only))]
pub mod sha1dc;
// SHA-NI, behind runtime detection. See `sha2::x86`.
#[allow(unsafe_code)]
mod sha2;
mod sha3;
pub mod sp800_185;

#[cfg(not(ic_approved_only))]
pub use blake2::{blake2b_long, Blake2b, Blake2s};
#[cfg(not(ic_approved_only))]
pub use blake3::{Blake3, Blake3Reader};
#[cfg(not(ic_approved_only))]
pub use sha1dc::Sha1Dc;
pub use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
// HMAC fast paths on SHA-NI (SHA-256) and AVX2+BMI2 (64-bit SHA-2), for
// `ic_mac`. Not API.
#[doc(hidden)]
pub use sha2::{
    hmac_sha256_finish, hmac_sha256_finish_into, hmac_sha256_one_shot, hmac_sha384_finish,
    hmac_sha384_finish_into, hmac_sha384_one_shot, hmac_sha512_224_finish,
    hmac_sha512_224_finish_into, hmac_sha512_224_one_shot, hmac_sha512_256_finish,
    hmac_sha512_256_finish_into, hmac_sha512_256_one_shot, hmac_sha512_finish,
    hmac_sha512_finish_into, hmac_sha512_one_shot, pbkdf2_hmac_sha256_iterate,
};
pub use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256, XofReader};
// Four SHAKE or SHA3-256 streams in step, for ML-KEM. Not API: hidden, and free
// to change in any release.
#[doc(hidden)]
pub use sha3::{KeccakX4, KeccakX8, Rate136};
// The ARMv8 SHA-2 kernels and the x86-64 HMAC-SHA256 compositions, for
// scripts/ct-audit. Not API.
#[cfg(all(
    feature = "ct-probes",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", feature = "aarch64-crypto")
    )
))]
#[doc(hidden)]
pub use sha2::ct_probes;
// The eight-way Keccak assembly, for scripts/ct-audit. Not API.
#[cfg(all(target_arch = "x86_64", feature = "ct-probes"))]
#[doc(hidden)]
pub use sha3::ct_probes as sha3_ct_probes;
pub use sp800_185::{CShake128, CShake256};
pub use sp800_185::{ParallelHash128, ParallelHash256, TupleHash128, TupleHash256};

/// Dynamic identifiers for the digests in this crate, as used by the ontology
/// and the agent-facing dispatch layer.
pub const DIGEST_IDS: &[&str] = &[
    #[cfg(not(ic_approved_only))]
    "blake2b",
    #[cfg(not(ic_approved_only))]
    "blake2s",
    #[cfg(not(ic_approved_only))]
    "blake3",
    "sha2-224",
    "sha2-256",
    "sha2-384",
    "sha2-512",
    "sha2-512-224",
    "sha2-512-256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
];

/// Dynamic identifiers for the extendable-output functions in this crate.
pub const XOF_IDS: &[&str] = &["shake128", "shake256"];
