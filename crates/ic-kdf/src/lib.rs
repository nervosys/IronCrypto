//! # ic-kdf — key derivation
//!
//! * [`hkdf`] — RFC 5869 extract-and-expand (SP 800-56C two-step).
//! * [`pbkdf2()`] — SP 800-132 password-based derivation.
//! * [`kbkdf`] — SP 800-108 counter-mode KDF over HMAC.
//! * [`ssh`] — the SSH key derivation of RFC 4253 section 7.2, as SP 800-135
//!   Rev. 1 section 5.2 specifies it.
//! * [`x963`] — the ANSI X9.63 KDF of SP 800-135 Rev. 1 section 4.1, which
//!   CMS key agreement uses.
//! * [`argon2()`] — RFC 9106 memory-hard password hashing.
//! * [`bcrypt`] — verifying bcrypt hashes, to move them to Argon2id.
//! * [`scrypt`] — RFC 7914 scrypt, the fallback where Argon2 is not available.
//! * [`yescrypt`] — verifying yescrypt and `$7$` hashes, to move them to
//!   Argon2id.
//! * [`password`] — one door for stored hashes of any of those formats:
//!   verify, and replace with Argon2id when they fall short.
//! * [`passphrase`] — a secret sealed under a passphrase: Argon2id and
//!   XChaCha20-Poly1305 in one versioned container.
//!
//! The HMAC-based functions are generic over the instantiation, so the same
//! code path serves SHA-256, SHA-384, SHA-512, and the SHA-3 family.
//!
//! ## Choosing between the two password KDFs
//!
//! [`pbkdf2()`] is the only *approved* option and is not memory-hard, so a GPU
//! attacks it far faster than a CPU defends it. [`argon2()`] is memory-hard and
//! is what RFC 9106 recommends, but is not FIPS-approved. If you have a FIPS
//! obligation the choice is made for you; otherwise reach for Argon2id.
//!
//! ```
//! use ic_kdf::hkdf::Hkdf;
//! use ic_core::traits::Kdf;
//! use ic_mac::HmacSha256;
//!
//! let mut key = [0u8; 32];
//! Hkdf::<HmacSha256>::derive(b"input keying material", b"salt", b"app v1", &mut key)?;
//! # Ok::<(), ic_core::Error>(())
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
// `deny` rather than `forbid`, as in ic-hash: one module may use unsafe, the
// AVX2 form of Argon2's compression function, and every other line in this
// crate is a compile error if it tries. It is allowed where it is declared,
// in `argon2`.
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

// Argon2 needs a large contiguous arena, so it is the one KDF here that
// requires an allocator — `alloc`, not the whole standard library, so it still
// builds for bare-metal targets that provide a global allocator.
extern crate alloc;

// Each `not(ic_approved_only)` below is an algorithm FIPS approved mode does
// not permit, left out of that build; see `ic_core::APPROVED_ONLY`.
#[cfg(not(ic_approved_only))]
pub mod argon2;
#[cfg(not(ic_approved_only))]
pub mod bcrypt;
pub mod hkdf;
pub mod kbkdf;
#[cfg(not(ic_approved_only))]
pub mod passphrase;
#[cfg(not(ic_approved_only))]
pub mod password;
pub mod pbkdf2;
#[cfg(not(ic_approved_only))]
pub mod scrypt;
pub mod ssh;
pub mod x963;
#[cfg(not(ic_approved_only))]
pub mod yescrypt;

#[cfg(not(ic_approved_only))]
pub use argon2::{argon2, Argon2Params, Variant};
pub use hkdf::Hkdf;
pub use kbkdf::kbkdf_counter;
pub use pbkdf2::pbkdf2;

/// Ontology identifiers for the KDFs this crate provides.
pub const KDF_IDS: &[&str] = &[
    #[cfg(not(ic_approved_only))]
    "argon2id",
    #[cfg(not(ic_approved_only))]
    "argon2d",
    #[cfg(not(ic_approved_only))]
    "argon2i",
    #[cfg(not(ic_approved_only))]
    "bcrypt",
    "hkdf-sha2-256",
    "hkdf-sha2-384",
    "hkdf-sha2-512",
    "pbkdf2-hmac-sha2-224",
    "pbkdf2-hmac-sha2-256",
    "pbkdf2-hmac-sha2-384",
    "pbkdf2-hmac-sha2-512",
    "pbkdf2-hmac-sha2-512-224",
    "pbkdf2-hmac-sha2-512-256",
    #[cfg(not(ic_approved_only))]
    "scrypt",
    "sp800-108-counter-hmac-sha2-256",
    "ssh-kdf",
    "x963-kdf",
    #[cfg(not(ic_approved_only))]
    "yescrypt",
];

/// The SHA-2 function under one of the SP 800-135 KDFs ([`ssh`], [`x963`]).
///
/// The protocol chooses it: an SSH key exchange method names its hash
/// (`curve25519-sha256`, `ecdh-sha2-nistp384`, `mlkem768x25519-sha256`), and
/// a CMS key agreement algorithm its KDF's (`dhSinglePass-stdDH-sha256kdf-scheme`).
/// SHA-1, which SP 800-135 also lists, is not offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sha2 {
    /// SHA-224. No SSH method uses it; SP 800-135 lists it and NIST's
    /// vectors cover it.
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl Sha2 {
    /// The digest length in bytes: the length of each block of KDF output.
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// The SP 800-132 floor for PBKDF2 iterations in new deployments.
///
/// SP 800-132 sets 1 000 as an absolute minimum; OWASP and the CMVP guidance
/// for modern hardware put the practical floor far higher. An agent that
/// derives a password-based key below this is warned by
/// [`pbkdf2::check_iterations`].
pub const PBKDF2_MIN_RECOMMENDED_ITERATIONS: u32 = 600_000;
