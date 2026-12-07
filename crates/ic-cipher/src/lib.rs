//! # ic-cipher — block ciphers, stream ciphers, and AEADs
//!
//! Pure-Rust, `no_std`, dependency-free implementations of AES (FIPS 197),
//! the SP 800-38A confidentiality modes, AES-GCM (SP 800-38D), and the
//! RFC 8439 ChaCha20-Poly1305 suite.
//!
//! ```
//! use ic_cipher::{Aes256Gcm, Opener, Sealer};
//!
//! // A session key, from a key exchange and a KDF in real use.
//! let key = [0x2a; 32];
//! let mut tx = Sealer::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut rx = Opener::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut buf = *b"ship it";
//! let mut tag = [0u8; 16];
//! let nonce = tx.seal(b"context", &mut buf, &mut tag)?;
//! rx.open(&nonce, b"context", &mut buf, &tag)?;
//! assert_eq!(&buf, b"ship it");
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! [`Sealer`] chooses every nonce itself and [`Opener`] refuses replays; for
//! datagrams, which arrive reordered, [`WindowedOpener`] accepts each counter
//! once within an anti-replay window. See [`sealer`] for when that is enough. The AEAD types underneath take a nonce
//! from the caller, which is what protocols with their own nonce rules (TLS,
//! QUIC, HPKE) need, and which is where nonce reuse comes from.
//!
//! ## Backend status
//!
//! AES computes its S-box algebraically and GHASH multiplies without tables, so
//! neither touches a key-dependent memory address — the cache-timing channel
//! that table-driven AES leaves open is closed by construction.
//!
//! Three backends sit behind the same traits, chosen by the CPU and never by
//! key material: AES-NI with PCLMULQDQ on x86-64, the ARMv8 AES and `PMULL`
//! instructions behind a feature, and a portable one everywhere else. The portable AES path
//! is bitsliced for encryption — four blocks at a time in transposed form, at
//! roughly the rate of RustCrypto's fixsliced implementation. Decryption is
//! not bitsliced and runs a byte at a time, which is correct and slow; the
//! modes that move volume (CTR, GCM, GCM-SIV) only encrypt.
//!
//! `ic_ontology::runtime::backend()` reports which one is active, so an agent
//! can decide whether a workload belongs here.
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
// Every unsafe operation inside an unsafe fn must be marked explicitly, so the
// SIMD backends cannot smuggle one in under the function signature.
#![forbid(unsafe_op_in_unsafe_fn)]
// And unsafe may only appear where a CPU intrinsic is being called, which is
// what the allowances below mark. Everywhere else in this crate -- the modes,
// the key wrapping, the field arithmetic -- it is a compile error.
#![deny(unsafe_code)]
#![warn(clippy::all)]

// AES-NI and the ARMv8 crypto extensions, behind runtime detection.
#[allow(unsafe_code)]
pub mod aes;

// Each `not(ic_approved_only)` below is an algorithm FIPS approved mode does
// not permit, left out of that build; see `ic_core::APPROVED_ONLY`.
//
// AVX2 for the ChaCha20 keystream, behind runtime detection.
#[allow(unsafe_code)]
#[cfg(not(ic_approved_only))]
pub mod chacha;
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "std", all(feature = "ct-probes", not(ic_approved_only)))
))]
// The carry-less multiply instruction.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod clmul;
// The ARMv8 `PMULL` GHASH, behind the `aarch64-crypto` feature and runtime
// detection; its structure is shared with a software model, which runs under
// test on every host.
#[cfg(any(
    test,
    all(
        target_arch = "aarch64",
        feature = "aarch64-crypto",
        any(feature = "std", feature = "ct-probes")
    )
))]
mod armv8_ghash;
#[cfg(test)]
mod armv8_ghash_model;
#[cfg(all(
    target_arch = "aarch64",
    feature = "aarch64-crypto",
    any(feature = "std", feature = "ct-probes")
))]
#[allow(unsafe_code)]
mod pmull;
// The x86-64 ChaCha20 and Poly1305 kernels, for scripts/ct-audit.
#[cfg(all(feature = "ct-probes", not(ic_approved_only)))]
#[allow(unsafe_code, missing_docs)]
#[doc(hidden)]
pub mod ct_probes;
// AES-CCM (SP 800-38C, RFC 3610), from the block cipher alone.
pub mod ccm;
// GHASH via CLMUL when the CPU has it.
#[allow(unsafe_code)]
pub mod gcm;
#[cfg(not(ic_approved_only))]
pub mod gcm_siv;
// AES-GCM as one fused pass: AES-NI or VAES rounds interleaved with the
// carry-less multiply, behind runtime detection. The wide instructions are
// inline assembly because their intrinsics postdate the MSRV. Without `std`
// there is no detection, and it is here only for `ct_probes` to reach.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "std", all(feature = "ct-probes", not(ic_approved_only)))
))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod gcm_x86;
// The 128- and 256-bit fused kernels' bulk loops, in assembly. Needs no `std`
// itself, so `ct_probes` can reach it in the build `scripts/ct-audit` reads.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "std", all(feature = "ct-probes", not(ic_approved_only)))
))]
#[allow(unsafe_code)]
mod gcm_x86_asm;
pub mod gf;
pub mod keywrap;
pub mod modes;
// CTR, XTS, CBC decryption and POLYVAL on 512-bit VAES and VPCLMULQDQ, in
// assembly, behind the same detection as AES-GCM's 512-bit kernel.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "std", all(feature = "ct-probes", not(ic_approved_only)))
))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod modes_x86_asm;
// Uses the IETF modes too, which approved-only builds leave out.
#[cfg(all(test, not(ic_approved_only)))]
mod mode_backend_tests;
// AES-OCB3 (RFC 7253): an IETF mode, not an approved one.
#[cfg(not(ic_approved_only))]
pub mod ocb3;
// chacha20-poly1305@openssh.com: SSH's packet cipher, not an approved one.
#[cfg(not(ic_approved_only))]
pub mod openssh;
#[cfg(not(ic_approved_only))]
pub mod polyval;
pub mod sealer;
#[cfg(not(ic_approved_only))]
pub mod shamir;
// AES-SIV (RFC 5297): an IETF construction, not an approved one.
#[cfg(not(ic_approved_only))]
pub mod siv;
// AES-XTS (IEEE 1619, SP 800-38E): confidentiality for storage only.
pub mod xts;

pub use aes::{Aes128, Aes192, Aes256};
pub use ccm::{Aes128Ccm, Aes192Ccm, Aes256Ccm};
#[cfg(not(ic_approved_only))]
pub use chacha::{chacha20_xor, ChaCha20Poly1305, Poly1305, XChaCha20Poly1305};
pub use gcm::{Aes128Gcm, Aes192Gcm, Aes256Gcm, GcmLimits};
#[cfg(not(ic_approved_only))]
pub use gcm_siv::{Aes128GcmSiv, Aes256GcmSiv};
pub use keywrap::{Aes128Kw, Aes128Kwp, Aes192Kw, Aes192Kwp, Aes256Kw, Aes256Kwp};
pub use modes::{cbc_decrypt, cbc_encrypt, ctr_xor, pkcs7_pad, pkcs7_unpad};
#[cfg(not(ic_approved_only))]
pub use ocb3::{Aes128Ocb3, Aes192Ocb3, Aes256Ocb3};
pub use sealer::{Opener, Sealer, WindowedOpener};
#[cfg(not(ic_approved_only))]
pub use siv::{AesSiv256, AesSiv384, AesSiv512};
pub use xts::{Aes128Xts, Aes256Xts};

/// Ontology identifiers for the AEADs this crate provides.
pub const AEAD_IDS: &[&str] = &[
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-ccm",
    "aes-192-ccm",
    "aes-256-ccm",
    #[cfg(not(ic_approved_only))]
    "aes-siv-256",
    #[cfg(not(ic_approved_only))]
    "aes-siv-384",
    #[cfg(not(ic_approved_only))]
    "aes-siv-512",
    #[cfg(not(ic_approved_only))]
    "aes-128-ocb3",
    #[cfg(not(ic_approved_only))]
    "aes-192-ocb3",
    #[cfg(not(ic_approved_only))]
    "aes-256-ocb3",
    #[cfg(not(ic_approved_only))]
    "chacha20-poly1305",
    #[cfg(not(ic_approved_only))]
    "xchacha20-poly1305",
    #[cfg(not(ic_approved_only))]
    "chacha20-poly1305-openssh",
];

/// Ontology identifiers for the raw block ciphers this crate provides.
pub const BLOCK_CIPHER_IDS: &[&str] = &["aes-128", "aes-192", "aes-256"];
