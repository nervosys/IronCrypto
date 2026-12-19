//! # IronCrypto
//!
//! An agentic-first, FIPS-oriented cryptography library in pure Rust, with a
//! machine-readable ontology so that autonomous callers can choose correctly
//! instead of guessing.
//!
//! ## The short version
//!
//! ```
//! use ironcrypto::prelude::*;
//!
//! // 1. Ask what to use, rather than picking a name from memory.
//! let choice = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED).unwrap();
//! assert_eq!(choice.primary.id, "aes-256-gcm");
//!
//! // 2. Use it. The sealer picks each nonce, so none is ever reused; the
//! //    receiver refuses replays. In real use the key comes from a key
//! //    exchange and a KDF, never a constant.
//! let key = [0x2a; 32];
//! let mut tx = Sealer::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut rx = Opener::<Aes256Gcm>::new(&key, *b"c->s")?;
//! let mut buf = *b"the payload";
//! let mut tag = [0u8; 16];
//! let nonce = tx.seal(b"context", &mut buf, &mut tag)?;
//! rx.open(&nonce, b"context", &mut buf, &tag)?;
//! assert_eq!(&buf, b"the payload");
//! # Ok::<(), ic_core::Error>(())
//! ```
//!
//! ## Why it is shaped this way
//!
//! Most cryptographic failures are not broken primitives. They are correct
//! primitives used wrongly: a reused nonce, an unauthenticated mode, a password
//! fed to a fast hash, a tag compared with `==`. A human learns those rules from
//! prose; an agent cannot. So the rules live in the
//! [`ic_ontology`] registry as data — with severities, consequences, and
//! parameter bounds — and the library refuses at runtime when it can.
//!
//! ## Defaults
//!
//! The default is NSA's CNSA 2.0 profile, deployed hybrid: [`recommend`] with
//! [`Policy::DEFAULT`] answers AES-256-GCM, SHA-384, HMAC-SHA-384,
//! HKDF-SHA-384, MLKEM1024-P384 and the ML-DSA-87 + ECDSA P-384 composite,
//! with PBKDF2-HMAC-SHA-512 and HMAC_DRBG over SHA-512 (which
//! `ic_drbg::Rng` runs) for the two intents the profile does not name. The
//! post-quantum hybrids on X25519, Ed25519 and Ed448 are the fallback, and
//! key agreement and signatures are never answered lattice-only, nor
//! classical-only outside a FIPS policy. Under one, where neither hybrid is
//! approved-mode, they are answered with ECDH and ECDSA on P-384, flagged
//! not quantum-safe (`Recommendation::quantum_safe`), with how to reach CNSA
//! 2.0. [`Policy::compat`] opts back to the rankings before. This follows the
//! profile; it is not a validation of it.
//!
//! ## The four entry points
//!
//! | goal | entry point |
//! |---|---|
//! | pick an algorithm | [`recommend`], [`ic_ontology::Query`] |
//! | use an algorithm | the re-exports in [`prelude`] |
//! | enforce a policy | [`ic_fips::check`], [`ic_fips::guarded`] |
//! | honour disabled assumptions, in or out of FIPS mode | [`assumption_allowed`], [`recommend`] |
//! | inspect this build | [`ic_ontology::runtime`] |
//!
//! ## Rules that hold for every algorithm
//!
//! Whichever algorithm [`recommend`] picks, these hold. They are data in
//! [`ic_ontology::RULES`], with the reason for each; the MCP server sends them
//! to a client when it connects, and `ic rules` prints them.
//!
//! * **Never reuse a (key, nonce) pair.** Use [`ic_cipher::Sealer`], which
//!   chooses each nonce, and [`ic_cipher::Opener`], which refuses replays. For
//!   datagrams, which arrive reordered, open with
//!   [`ic_cipher::WindowedOpener`], one per key: it accepts each counter once
//!   within an anti-replay window. For a store that can be restored from a
//!   backup or cloned, use `Sealer::derive`, a fresh salt and so a fresh key
//!   per opening, rather than persisting a counter.
//! * **Never use an unauthenticated mode alone.** CBC and CTR need a MAC;
//!   prefer an AEAD.
//! * **Never compare tags or MACs with ==.** Use [`ic_core::ct::verify`].
//! * **Never hash a password with a plain hash.** Use `ic_kdf::pbkdf2` with at
//!   least 600 000 iterations and 16 bytes of fresh salt, or Argon2id.
//! * **Never write a key into the code.** Derive it, draw it from
//!   `ic_drbg::Rng::from_os()`, or load it at run time.
//! * **Never deploy ML-KEM or ML-DSA alone.** Use `ic_hpke::mlkem1024_p384`
//!   (or `ic_hpke::xwing`) for key agreement and `ic_sig::composite` or
//!   `ic_slhdsa` for signatures; under FIPS, pair them with ECDH and ECDSA
//!   and require both halves.
//! * **Never use raw OS bytes as key material.** Use `ic_drbg::Rng::from_os()`.
//! * **Never use a raw X25519 or ECDH shared secret as a key.** Run it through
//!   HKDF with both public keys in `info`, or use `ic_hpke`.
//! * **Wrap secrets in Zeroizing.** Keys, derived keys, shared secrets.
//!
//! ## A build with only the approved algorithms
//!
//! [`ic_fips::check`] refuses a non-approved algorithm in approved mode, but
//! only when it is asked: a direct call to one is not refused. A build that
//! must not contain any can say so at compile time instead. In the
//! application's `.cargo/config.toml`:
//!
//! ```toml
//! [build]
//! rustflags = ["--cfg", "ic_approved_only"]
//! rustdocflags = ["--cfg", "ic_approved_only"]
//! ```
//!
//! Every algorithm FIPS 140-3 approved mode does not permit is then left out
//! of the build, so code that calls one does not compile; its ontology entry
//! reports `excluded` and [`recommend`] answers every policy as a FIPS one;
//! [`ic_fips::initialize`] brings the module up in approved mode, and it cannot
//! leave; and until it has run and passed the self-tests, every operation
//! that can refuse does, however it is called. An Ed25519 key, which arrives as data and so cannot be refused at
//! compile time, is refused by `ic_sig` and `ic_rustls` with
//! [`ErrorKind::NotApprovedInFipsMode`](ic_core::ErrorKind::NotApprovedInFipsMode).
//! None of this makes the module validated.
//!
//! A cfg rather than a Cargo feature, because a feature that removes API is
//! not additive: any dependency that turned it on would remove these
//! algorithms from every crate in the build. See [`ic_core::APPROVED_ONLY`].
//!
//! Each of these compiles in the default build and does not compile in that
//! one, and the documentation tests check both:
//!
#![cfg_attr(ic_approved_only, doc = "```compile_fail")]
#![cfg_attr(not(ic_approved_only), doc = "```")]
//! use ironcrypto::prelude::*;
//! let _ = ironcrypto::cipher::ChaCha20Poly1305::new(&[0u8; 32]);
//! ```
//!
#![cfg_attr(ic_approved_only, doc = "```compile_fail")]
#![cfg_attr(not(ic_approved_only), doc = "```")]
//! use ironcrypto::prelude::*;
//! let _ = ironcrypto::ec::Ed25519::public_key(&[7u8; 32], &mut [0u8; 32]);
//! ```
//!
#![cfg_attr(ic_approved_only, doc = "```compile_fail")]
#![cfg_attr(not(ic_approved_only), doc = "```")]
//! let _ = ironcrypto::kdf::argon2::Variant::Argon2id;
//! ```
//!
//! ## Honest limits
//!
//! * **Not CMVP validated.** The FIPS machinery is real; the certificate does
//!   not exist. See [`ic_fips::VALIDATION_STATEMENT`].
//! * **RSA key generation is variable time**, by design and like every other
//!   implementation: the prime search branches on candidate values. Generate
//!   keys somewhere an attacker is not measuring. Signing and decryption are
//!   constant time in the exponent.
//! * **An RSA private key is about four and a half kilobytes**, whatever its
//!   size from 2048 to 8192 bits, because every integer inside is a
//!   fixed-capacity buffer. That is what keeps the crate allocation free; box
//!   it on a small stack.
//! * **Post-quantum means every parameter set of ML-KEM and ML-DSA.**
//!   ML-KEM-512, -768 and -1024 are each checked against NIST's ACVP vectors,
//!   50 cases apiece, and ML-DSA-44, -65 and -87 against 55 apiece. All are
//!   available in the approved mode. [`recommend`] answers with none of them
//!   alone: by default with MLKEM1024-P384 and the ML-DSA-87 + ECDSA P-384
//!   composite, CNSA 2.0's sets deployed hybrid.
//!   SLH-DSA is not implemented; the ontology lists it as `planned` so that a
//!   request for it resolves to an absence rather than to nothing.
//! * **ARM acceleration is behind a feature and unmeasured.** x86-64 gets
//!   AES-NI and PCLMULQDQ, selected at run time. On AArch64 the ARMv8 AES,
//!   `PMULL`, SHA-256 and SHA-512 instructions are used behind the
//!   off-by-default `aarch64-crypto` feature; they have been run under QEMU
//!   emulation, not on ARM hardware, and their speed has not been measured.
//!   Without the feature an ARM build is portable throughout, and
//!   [`recommend`] still answers AES-256-GCM, CNSA 2.0's, naming
//!   ChaCha20-Poly1305 as the faster second option (`Policy::compat` prefers
//!   it there, as before). Everywhere else runs the portable constant-time
//!   code.
//!
//! Each of those is queryable at runtime through
//! [`ic_ontology::runtime::capabilities`], so an agent can discover them
//! without reading this page.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

pub use ic_cipher as cipher;
pub use ic_core as core_types;
#[cfg(all(ic_experimental, not(ic_approved_only)))]
pub use ic_core::its;
pub use ic_drbg as drbg;
pub use ic_ec as ec;
pub use ic_fips as fips;
// FrodoKEM-1344 is not approved, and `--cfg ic_approved_only` empties the
// crate; a component for a hybrid, never recommended on its own.
#[cfg(not(ic_approved_only))]
pub use ic_frodokem as frodokem;
pub use ic_hash as hash;
pub use ic_hpke as hpke;
pub use ic_kdf as kdf;
pub use ic_lms as lms;
pub use ic_mac as mac;
pub use ic_mldsa as mldsa;
pub use ic_mlkem as mlkem;
pub use ic_ontology as ontology;
pub use ic_pkix as pkix;
pub use ic_ratchet as ratchet;
pub use ic_rsa as rsa;
pub use ic_sig as sig;
pub use ic_slhdsa as slhdsa;
pub use ic_xmss as xmss;

/// Everything needed for ordinary use, in one import.
pub mod prelude {
    pub use ic_core::traits::{
        Aead, Algorithm, BlockCipher, Digest, Drbg, Kdf, KeyAgreement, Mac, RandomSource, SelfTest,
        SignatureScheme, Xof,
    };
    pub use ic_core::{Error, ErrorKind, Result, Zeroize, Zeroizing};

    pub use ic_cipher::{Aes128, Aes192, Aes256};
    pub use ic_cipher::{Aes128Ccm, Aes192Ccm, Aes256Ccm};
    pub use ic_cipher::{Aes128Gcm, Aes192Gcm, Aes256Gcm};
    #[cfg(not(ic_approved_only))]
    pub use ic_cipher::{Aes128GcmSiv, Aes256GcmSiv};
    pub use ic_cipher::{Aes128Kw, Aes192Kwp, Aes256Kw, Aes256Kwp};
    #[cfg(not(ic_approved_only))]
    pub use ic_cipher::{Aes128Ocb3, Aes192Ocb3, Aes256Ocb3};
    pub use ic_cipher::{Aes128Xts, Aes256Xts};
    #[cfg(not(ic_approved_only))]
    pub use ic_cipher::{AesSiv256, AesSiv384, AesSiv512};
    #[cfg(not(ic_approved_only))]
    pub use ic_cipher::{ChaCha20Poly1305, XChaCha20Poly1305};
    pub use ic_cipher::{Opener, Sealer, WindowedOpener};
    pub use ic_ec::p256::{EcdhP256, EcdsaP256Sha256};
    pub use ic_ec::p384::{EcdhP384, EcdsaP384Sha384};
    pub use ic_ec::p521::{EcdhP521, EcdsaP521Sha512};
    #[cfg(not(ic_approved_only))]
    pub use ic_ec::{EcdhBrainpoolP256r1, EcdsaBrainpoolP256r1Sha256};
    #[cfg(not(ic_approved_only))]
    pub use ic_ec::{EcdhBrainpoolP384r1, EcdsaBrainpoolP384r1Sha384};
    #[cfg(not(ic_approved_only))]
    pub use ic_ec::{EcdhBrainpoolP512r1, EcdsaBrainpoolP512r1Sha512};
    #[cfg(not(ic_approved_only))]
    pub use ic_ec::{EcdhSecp256k1, EcdsaSecp256k1Sha256};
    #[cfg(not(ic_approved_only))]
    pub use ic_ec::{Ed25519, X25519, X448};
    #[cfg(not(ic_approved_only))]
    pub use ic_hash::{Blake2b, Blake2s, Blake3};
    pub use ic_hash::{CShake128, CShake256};
    pub use ic_hash::{ParallelHash128, ParallelHash256, TupleHash128, TupleHash256};
    pub use ic_hash::{Sha256, Sha384, Sha3_256, Sha3_512, Sha512, Shake128, Shake256};
    #[cfg(not(ic_approved_only))]
    pub use ic_kdf::argon2::{argon2, Argon2Params, Variant};
    pub use ic_kdf::{pbkdf2, Hkdf};
    pub use ic_mac::{CmacAes256, HmacSha256, HmacSha384, HmacSha512};
    pub use ic_mac::{Kmac128, Kmac256};
    pub use ic_rsa::{Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe6144, Ffdhe8192};
    pub use ic_rsa::{Modp2048, Modp3072, Modp4096, Modp6144, Modp8192};
    pub use ic_rsa::{OaepSha256, OaepSha384, OaepSha512};
    pub use ic_rsa::{Pkcs1Sha256, Pkcs1Sha384, Pkcs1Sha512, PssSha256, PssSha384, PssSha512};
    pub use ic_rsa::{RsaPrivateKey, RsaPublicKey};

    pub use ic_pkix::{pem, PrivateKeyInfo, PublicKeyInfo};

    #[cfg(feature = "std")]
    pub use ic_drbg::Rng;

    pub use crate::{assumption_allowed, recommend};
    pub use ic_ontology::select::{Intent, NoRecommendation, Policy, Preference, Recommendation};
    pub use ic_ontology::{Class, FipsStatus, Purpose, Query};
}

#[cfg(ic_experimental)]
pub mod resilience;
pub use ic_fips::assumption_allowed;
pub use ic_ontology::select::{Intent, Policy, Preference};

/// Ask what to use for `intent` under `policy`, leaving out everything that
/// rests on an assumption disabled with [`ic_fips::disable_assumption`].
///
/// [`ic_ontology::select::recommend`] with [`ic_fips::policy_with_disabled`]
/// applied, so the answer never names an algorithm that
/// [`assumption_allowed`] refuses. That holds whatever state the module is
/// in: a caller outside FIPS mode, or before [`initialize`], gets the same
/// answer as one inside it. The ontology's own `recommend` does not consult
/// the switch, and is there for a caller that wants the unfiltered answer.
pub fn recommend(
    intent: Intent,
    policy: Policy,
) -> Result<ic_ontology::select::Recommendation, ic_ontology::select::NoRecommendation> {
    if ic_core::module::information_only() || ic_core::module::in_error_state() {
        return Err(ic_ontology::select::NoRecommendation::NothingSatisfiesPolicy);
    }
    ic_ontology::select::recommend(intent, ic_fips::policy_with_disabled(policy))
}

/// The library version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Bring the module up: run every known-answer test and report the result.
///
/// Calling this is optional for ordinary use and mandatory if you intend to
/// operate under a FIPS policy. It is idempotent.
pub fn initialize() -> ic_core::Result<ic_fips::SelfTestReport> {
    ic_fips::initialize()
}

#[cfg(test)]
mod tests {
    use super::prelude::*;

    /// An end-to-end pass through the layers an agent actually uses: ask the
    /// ontology what to do, then do it.
    #[test]
    fn recommended_algorithm_is_usable_as_described() {
        let choice = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED).unwrap();
        assert_eq!(choice.primary.id, "aes-256-gcm");
        assert_eq!(choice.primary.rust_path, "ic_cipher::Aes256Gcm");

        // The ontology's declared parameter bounds must match the real type.
        let key_param = choice
            .primary
            .params
            .iter()
            .find(|p| p.name == "key")
            .expect("an AEAD entry must document its key size");
        assert_eq!(key_param.recommended as usize, Aes256Gcm::KEY_LEN);

        let cipher = Aes256Gcm::new(&[0u8; 32]).unwrap();
        let mut buf = *b"payload";
        let mut tag = [0u8; 16];
        cipher
            .seal_detached(&[0u8; 12], b"aad", &mut buf, &mut tag)
            .unwrap();
        cipher
            .open_detached(&[0u8; 12], b"aad", &mut buf, &tag)
            .unwrap();
        assert_eq!(&buf, b"payload");
    }

    /// Every available entry's declared parameter sizes must agree with the
    /// constants on the implementing type. A drift here would make the ontology
    /// actively misleading, which is worse than having no ontology.
    #[test]
    fn ontology_sizes_match_the_implementations() {
        let cases: &[(&str, usize, usize, usize)] = &[
            (
                "aes-128-gcm",
                Aes128Gcm::KEY_LEN,
                Aes128Gcm::NONCE_LEN,
                Aes128Gcm::TAG_LEN,
            ),
            (
                "aes-192-gcm",
                Aes192Gcm::KEY_LEN,
                Aes192Gcm::NONCE_LEN,
                Aes192Gcm::TAG_LEN,
            ),
            (
                "aes-256-gcm",
                Aes256Gcm::KEY_LEN,
                Aes256Gcm::NONCE_LEN,
                Aes256Gcm::TAG_LEN,
            ),
            #[cfg(not(ic_approved_only))]
            (
                "chacha20-poly1305",
                ChaCha20Poly1305::KEY_LEN,
                ChaCha20Poly1305::NONCE_LEN,
                ChaCha20Poly1305::TAG_LEN,
            ),
        ];
        for (id, key_len, nonce_len, tag_len) in cases {
            let e = ic_ontology::get(id).unwrap();
            let p = |name: &str| {
                e.params
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.recommended as usize)
            };
            assert_eq!(p("key"), Some(*key_len), "{id} key");
            assert_eq!(p("nonce"), Some(*nonce_len), "{id} nonce");
            assert_eq!(p("tag"), Some(*tag_len), "{id} tag");
        }
    }

    #[test]
    fn digest_output_sizes_match_the_ontology() {
        let cases: &[(&str, usize, usize)] = &[
            ("sha2-256", Sha256::OUTPUT_LEN, Sha256::BLOCK_LEN),
            ("sha2-384", Sha384::OUTPUT_LEN, Sha384::BLOCK_LEN),
            ("sha2-512", Sha512::OUTPUT_LEN, Sha512::BLOCK_LEN),
            ("sha3-256", Sha3_256::OUTPUT_LEN, Sha3_256::BLOCK_LEN),
            ("sha3-512", Sha3_512::OUTPUT_LEN, Sha3_512::BLOCK_LEN),
        ];
        for (id, out, block) in cases {
            let e = ic_ontology::get(id).unwrap();
            let p = |name: &str| {
                e.params
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.recommended as usize)
            };
            assert_eq!(p("output"), Some(*out), "{id} output");
            assert_eq!(p("block"), Some(*block), "{id} block");
        }
    }

    #[cfg(not(ic_approved_only))]
    #[test]
    fn curve_key_sizes_match_the_ontology() {
        let e = ic_ontology::get("x25519").unwrap();
        let p = |name: &str| {
            e.params
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.recommended as usize)
        };
        assert_eq!(p("private-key"), Some(X25519::PRIVATE_KEY_LEN));
        assert_eq!(p("public-key"), Some(X25519::PUBLIC_KEY_LEN));
        assert_eq!(p("shared-secret"), Some(X25519::SHARED_SECRET_LEN));

        let e = ic_ontology::get("x448").unwrap();
        let p = |name: &str| {
            e.params
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.recommended as usize)
        };
        assert_eq!(p("private-key"), Some(X448::PRIVATE_KEY_LEN));
        assert_eq!(p("public-key"), Some(X448::PUBLIC_KEY_LEN));
        assert_eq!(p("shared-secret"), Some(X448::SHARED_SECRET_LEN));

        let e = ic_ontology::get("ed25519").unwrap();
        let p = |name: &str| {
            e.params
                .iter()
                .find(|p| p.name == name)
                .map(|p| p.recommended as usize)
        };
        assert_eq!(p("private-key"), Some(Ed25519::PRIVATE_KEY_LEN));
        assert_eq!(p("public-key"), Some(Ed25519::PUBLIC_KEY_LEN));
        assert_eq!(p("signature"), Some(Ed25519::SIGNATURE_LEN));
    }

    /// FrodoKEM-1344's sizes in the ontology are the crate's, for both
    /// variants, and each type's `ID` is its entry.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn frodokem_sizes_match_the_ontology() {
        use ic_core::traits::Algorithm;
        for id in [
            crate::frodokem::FrodoKem1344Shake::ID,
            crate::frodokem::FrodoKem1344Aes::ID,
        ] {
            let e = ic_ontology::get(id).unwrap_or_else(|| panic!("{id} is not in the ontology"));
            assert_eq!(e.id, id);
            let p = |name: &str| {
                e.params
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| (p.min as usize, p.max as usize, p.recommended as usize))
            };
            for (name, len) in [
                ("public-key", crate::frodokem::PUBLIC_KEY_LEN),
                ("secret-key", crate::frodokem::SECRET_KEY_LEN),
                ("ciphertext", crate::frodokem::CIPHERTEXT_LEN),
                ("shared-secret", crate::frodokem::SHARED_SECRET_LEN),
            ] {
                assert_eq!(p(name), Some((len, len, len)), "{id} {name}");
            }
        }
    }

    /// The HPKE entries for draft-ietf-hpke-pq-05's KEMs state the sizes
    /// `ic_hpke::pq` uses, and each CAST type's `ID` is its entry.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn hpke_pq_sizes_match_the_ontology() {
        use crate::hpke::pq::{HpkeMlKem1024, HpkeMlKem1024P384, HpkeXWing, PqKem};
        use ic_core::traits::Algorithm;
        for (id, kem) in [
            (HpkeMlKem1024P384::ID, PqKem::MlKem1024P384),
            (HpkeMlKem1024::ID, PqKem::MlKem1024),
            (HpkeXWing::ID, PqKem::XWing),
        ] {
            let e = ic_ontology::get(id).unwrap_or_else(|| panic!("{id} is not in the ontology"));
            assert_eq!(e.id, id);
            let p = |name: &str| {
                e.params
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| (p.min as usize, p.max as usize, p.recommended as usize))
            };
            for (name, len) in [
                ("private-key", kem.private_key_len()),
                ("public-key", kem.public_key_len()),
                ("enc", kem.enc_len()),
                ("tag", crate::hpke::TAG_LEN),
            ] {
                assert_eq!(p(name), Some((len, len, len)), "{id} {name}");
            }
        }
    }

    /// The RSA entries' size bounds are the ones `ic_rsa` enforces: the
    /// modulus, signature and ciphertext from its smallest modulus to its
    /// largest, and OAEP's longest message at that largest modulus with
    /// SHA-256; and those edges are what a key is accepted and refused at.
    #[test]
    fn rsa_bounds_match_the_ontology() {
        let (min, max) = (ic_rsa::MIN_MODULUS_BITS / 8, ic_rsa::MAX_MODULUS_BITS / 8);
        for id in [
            "rsa-pkcs1-sha256",
            "rsa-pkcs1-sha384",
            "rsa-pkcs1-sha512",
            "rsa-pss-sha256",
            "rsa-pss-sha384",
            "rsa-pss-sha512",
            "rsa-oaep-sha256",
            "rsa-oaep-sha384",
            "rsa-oaep-sha512",
        ] {
            let e = ic_ontology::get(id).unwrap();
            let mut seen = 0;
            for name in ["modulus", "signature", "ciphertext"] {
                if let Some(p) = e.params.iter().find(|p| p.name == name) {
                    assert_eq!((p.min as usize, p.max as usize), (min, max), "{id} {name}");
                    seen += 1;
                }
            }
            assert_eq!(seen, 2, "{id}: modulus, and a signature or a ciphertext");
            if let Some(p) = e.params.iter().find(|p| p.name == "message") {
                assert_eq!(
                    p.max as usize,
                    OaepSha256::max_message_len(max),
                    "{id} message"
                );
            }
        }
        // An odd modulus of exactly `bits` bits.
        let modulus = |bits: usize| {
            let mut n = std::vec![0xffu8; bits.div_ceil(8)];
            n[0] = (1u16 << ((bits - 1) % 8 + 1)).wrapping_sub(1) as u8;
            n
        };
        for (bits, ok) in [
            (min * 8, true),
            (max * 8, true),
            (min * 8 - 1, false),
            (max * 8 + 1, false),
        ] {
            let key = RsaPublicKey::from_components(&modulus(bits), 65537);
            assert_eq!(key.is_ok(), ok, "{bits} bits");
        }
    }

    /// The `ID` constant each implementation carries must resolve in the
    /// ontology; that join is the whole point of `Algorithm::ID`.
    #[test]
    fn algorithm_ids_resolve_in_the_ontology() {
        let ids = [
            Sha256::ID,
            Sha512::ID,
            Sha3_256::ID,
            Aes256::ID,
            Aes256Gcm::ID,
            HmacSha256::ID,
            CmacAes256::ID,
            #[cfg(not(ic_approved_only))]
            ChaCha20Poly1305::ID,
            #[cfg(not(ic_approved_only))]
            X25519::ID,
            #[cfg(not(ic_approved_only))]
            Ed25519::ID,
        ];
        for id in ids {
            assert!(
                ic_ontology::get(id).is_some(),
                "{id} is not in the ontology"
            );
        }
    }

    #[cfg(not(ic_approved_only))]
    #[test]
    fn a_full_agent_workflow_runs_end_to_end() {
        // Agree a key, derive from it, encrypt with the result, and sign the
        // ciphertext — the shape of a real protocol.
        let alice_sk = [0x11u8; 32];
        let bob_sk = [0x22u8; 32];
        let (mut alice_pk, mut bob_pk) = ([0u8; 32], [0u8; 32]);
        X25519::public_key(&alice_sk, &mut alice_pk).unwrap();
        X25519::public_key(&bob_sk, &mut bob_pk).unwrap();

        let mut shared = Zeroizing::new([0u8; 32]);
        X25519::agree(&alice_sk, &bob_pk, shared.get_mut()).unwrap();

        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<HmacSha256>::derive(shared.get(), b"salt", b"agentic/v1", key.get_mut()).unwrap();

        let cipher = Aes256Gcm::new(key.get()).unwrap();
        let mut buf = b"protocol payload".to_vec();
        let mut tag = [0u8; 16];
        cipher
            .seal_detached(&[1u8; 12], b"", &mut buf, &mut tag)
            .unwrap();

        let mut sig = [0u8; 64];
        let mut signer_pk = [0u8; 32];
        Ed25519::public_key(&alice_sk, &mut signer_pk).unwrap();
        Ed25519::sign(&alice_sk, &buf, &mut sig).unwrap();
        Ed25519::verify(&signer_pk, &buf, &sig).unwrap();

        cipher
            .open_detached(&[1u8; 12], b"", &mut buf, &tag)
            .unwrap();
        assert_eq!(&buf[..], b"protocol payload");
    }
}

// The README's Rust examples, compiled and run as doctests so they cannot
// drift from the API. Only under `cargo test`: a published package has no
// README at this path, and does not need one to build. The rustls example is
// marked `ignore` there, since this crate does not depend on rustls; the same
// code is a doctest in `ic-rustls`. The README is written for the default
// build: its examples take `Rng` from the prelude, which has it only with
// `std`, so a test run without `std` leaves them out.
#[cfg(all(doctest, feature = "std"))]
#[doc = include_str!("../../../README.md")]
struct ReadmeDoctests;

// The same for the two documents in docs/ that show Rust.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/FIPS.md")]
struct FipsDocDoctests;

#[cfg(doctest)]
#[doc = include_str!("../../../docs/ONTOLOGY.md")]
struct OntologyDocDoctests;
