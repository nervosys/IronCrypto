//! HPKE, RFC 9180, with DHKEM(X25519, HKDF-SHA256) and HKDF-SHA256 -- or,
//! in [`p256`], DHKEM(P-256, HKDF-SHA256) and HKDF-SHA256, or in [`p384`],
//! DHKEM(P-384, HKDF-SHA384) and HKDF-SHA384 -- over AES-128-GCM,
//! AES-256-GCM, ChaCha20-Poly1305 or export-only (`0xFFFF`), in Base, PSK,
//! Auth and AuthPSK modes.
//!
//! HPKE encrypts to a recipient's public key: a fresh X25519 exchange makes a
//! shared secret, a key schedule turns it and the caller's `info` into an AEAD
//! key and a base nonce, and a [`Context`] then seals or opens a sequence of
//! messages under them. Encrypted Client Hello and MLS are built on it.
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_hpke::{setup_receiver, setup_sender, Aead, KeyPair};
//! let mut rng = ic_drbg::Rng::from_os()?;
//! let recipient = KeyPair::generate(&mut rng)?;
//! let (enc, mut sender) = setup_sender(recipient.public(), b"app/v1", Aead::Aes256Gcm, &mut rng)?;
//! let mut receiver = setup_receiver(&enc, &recipient, b"app/v1", Aead::Aes256Gcm)?;
//!
//! let mut message = *b"hello";
//! let mut tag = [0u8; ic_hpke::TAG_LEN];
//! sender.seal_in_place(b"header", &mut message, &mut tag)?;
//! receiver.open_in_place(b"header", &mut message, &tag)?;
//! assert_eq!(&message, b"hello");
//! # Ok(())
//! # }
//! # #[cfg(ic_approved_only)]
//! # fn main() {}
//! ```
//!
//! # Under the CNSA 2.0 default
//!
//! The DHKEM functions at this crate's root and in [`p256`] and [`p384`]
//! have no default suite: the caller names the AEAD on every call. Each of
//! those KEMs establishes its key on a curve alone, so none is in the CNSA
//! 2.0 profile. To encrypt to a public key under the library's default, use
//! [`pq`] with [`pq::Suite::CNSA`]: HPKE with MLKEM1024-P384 (ML-KEM-1024
//! with ECDH on P-384, the KEM `ic recommend agree-key` answers),
//! HKDF-SHA384 and AES-256-GCM, from draft-ietf-hpke-pq-05, an
//! Internet-Draft. [`pq`] also has X-Wing, [`xwing`], the post-quantum
//! fallback, and ML-KEM-1024 alone.
//! [`mlkem1024_frodokem1344_p384`] adds FrodoKEM-1344, on plain LWE, for a
//! policy that must treat Module-LWE as broken; `ic recommend agree-key`
//! answers it only then. It is IronCrypto's own construction and not FIPS
//! approved.
//!
//! # What is here, and what is not
//!
//! Three DHKEMs -- X25519 here, P-256 in [`p256`] and P-384 in [`p384`], each
//! with its own KDF (MLS cipher suites 1, 2 and 7) -- in all four RFC 9180
//! modes: Base, PSK, Auth and AuthPSK. Six post-quantum and hybrid KEMs in
//! [`pq`] (MLKEM1024-P384, MLKEM768-P256, X-Wing, ML-KEM-1024, ML-KEM-768 and
//! ML-KEM-512), with RFC 9180's two-stage HKDF-SHA256 (`0x0001`),
//! HKDF-SHA384 (`0x0002`) and HKDF-SHA512 (`0x0003`), or the one-stage
//! SHAKE128 (`0x0010`) and SHAKE256 (`0x0011`) KDFs of
//! draft-ietf-hpke-hpke-06, in Base and PSK modes (draft-ietf-hpke-pq-05 KEMs
//! do not support Auth modes). All three RFC 9180 AEADs plus the export-only
//! AEAD (`0xFFFF`, RFC 9180 section 5.3) are implemented, along with the
//! export interface. Only the TurboSHAKE one-stage KDFs (`0x0012` and
//! `0x0013`) remain unimplemented.
//!
//! # A recipient key held elsewhere
//!
//! A recipient's private key need not be in this process. [`DhPrivate`] is
//! the one operation DHKEM's decapsulation needs from it -- a raw
//! Diffie-Hellman with the sender's ephemeral key -- and
//! [`setup_receiver_with`] runs the rest of `SetupBaseR` around it: the
//! secure element or HSM multiplies, and this crate validates, derives and
//! decrypts. Every in-memory [`KeyPair`] implements the trait, and the
//! suites' own `setup_receiver` functions are that path.
//!
//! # Sequence numbers
//!
//! Each seal or open uses the next sequence number, XORed into the base
//! nonce, and a context never reuses one. RFC 9180 allows up to `2^96 - 1`
//! messages; this counts in a `u64` and refuses with `CounterExhausted` once
//! it would wrap, which no real exchange reaches. A failed open does not
//! advance the sequence, so a forged message cannot desynchronize the two
//! sides.
//!
//! # Verification
//!
//! Checked against RFC 9180 appendix A.1.1, reproduced by an independent
//! implementation written from the specification
//! (`scripts/gen_hpke_vectors.py`), and against that implementation for the
//! other two AEADs, every sequence number it covers, and the exporter.

#![cfg_attr(not(feature = "std"), no_std)]
// Nothing here is permitted in FIPS approved mode: HPKE, OPAQUE and the X25519
// KEM are not approved functions, whatever their components are. Under
// `ic_approved_only` the crate is therefore empty. Empty rather than refusing at
// run time, so that a call into it fails to compile. After `no_std`, which an
// empty crate still needs on a target without std.
#![cfg(not(ic_approved_only))]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

use ic_cipher::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use ic_core::traits::internal::{Mac, Xof};
use ic_core::traits::{Aead as AeadTrait, Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};
use ic_ec::{EcdhP256, EcdhP384, X25519};
use ic_hash::{Shake128, Shake256};
use ic_mac::{HmacSha256, HmacSha384, HmacSha512};

pub mod composite_kem;
pub mod mlkem1024_frodokem1344_p384;
pub mod mlkem1024_p384;
pub mod mlkem768_p256;
pub mod opaque;
pub mod p256;
pub mod p384;
pub mod pq;
pub mod xwing;

/// `DHKEM(X25519, HKDF-SHA256)`, RFC 9180 section 7.1.
pub const KEM_ID: u16 = 0x0020;
/// `HKDF-SHA256`, RFC 9180 section 7.2.
pub const KDF_ID: u16 = 0x0001;
/// Length of an encapsulated key, `Nenc`.
pub const ENC_LEN: usize = 32;
/// Length of a public key, `Npk`.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of a private key, `Nsk`.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of every AEAD tag here, `Nt`.
pub const TAG_LEN: usize = 16;
/// Length of every AEAD nonce here, `Nn`.
pub const NONCE_LEN: usize = 12;
/// The longest export: `255 * Nh`.
pub const MAX_EXPORT_LEN: usize = 255 * 32;
/// Minimum pre-shared key length for PSK and AuthPSK modes (RFC 9180 section 9.1).
pub const MIN_PSK_LEN: usize = 32;

/// RFC 9180 section 5 HPKE mode identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Mode {
    Base = 0x00,
    Psk = 0x01,
    Auth = 0x02,
    AuthPsk = 0x03,
}

/// RFC 9180 section 5.1 `VerifyPSKInputs` plus section 9.1's 32-byte minimum
/// PSK length.
pub(crate) fn verify_psk_inputs(mode: Mode, psk: &[u8], psk_id: &[u8]) -> Result<()> {
    match mode {
        Mode::Base | Mode::Auth => {
            ensure!(
                psk.is_empty() && psk_id.is_empty(),
                InvalidParameter,
                "hpke: PSK inputs provided for a non-PSK mode"
            );
            Ok(())
        }
        Mode::Psk | Mode::AuthPsk => {
            ensure!(
                !psk_id.is_empty(),
                InvalidParameter,
                "hpke: PSK mode requires a non-empty psk_id"
            );
            ensure!(
                psk.len() >= MIN_PSK_LEN,
                InvalidLength,
                "hpke: PSK must be at least 32 bytes (RFC 9180 section 9.1)"
            );
            Ok(())
        }
    }
}

/// The KDFs this crate implements: RFC 9180 section 7.2's two-stage HKDFs
/// (`Sha256`, `Sha384`, `Sha512`) and draft-ietf-hpke-hpke-06 section 7.2's
/// one-stage SHAKE KDFs (`Shake128`, `Shake256`).
///
/// A DHKEM suite fixes its KDF, so the DHKEM functions take none; the KEMs
/// of [`pq`] leave it to the caller, who names it in a [`pq::Suite`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kdf {
    /// HKDF-SHA256, identifier `0x0001` (two-stage, `Nh = 32`).
    Sha256,
    /// HKDF-SHA384, identifier `0x0002` (two-stage, `Nh = 48`).
    Sha384,
    /// HKDF-SHA512, identifier `0x0003` (two-stage, `Nh = 64`).
    Sha512,
    /// SHAKE128, identifier `0x0010` (one-stage, `Nh = 32`,
    /// draft-ietf-hpke-hpke-06).
    Shake128,
    /// SHAKE256, identifier `0x0011` (one-stage, `Nh = 64`,
    /// draft-ietf-hpke-hpke-06).
    Shake256,
}

/// The longest `Nh` among the KDFs here.
pub(crate) const MAX_NH: usize = 64;

impl Kdf {
    /// The KDF's HPKE identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::Sha256 => 0x0001,
            Self::Sha384 => 0x0002,
            Self::Sha512 => 0x0003,
            Self::Shake128 => 0x0010,
            Self::Shake256 => 0x0011,
        }
    }

    /// The KDF an HPKE identifier names, if this crate implements it.
    ///
    /// `None` for anything else, including the TurboSHAKE KDFs of
    /// draft-ietf-hpke-hpke-06 (`0x0012` and `0x0013`).
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Sha256),
            0x0002 => Some(Self::Sha384),
            0x0003 => Some(Self::Sha512),
            0x0010 => Some(Self::Shake128),
            0x0011 => Some(Self::Shake256),
            _ => None,
        }
    }

    /// The hash/exporter-secret length, `Nh`.
    pub const fn nh(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            Self::Shake128 => 32,
            Self::Shake256 => 64,
        }
    }

    /// Whether this KDF is a one-stage KDF (`draft-ietf-hpke-hpke-06` section
    /// 4.4) rather than a two-stage extract-and-expand HKDF.
    #[must_use]
    pub const fn is_one_stage(self) -> bool {
        matches!(self, Self::Shake128 | Self::Shake256)
    }

    /// The longest secret [`Context::export`] can produce under this KDF:
    /// `255 * Nh` bytes for two-stage HKDFs, or `u16::MAX` (65,535) bytes for
    /// one-stage SHAKE KDFs.
    pub const fn max_export_len(self) -> usize {
        match self {
            Self::Sha256 => 255 * 32,
            Self::Sha384 => 255 * 48,
            Self::Sha512 => 255 * 64,
            Self::Shake128 | Self::Shake256 => u16::MAX as usize,
        }
    }

    /// HMAC under `key` over the concatenation of `parts`, written to
    /// `out`, which is `Nh` bytes.
    fn hmac(self, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        ensure!(out.len() == self.nh(), Internal, "hpke hmac output length");
        match self {
            // Each MAC keyed and finished in place, its tag -- a PRK, a key,
            // a nonce or an exporter secret -- written straight into `out`,
            // and the MAC dropped (so wiped) here. Finished by value, the
            // moved-from state and the returned tag were left in this frame
            // (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue"); keyed
            // by value, the key XOR the pads (the same, "Keyed in place").
            Self::Sha256 => {
                let mut slot = None;
                let mac = HmacSha256::new_in(&mut slot, key)?;
                for part in parts {
                    mac.update(part);
                }
                mac.finalize_into(out);
            }
            Self::Sha384 => {
                let mut slot = None;
                let mac = HmacSha384::new_in(&mut slot, key)?;
                for part in parts {
                    mac.update(part);
                }
                mac.finalize_into(out);
            }
            Self::Sha512 => {
                let mut slot = None;
                let mac = HmacSha512::new_in(&mut slot, key)?;
                for part in parts {
                    mac.update(part);
                }
                mac.finalize_into(out);
            }
            Self::Shake128 | Self::Shake256 => {
                return Err(ic_core::err!(Internal, "hpke hmac called on one-stage kdf"));
            }
        }
        Ok(())
    }
}

/// The AEADs this crate implements, RFC 9180 section 7.3, including
/// export-only (`0xFFFF`, RFC 9180 section 5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Aead {
    /// AES-128-GCM, identifier `0x0001`.
    Aes128Gcm,
    /// AES-256-GCM, identifier `0x0002`.
    Aes256Gcm,
    /// ChaCha20-Poly1305, identifier `0x0003`.
    ChaCha20Poly1305,
    /// Export-only, identifier `0xFFFF` (RFC 9180 section 5.3): establishes a
    /// context for [`Context::export`] alone; sealing and opening are refused.
    ExportOnly,
}

impl Aead {
    /// The AEAD's HPKE identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
            Self::ExportOnly => 0xFFFF,
        }
    }

    /// The AEAD an HPKE identifier names, if this crate implements it.
    ///
    /// `None` for any other identifier: a peer offering several suites is
    /// answered by taking the first one this returns `Some` for.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Aes128Gcm),
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            0xFFFF => Some(Self::ExportOnly),
            _ => None,
        }
    }

    /// The key length, `Nk`: `0` for [`Self::ExportOnly`].
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
            Self::ExportOnly => 0,
        }
    }

    /// The nonce length, `Nn`: [`NONCE_LEN`] (`12`) for concrete AEADs, or `0`
    /// for [`Self::ExportOnly`].
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => NONCE_LEN,
            Self::ExportOnly => 0,
        }
    }

    /// Whether this identifier selects export-only mode (RFC 9180 section
    /// 5.3), where only [`Context::export`] is permitted.
    #[must_use]
    pub const fn is_export_only(self) -> bool {
        matches!(self, Self::ExportOnly)
    }
}

/// The HPKE suite, for the ontology and the self-test table.
pub struct Hpke;

impl Algorithm for Hpke {
    const ID: &'static str = "hpke-x25519-sha256";
    const NAME: &'static str = "HPKE (DHKEM(X25519, HKDF-SHA256), base mode)";
}

/// An X25519 key pair: a recipient's long-lived key, or a sender's ephemeral.
pub struct KeyPair {
    private: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
    public: [u8; PUBLIC_KEY_LEN],
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A fresh key pair, RFC 9180's `GenerateKeyPair`: 32 random bytes as the
    /// private key.
    ///
    /// The pair is given a pairwise consistency test before it is returned,
    /// and withheld with `SelfTestFailed` if it fails -- which also puts the
    /// module into its error state.
    pub fn generate<R: RandomSource + ?Sized>(rng: &mut R) -> Result<Self> {
        ic_core::module::operational()?;
        let key = Self::generate_untested(rng)?;
        // A failure means this module disagrees with itself, so it ends the
        // module and not only this call.
        ic_core::module::conditional_self_test(key.pairwise_consistency())?;
        Ok(key)
    }

    /// [`generate`](Self::generate) without the pairwise consistency test,
    /// for the ephemeral key of [`setup_sender`]. That key is used once, in
    /// the two scalar multiplications that follow, and testing it would add
    /// a third to every message sent.
    fn generate_untested<R: RandomSource + ?Sized>(rng: &mut R) -> Result<Self> {
        let mut private = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        rng.fill(private.get_mut())?;
        Self::from_private(private.get())
    }

    /// The pairwise consistency test for a generated key pair: the public key
    /// is computed from the private key a second time and must be the one
    /// the pair holds.
    ///
    /// For a key-agreement key that recomputation is the test: there is no
    /// second operation, as a signature has verification, to apply in turn.
    /// It cannot catch a wrong scalar multiplication that is wrong the same
    /// way twice -- the known-answer tests are for that -- and does catch a
    /// fault between the first computation and the key's first use.
    fn pairwise_consistency(&self) -> Result<()> {
        let mut again = [0u8; PUBLIC_KEY_LEN];
        X25519::public_key(self.private.get(), &mut again)?;
        ensure!(
            ic_core::ct::verify(&again, &self.public),
            SelfTestFailed,
            "hpke key pair failed its pairwise consistency test; the key is withheld"
        );
        Ok(())
    }

    /// The key pair for a 32-byte X25519 private key, `DeserializePrivateKey`.
    ///
    /// Any 32 bytes are a valid X25519 private key, since X25519 clamps them;
    /// anything else is refused with `InvalidLength`.
    pub fn from_private(private: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            private.len() == PRIVATE_KEY_LEN,
            InvalidLength,
            "hpke x25519 private key must be 32 bytes"
        );
        let mut key = Self {
            private: Zeroizing::new([0u8; PRIVATE_KEY_LEN]),
            public: [0u8; PUBLIC_KEY_LEN],
        };
        key.private.get_mut().copy_from_slice(private);
        X25519::public_key(private, &mut key.public)?;
        Ok(key)
    }

    /// The key pair derived from `ikm`: RFC 9180 section 7.1.3's
    /// `DeriveKeyPair` for DHKEM(X25519).
    ///
    /// `dkp_prk = LabeledExtract("", "dkp_prk", ikm)` and
    /// `sk = LabeledExpand(dkp_prk, "sk", "", 32)`, under the KEM's suite
    /// identifier. Deterministic: the same `ikm` always gives the same pair,
    /// which is what MLS's TreeKEM relies on to turn a path secret into a node
    /// key. `ikm` must carry at least `Nsk` bytes of entropy, so shorter input
    /// is refused with `InvalidLength`; its length is the one thing here that
    /// can be checked.
    pub fn derive(ikm: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            ikm.len() >= PRIVATE_KEY_LEN,
            InvalidLength,
            "hpke DeriveKeyPair needs at least 32 bytes of ikm"
        );
        let kem = kem_suite_id(KEM_ID);
        let mut dkp_prk = Zeroizing::new([0u8; 32]);
        labeled_extract(
            Kdf::Sha256,
            &kem,
            b"",
            b"dkp_prk",
            &[ikm],
            dkp_prk.get_mut(),
        )?;
        let mut sk = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        labeled_expand(Kdf::Sha256, &kem, dkp_prk.get(), b"sk", &[], sk.get_mut())?;
        Self::from_private(sk.get())
    }

    /// The public key, `SerializePublicKey`.
    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }
}

/// The AEAD, keyed in place: `None` until the key schedule keys it where the
/// context lies (`AeadTrait::new_in`).
///
/// Keyed by value, `Aes256Gcm::new`'s round keys and hash-key powers were
/// copied out of the frame that built them, and the context holding them
/// copied again on every move, each copy left where nothing wipes it
/// (docs/CONSTANT_TIME.md, "Keyed in place").
enum CipherInner {
    Aes128(Option<Aes128Gcm>),
    Aes256(Option<Aes256Gcm>),
    ChaCha(Option<ChaCha20Poly1305>),
    ExportOnly,
}

/// Aligned so [`Context`]'s public metadata header (`seq`, `suite`, `kdf`)
/// precedes it past the 24-byte [`ic_core::Error`] overlay in
/// `Result<Context, Error>`: otherwise LLVM scalarizes the first 32 bytes of
/// `Context` along `Error`'s field boundaries and, on System V AMD64, spills
/// `CipherInner::ChaCha`'s raw key bytes into a dead stack slot outside
/// [`ic_core::WipedSlot`] across the bulk `memcpy`.
#[repr(align(32))]
struct Cipher(CipherInner);

impl Cipher {
    /// `aead`, not yet keyed.
    fn unkeyed(aead: Aead) -> Self {
        Self(match aead {
            Aead::Aes128Gcm => CipherInner::Aes128(None),
            Aead::Aes256Gcm => CipherInner::Aes256(None),
            Aead::ChaCha20Poly1305 => CipherInner::ChaCha(None),
            Aead::ExportOnly => CipherInner::ExportOnly,
        })
    }

    /// Key this AEAD with `key`, where it lies.
    fn key_in_place(&mut self, key: &[u8]) -> Result<()> {
        match &mut self.0 {
            CipherInner::Aes128(slot) => Aes128Gcm::new_in(slot, key).map(|_| ()),
            CipherInner::Aes256(slot) => Aes256Gcm::new_in(slot, key).map(|_| ()),
            CipherInner::ChaCha(slot) => ChaCha20Poly1305::new_in(slot, key).map(|_| ()),
            CipherInner::ExportOnly => Err(ic_core::err!(
                Internal,
                "hpke: export-only cipher cannot be keyed"
            )),
        }
    }

    fn aead(&self) -> Aead {
        match &self.0 {
            CipherInner::Aes128(_) => Aead::Aes128Gcm,
            CipherInner::Aes256(_) => Aead::Aes256Gcm,
            CipherInner::ChaCha(_) => Aead::ChaCha20Poly1305,
            CipherInner::ExportOnly => Aead::ExportOnly,
        }
    }

    fn is_export_only(&self) -> bool {
        matches!(&self.0, CipherInner::ExportOnly)
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &mut [u8]) -> Result<()> {
        match &self.0 {
            CipherInner::Aes128(Some(c)) => c.seal_detached(nonce, aad, in_out, tag),
            CipherInner::Aes256(Some(c)) => c.seal_detached(nonce, aad, in_out, tag),
            CipherInner::ChaCha(Some(c)) => c.seal_detached(nonce, aad, in_out, tag),
            CipherInner::ExportOnly => Err(ic_core::err!(
                InvalidParameter,
                "hpke: export-only context cannot seal or open"
            )),
            _ => Err(ic_core::err!(Internal, "hpke: aead not keyed")),
        }
    }

    fn open(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
        match &self.0 {
            CipherInner::Aes128(Some(c)) => c.open_detached(nonce, aad, in_out, tag),
            CipherInner::Aes256(Some(c)) => c.open_detached(nonce, aad, in_out, tag),
            CipherInner::ChaCha(Some(c)) => c.open_detached(nonce, aad, in_out, tag),
            CipherInner::ExportOnly => {
                in_out.zeroize();
                Err(ic_core::err!(
                    InvalidParameter,
                    "hpke: export-only context cannot seal or open"
                ))
            }
            _ => {
                in_out.zeroize();
                Err(ic_core::err!(Internal, "hpke: aead not keyed"))
            }
        }
    }
}

/// An established HPKE context: the sender's or the receiver's side.
///
/// Seals or opens messages in order, each under the next sequence number. The
/// AEAD key, base nonce and exporter secret are wiped when it is dropped; the
/// AEAD types wipe their own key schedules.
///
/// `#[repr(C)]` keeps the public metadata (`seq`, `suite`, `kdf`) ahead of the
/// 32-byte-aligned [`Cipher`] and the secret fields, so `Option<Context>`'s
/// niche and `Result<Context, Error>`'s `Error` overlay fall exclusively on
/// public metadata and never on secret key material.
#[repr(C)]
pub struct Context {
    seq: u64,
    suite: [u8; 10],
    kdf: Kdf,
    cipher: Cipher,
    base_nonce: Zeroizing<[u8; NONCE_LEN]>,
    /// The first `Nh` bytes are the exporter secret.
    exporter_secret: Zeroizing<[u8; MAX_NH]>,
}

impl core::fmt::Debug for Context {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Context")
            .field("aead", &self.cipher.aead())
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

impl Context {
    /// A context for `aead` under `kdf` and `suite`, holding no key: the
    /// key schedule fills it where it lies ([`key_schedule_mode_into`]).
    fn unkeyed(kdf: Kdf, aead: Aead, suite: [u8; 10]) -> Self {
        Self {
            cipher: Cipher::unkeyed(aead),
            kdf,
            suite,
            base_nonce: Zeroizing::new([0u8; NONCE_LEN]),
            exporter_secret: Zeroizing::new([0u8; MAX_NH]),
            seq: 0,
        }
    }

    /// Which AEAD this context uses.
    pub fn aead(&self) -> Aead {
        self.cipher.aead()
    }

    /// The sequence number the next seal or open will use.
    pub fn sequence(&self) -> u64 {
        self.seq
    }

    /// `ComputeNonce`: the base nonce XOR the sequence number, big-endian,
    /// into `nonce`, a buffer of the caller's that wipes itself. Returned by
    /// value, the nonce -- the base nonce itself, for the first message --
    /// was left in the frames of `seal_in_place` and `open_in_place`.
    fn nonce(&self, nonce: &mut [u8; NONCE_LEN]) -> Result<()> {
        ensure!(
            self.seq != u64::MAX,
            CounterExhausted,
            "hpke sequence number exhausted; a context never reuses a nonce"
        );
        nonce.copy_from_slice(self.base_nonce.get());
        for (n, s) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(self.seq.to_be_bytes())
        {
            *n ^= s;
        }
        Ok(())
    }

    /// Seal `in_out` in place under the next sequence number, writing the tag.
    ///
    /// Refused with `InvalidParameter` on an [`Aead::ExportOnly`] context,
    /// without advancing the sequence number.
    pub fn seal_in_place(
        &mut self,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            !self.cipher.is_export_only(),
            InvalidParameter,
            "hpke: export-only context cannot seal or open"
        );
        let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
        self.nonce(nonce.get_mut())?;
        self.cipher.seal(nonce.get(), aad, in_out, tag)?;
        self.seq += 1;
        Ok(())
    }

    /// Open `in_out` in place under the next sequence number.
    ///
    /// On failure the sequence number does not advance, and `in_out` holds no
    /// unauthenticated plaintext: the AEAD wipes it. Refused with
    /// `InvalidParameter` (wiping `in_out`) on an [`Aead::ExportOnly`] context.
    pub fn open_in_place(
        &mut self,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<()> {
        ic_core::module::operational()?;
        if self.cipher.is_export_only() {
            in_out.zeroize();
            return Err(ic_core::err!(
                InvalidParameter,
                "hpke: export-only context cannot seal or open"
            ));
        }
        let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
        self.nonce(nonce.get_mut())?;
        self.cipher.open(nonce.get(), aad, in_out, tag)?;
        self.seq += 1;
        Ok(())
    }

    /// Seal `plaintext`, returning the ciphertext with the tag appended.
    ///
    /// Refused with `InvalidParameter` on an [`Aead::ExportOnly`] context,
    /// without advancing the sequence number.
    #[cfg(feature = "std")]
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<std::vec::Vec<u8>> {
        ic_core::module::operational()?;
        ensure!(
            !self.cipher.is_export_only(),
            InvalidParameter,
            "hpke: export-only context cannot seal or open"
        );
        let mut out = std::vec::Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        let mut tag = [0u8; TAG_LEN];
        self.seal_in_place(aad, &mut out, &mut tag)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Open a ciphertext with its tag appended, returning the plaintext.
    ///
    /// A ciphertext shorter than a tag is refused with `AuthenticationFailed`,
    /// like any other that does not authenticate, and does not advance the
    /// sequence number. Refused with `InvalidParameter` on an
    /// [`Aead::ExportOnly`] context.
    #[cfg(feature = "std")]
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<std::vec::Vec<u8>> {
        ic_core::module::operational()?;
        ensure!(
            !self.cipher.is_export_only(),
            InvalidParameter,
            "hpke: export-only context cannot seal or open"
        );
        ensure!(
            ciphertext.len() >= TAG_LEN,
            AuthenticationFailed,
            "hpke ciphertext shorter than its tag"
        );
        let (body, tag) = ciphertext.split_at(ciphertext.len() - TAG_LEN);
        let mut tag_bytes = [0u8; TAG_LEN];
        tag_bytes.copy_from_slice(tag);
        let mut out = body.to_vec();
        self.open_in_place(aad, &mut out, &tag_bytes)?;
        Ok(out)
    }

    /// The exporter, `Context.Export`: `out.len()` bytes bound to this context
    /// and to `exporter_context`.
    ///
    /// Up to [`Kdf::max_export_len`] bytes: `255 * Nh` for two-stage HKDFs
    /// (`8,160` for HKDF-SHA256 / [`MAX_EXPORT_LEN`], `12,240` for HKDF-SHA384
    /// / [`p384::MAX_EXPORT_LEN`], `16,320` for HKDF-SHA512), and `u16::MAX`
    /// (`65,535`) bytes for one-stage SHAKE KDFs; longer is refused with
    /// `InvalidLength`. Works for all AEADs, including [`Aead::ExportOnly`].
    pub fn export(&self, exporter_context: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        let secret = &self.exporter_secret.get()[..self.kdf.nh()];
        if self.kdf.is_one_stage() {
            labeled_derive(
                self.kdf,
                &self.suite,
                &[secret],
                b"sec",
                &[exporter_context],
                out,
            )
        } else {
            labeled_expand(
                self.kdf,
                &self.suite,
                secret,
                b"sec",
                &[exporter_context],
                out,
            )
        }
    }
}

/// Set up a sender's context to `recipient_public`, with a fresh ephemeral key.
///
/// Returns the encapsulated key, which the recipient needs, and the context.
/// `SetupBaseS` in RFC 9180.
pub fn setup_sender<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_with_ephemeral(recipient_public, info, aead, &ephemeral)
}

/// [`setup_sender`] with the ephemeral key given rather than generated.
///
/// For replaying RFC 9180's test vectors, whose ephemeral keys are fixed. An
/// ephemeral key used twice gives two messages the same shared secret, so
/// anything else should call [`setup_sender`].
pub fn setup_sender_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    ensure!(
        recipient_public.len() == PUBLIC_KEY_LEN,
        InvalidLength,
        "hpke x25519 public key must be 32 bytes"
    );
    let mut dh = Zeroizing::new([0u8; 32]);
    X25519::agree(ephemeral.private.get(), recipient_public, dh.get_mut())?;
    let enc = ephemeral.public;
    let shared_secret = extract_and_expand(dh.get(), &enc, recipient_public)?;
    let context = key_schedule(KEM_ID, Kdf::Sha256, aead, shared_secret.get(), info)?;
    Ok((enc, context))
}

/// Set up a sender's context to `recipient_public` in PSK mode (`SetupPSKS`),
/// with a fresh ephemeral key. `psk` must be at least [`MIN_PSK_LEN`] bytes
/// and `psk_id` non-empty.
pub fn setup_sender_psk<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_psk_with_ephemeral(recipient_public, info, psk, psk_id, aead, &ephemeral)
}

/// [`setup_sender_psk`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_psk_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::Psk, psk, psk_id)?;
    ensure!(
        recipient_public.len() == PUBLIC_KEY_LEN,
        InvalidLength,
        "hpke x25519 public key must be 32 bytes"
    );
    let mut dh = Zeroizing::new([0u8; 32]);
    X25519::agree(ephemeral.private.get(), recipient_public, dh.get_mut())?;
    let enc = ephemeral.public;
    let shared_secret = extract_and_expand(dh.get(), &enc, recipient_public)?;
    let context = key_schedule_mode(
        Mode::Psk,
        KEM_ID,
        Kdf::Sha256,
        aead,
        shared_secret.get(),
        info,
        psk,
        psk_id,
    )?;
    Ok((enc, context))
}

/// Set up a sender's context to `recipient_public` in Auth mode (`SetupAuthS`),
/// authenticating the sender with `sender`, using a fresh ephemeral key.
pub fn setup_sender_auth<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    sender: &KeyPair,
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_auth_with_ephemeral(recipient_public, info, sender, aead, &ephemeral)
}

/// [`setup_sender_auth`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_auth_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    setup_sender_auth_mode_with_ephemeral(
        Mode::Auth,
        recipient_public,
        info,
        b"",
        b"",
        sender,
        aead,
        ephemeral,
    )
}

/// Set up a sender's context to `recipient_public` in AuthPSK mode
/// (`SetupAuthPSKS`), authenticating with both `sender` and `psk`/`psk_id`,
/// using a fresh ephemeral key.
pub fn setup_sender_auth_psk<R: RandomSource + ?Sized>(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    rng: &mut R,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(Mode::AuthPsk, psk, psk_id)?;
    let ephemeral = KeyPair::generate_untested(rng)?;
    setup_sender_auth_psk_with_ephemeral(
        recipient_public,
        info,
        psk,
        psk_id,
        sender,
        aead,
        &ephemeral,
    )
}

/// [`setup_sender_auth_psk`] with a caller-supplied ephemeral key (for test vectors).
pub fn setup_sender_auth_psk_with_ephemeral(
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    setup_sender_auth_mode_with_ephemeral(
        Mode::AuthPsk,
        recipient_public,
        info,
        psk,
        psk_id,
        sender,
        aead,
        ephemeral,
    )
}

#[allow(clippy::too_many_arguments)]
fn setup_sender_auth_mode_with_ephemeral(
    mode: Mode,
    recipient_public: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender: &KeyPair,
    aead: Aead,
    ephemeral: &KeyPair,
) -> Result<([u8; ENC_LEN], Context)> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    ensure!(
        recipient_public.len() == PUBLIC_KEY_LEN,
        InvalidLength,
        "hpke x25519 public key must be 32 bytes"
    );
    let mut dh_e = Zeroizing::new([0u8; 32]);
    let mut dh_s = Zeroizing::new([0u8; 32]);
    X25519::agree(ephemeral.private.get(), recipient_public, dh_e.get_mut())?;
    X25519::agree(sender.private.get(), recipient_public, dh_s.get_mut())?;
    ensure!(
        !bool::from(ic_core::ct::is_zero(dh_e.get()))
            && !bool::from(ic_core::ct::is_zero(dh_s.get())),
        InvalidParameter,
        "hpke: all-zero x25519 output"
    );
    let enc = ephemeral.public;
    let mut shared_secret = Zeroizing::new([0u8; 32]);
    dhkem_auth_extract_and_expand(
        KEM_ID,
        Kdf::Sha256,
        dh_e.get(),
        dh_s.get(),
        &enc,
        recipient_public,
        sender.public(),
        shared_secret.get_mut(),
    )?;
    let context = key_schedule_mode(
        mode,
        KEM_ID,
        Kdf::Sha256,
        aead,
        shared_secret.get(),
        info,
        psk,
        psk_id,
    )?;
    Ok((enc, context))
}

/// Set up a recipient's context from the sender's encapsulated key.
///
/// `SetupBaseR` in RFC 9180: [`setup_receiver_with`] with this key pair as
/// the private key, so that an in-memory key and a hardware-held one take the
/// same path.
pub fn setup_receiver(enc: &[u8], recipient: &KeyPair, info: &[u8], aead: Aead) -> Result<Context> {
    setup_receiver_with(enc, recipient, info, aead)
}

/// Set up a recipient's context in PSK mode (`SetupPSKR`).
pub fn setup_receiver_psk(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_psk_with(enc, recipient, info, psk, psk_id, aead)
}

/// Set up a recipient's context in Auth mode (`SetupAuthR`), authenticating
/// `sender_public`.
pub fn setup_receiver_auth(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_auth_with(enc, recipient, info, sender_public, aead)
}

/// Set up a recipient's context in AuthPSK mode (`SetupAuthPSKR`),
/// authenticating both `sender_public` and `psk`/`psk_id`.
pub fn setup_receiver_auth_psk(
    enc: &[u8],
    recipient: &KeyPair,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_auth_psk_with(enc, recipient, info, psk, psk_id, sender_public, aead)
}

impl DhPrivate for KeyPair {
    fn kem(&self) -> Kem {
        Kem::X25519Sha256
    }

    fn public_key(&self, out: &mut [u8]) -> Result<usize> {
        write_front(&self.public, out)
    }

    /// X25519 of this private key and `peer_public`, 32 bytes. X25519 refuses
    /// a low-order peer key itself, by its all-zero output.
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        ensure!(
            out.len() >= 32,
            InvalidLength,
            "hpke x25519 agreement buffer shorter than 32 bytes"
        );
        X25519::agree(self.private.get(), peer_public, &mut out[..32])?;
        Ok(32)
    }
}

/// The DHKEMs this crate implements, RFC 9180 section 7.1, each with the KDF
/// this crate pairs it with: `HKDF-SHA256` for X25519 and P-256,
/// `HKDF-SHA384` for P-384.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kem {
    /// `DHKEM(X25519, HKDF-SHA256)`, `0x0020`: the suite at this crate's root.
    X25519Sha256,
    /// `DHKEM(P-256, HKDF-SHA256)`, `0x0010`: [`p256`].
    P256Sha256,
    /// `DHKEM(P-384, HKDF-SHA384)`, `0x0011`: [`p384`].
    P384Sha384,
}

impl Kem {
    /// The KEM's HPKE identifier.
    pub const fn id(self) -> u16 {
        match self {
            Self::X25519Sha256 => KEM_ID,
            Self::P256Sha256 => p256::KEM_ID,
            Self::P384Sha384 => p384::KEM_ID,
        }
    }

    /// The KEM an HPKE identifier names, if this crate implements it.
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            KEM_ID => Some(Self::X25519Sha256),
            p256::KEM_ID => Some(Self::P256Sha256),
            p384::KEM_ID => Some(Self::P384Sha384),
            _ => None,
        }
    }

    /// The length of a public key and of an encapsulation, `Npk` and `Nenc`:
    /// 32 bytes for X25519, and an uncompressed point, `0x04 || X || Y`, for
    /// the NIST curves.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519Sha256 => PUBLIC_KEY_LEN,
            Self::P256Sha256 => p256::PUBLIC_KEY_LEN,
            Self::P384Sha384 => p384::PUBLIC_KEY_LEN,
        }
    }

    /// The length of the raw Diffie-Hellman output, `Ndh`: X25519's 32 bytes,
    /// or the x-coordinate of the shared point, the field's width.
    pub const fn dh_len(self) -> usize {
        match self {
            Self::X25519Sha256 => 32,
            Self::P256Sha256 => p256::DH_LEN,
            Self::P384Sha384 => 48,
        }
    }

    /// The KDF's hash; also `Nsecret`, its output length.
    const fn kdf(self) -> Kdf {
        match self {
            Self::X25519Sha256 | Self::P256Sha256 => Kdf::Sha256,
            Self::P384Sha384 => Kdf::Sha384,
        }
    }
}

/// The longest [`Kem::public_key_len`].
pub const MAX_PUBLIC_KEY_LEN: usize = p384::PUBLIC_KEY_LEN;

/// The buffer [`setup_receiver_with`] hands to [`DhPrivate::agree`]: room for
/// P-521's 66-byte x-coordinate, so that a key on a curve this crate does not
/// implement is answered with a length this crate refuses, rather than with
/// an error from inside the hardware.
const DH_BUFFER_LEN: usize = 66;

/// A recipient's DHKEM private key, wherever it is kept: the one operation
/// decapsulation needs from it.
///
/// For a private key that never leaves its hardware -- the iOS Secure
/// Enclave, Android Keystore, a TPM, a PKCS#11 token -- which performs ECDH
/// on request and returns the result. [`setup_receiver_with`] does
/// everything else. Every in-memory [`KeyPair`], [`p256::KeyPair`] and
/// [`p384::KeyPair`] implements it too.
///
/// # What an implementation returns
///
/// - [`public_key`](Self::public_key): RFC 9180's `SerializePublicKey(pkR)`,
///   written to the front of `out`, returning its length: 32 bytes for
///   X25519; for P-256 and P-384 the SEC1 **uncompressed** point, `0x04 || X
///   || Y`, 65 or 97 bytes, per section 7.1.1. Not a DER
///   `SubjectPublicKeyInfo`, and not a compressed point: both are refused.
/// - [`agree`](Self::agree): the raw Diffie-Hellman output, `DH(skR, pkE)`,
///   written to the front of `out`, returning its length, which must be
///   exactly [`Kem::dh_len`]. For X25519 the 32-byte X25519 output; for the
///   NIST curves the **x-coordinate** of the shared point, big-endian and
///   the field's width (SP 800-56A's `Z`). That is what the Secure Enclave's
///   `kSecKeyAlgorithmECDHKeyExchangeStandard` returns from
///   `SecKeyCopyKeyExchangeResult`, what Android's `KeyAgreement` "ECDH"
///   returns from `generateSecret()`, and what PKCS#11's `CKM_ECDH1_DERIVE`
///   with `CKD_NULL` yields. Not a hashed or X9.63-KDF output
///   (`...ECDHKeyExchangeStandardX963SHA256` and the like), which would
///   decrypt nothing.
///
/// `out` is longer than any valid result. A result of any other length is
/// refused with `InvalidLength` before it is used, and the buffer is wiped
/// either way.
///
/// # What is checked before `agree` is called
///
/// `peer_public` is the sender's `enc`. Before it reaches `agree` it has
/// been checked to be exactly [`Kem::public_key_len`] bytes, and for P-256
/// and P-384 to be an uncompressed point on the curve that is not the
/// identity, as RFC 9180 section 7.1.4 requires; an implementation may check
/// it again. For X25519, whose low-order points only the multiplication can
/// reveal, the output is refused if it is all zero, as section 7.1.4
/// requires, whatever the implementation does.
///
/// # From `ironkeys::KeyAgreement`
///
/// An IronKeys key differs in one place: its `public_key()` is a DER
/// `SubjectPublicKeyInfo`, where this trait wants the bare point. The
/// conversion belongs with the adapter, in the application or in IronKeys,
/// and is `ic_pkix::public_key::PublicKeyInfo::from_der`, which yields
/// `Ec { algorithm, point }` (the SEC1 point as encoded -- refuse or
/// decompress a compressed one) or `X25519(key)`. Its `agree` already has
/// this shape: the peer in wire form, the raw secret to the front of `out`,
/// the length returned.
pub trait DhPrivate {
    /// The DHKEM this key belongs to.
    fn kem(&self) -> Kem;

    /// `SerializePublicKey(pkR)` into the front of `out`; returns its length.
    fn public_key(&self, out: &mut [u8]) -> Result<usize>;

    /// `DH(skR, peer_public)` into the front of `out`: the raw X25519 output
    /// or the x-coordinate. Returns its length.
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize>;
}

/// Set up a recipient's context from the sender's encapsulated key, with a
/// private key behind [`DhPrivate`]. `SetupBaseR` in RFC 9180, for any of
/// the three KEMs; the KDF is the one [`Kem`] pairs with the key's.
///
/// `enc` is validated before the key sees it: its length, and for P-256 and
/// P-384 that it is an uncompressed point on the curve and not the identity;
/// a bad one is refused with `InvalidLength` or `InvalidParameter` and
/// `agree` is never called. The key's public key must have its KEM's length
/// and, for the NIST curves, be an uncompressed point on the curve. `agree`
/// must return exactly [`Kem::dh_len`] bytes, and for X25519 not all zero.
/// The Diffie-Hellman output and the shared secret are wiped on every way
/// out.
pub fn setup_receiver_with<K: DhPrivate + ?Sized>(
    enc: &[u8],
    recipient: &K,
    info: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_mode_with(Mode::Base, enc, recipient, info, b"", b"", None, aead)
}

/// Set up a recipient's context in PSK mode (`SetupPSKR`) with a private key
/// behind [`DhPrivate`], for any of the three DHKEMs.
pub fn setup_receiver_psk_with<K: DhPrivate + ?Sized>(
    enc: &[u8],
    recipient: &K,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_mode_with(Mode::Psk, enc, recipient, info, psk, psk_id, None, aead)
}

/// Set up a recipient's context in Auth mode (`SetupAuthR`) with a private
/// key behind [`DhPrivate`], authenticating `sender_public`, for any of the
/// three DHKEMs.
pub fn setup_receiver_auth_with<K: DhPrivate + ?Sized>(
    enc: &[u8],
    recipient: &K,
    info: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_mode_with(
        Mode::Auth,
        enc,
        recipient,
        info,
        b"",
        b"",
        Some(sender_public),
        aead,
    )
}

/// Set up a recipient's context in AuthPSK mode (`SetupAuthPSKR`) with a
/// private key behind [`DhPrivate`], authenticating `sender_public` and
/// `psk`/`psk_id`, for any of the three DHKEMs.
pub fn setup_receiver_auth_psk_with<K: DhPrivate + ?Sized>(
    enc: &[u8],
    recipient: &K,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender_public: &[u8],
    aead: Aead,
) -> Result<Context> {
    setup_receiver_mode_with(
        Mode::AuthPsk,
        enc,
        recipient,
        info,
        psk,
        psk_id,
        Some(sender_public),
        aead,
    )
}

#[allow(clippy::too_many_arguments)]
fn setup_receiver_mode_with<K: DhPrivate + ?Sized>(
    mode: Mode,
    enc: &[u8],
    recipient: &K,
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    sender_public: Option<&[u8]>,
    aead: Aead,
) -> Result<Context> {
    ic_core::module::operational()?;
    verify_psk_inputs(mode, psk, psk_id)?;
    let kem = recipient.kem();
    check_point(kem, enc, "hpke enc")?;
    if let Some(pk_s) = sender_public {
        check_point(kem, pk_s, "hpke sender public key")?;
    }

    let mut pk_r = [0u8; MAX_PUBLIC_KEY_LEN];
    let pk_len = recipient.public_key(&mut pk_r)?;
    ensure!(
        pk_len == kem.public_key_len(),
        InvalidLength,
        "hpke recipient public key has the wrong length for its KEM"
    );
    let pk_r = &pk_r[..pk_len];
    check_point(kem, pk_r, "hpke recipient public key")?;

    let mut dh_e = Zeroizing::new([0u8; DH_BUFFER_LEN]);
    let dh_len = recipient.agree(enc, dh_e.get_mut())?;
    ensure!(
        dh_len == kem.dh_len(),
        InvalidLength,
        "hpke: the private key's agreement returned the wrong length"
    );
    let dh_e = &dh_e.get()[..dh_len];
    if kem == Kem::X25519Sha256 {
        ensure!(
            !bool::from(ic_core::ct::is_zero(dh_e)),
            InvalidParameter,
            "hpke: all-zero x25519 output"
        );
    }

    let kdf = kem.kdf();
    let mut shared_secret = Zeroizing::new([0u8; MAX_NH]);
    let shared_secret = &mut shared_secret.get_mut()[..kdf.nh()];

    if let Some(pk_s) = sender_public {
        let mut dh_s = Zeroizing::new([0u8; DH_BUFFER_LEN]);
        let dh_s_len = recipient.agree(pk_s, dh_s.get_mut())?;
        ensure!(
            dh_s_len == kem.dh_len(),
            InvalidLength,
            "hpke: the private key's auth agreement returned the wrong length"
        );
        let dh_s = &dh_s.get()[..dh_s_len];
        if kem == Kem::X25519Sha256 {
            ensure!(
                !bool::from(ic_core::ct::is_zero(dh_s)),
                InvalidParameter,
                "hpke: all-zero x25519 output"
            );
        }
        dhkem_auth_extract_and_expand(kem.id(), kdf, dh_e, dh_s, enc, pk_r, pk_s, shared_secret)?;
    } else {
        dhkem_extract_and_expand(kem.id(), kdf, dh_e, enc, pk_r, shared_secret)?;
    }
    key_schedule_mode(mode, kem.id(), kdf, aead, shared_secret, info, psk, psk_id)
}

/// `DeserializePublicKey` with RFC 9180 section 7.1.4's validation: the
/// KEM's length, and for the NIST curves the uncompressed form and a point on
/// the curve that is not the identity. X25519 keys have no check short of
/// the multiplication.
fn check_point(kem: Kem, point: &[u8], what: &'static str) -> Result<()> {
    if point.len() != kem.public_key_len() {
        return Err(ic_core::Error::new(ic_core::ErrorKind::InvalidLength, what));
    }
    match kem {
        Kem::X25519Sha256 => Ok(()),
        Kem::P256Sha256 | Kem::P384Sha384 if point[0] != 0x04 => Err(ic_core::Error::new(
            ic_core::ErrorKind::InvalidParameter,
            what,
        )),
        Kem::P256Sha256 => EcdhP256::validate_public_key(point),
        Kem::P384Sha384 => EcdhP384::validate_public_key(point),
    }
}

/// Copy `value` to the front of `out` and return its length, or refuse with
/// `InvalidLength`, writing nothing, if `out` is shorter.
pub(crate) fn write_front(value: &[u8], out: &mut [u8]) -> Result<usize> {
    ensure!(
        out.len() >= value.len(),
        InvalidLength,
        "hpke output buffer too short"
    );
    out[..value.len()].copy_from_slice(value);
    Ok(value.len())
}

/// DHKEM(X25519)'s `ExtractAndExpand`, from the DH output and `enc || pkR`.
///
/// An all-zero DH output is refused here as well as in X25519, as RFC 9180
/// section 7.1.4 requires of the KEM: the second check is what holds if the
/// first ever changes.
fn extract_and_expand(dh: &[u8; 32], enc: &[u8], pk_r: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        !bool::from(ic_core::ct::is_zero(dh)),
        InvalidParameter,
        "hpke: all-zero x25519 output"
    );
    let mut shared_secret = Zeroizing::new([0u8; 32]);
    dhkem_extract_and_expand(KEM_ID, Kdf::Sha256, dh, enc, pk_r, shared_secret.get_mut())?;
    Ok(shared_secret)
}

/// DHKEM's `ExtractAndExpand` for any KEM: `Nsecret` bytes, `out.len()`,
/// under the KEM's suite identifier and hash.
pub(crate) fn dhkem_extract_and_expand(
    kem_id: u16,
    kdf: Kdf,
    dh: &[u8],
    enc: &[u8],
    pk_r: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let kem_suite = kem_suite_id(kem_id);
    let mut eae_prk = Zeroizing::new([0u8; MAX_NH]);
    let eae_prk = &mut eae_prk.get_mut()[..kdf.nh()];
    labeled_extract(kdf, &kem_suite, b"", b"eae_prk", &[dh], eae_prk)?;
    labeled_expand(
        kdf,
        &kem_suite,
        eae_prk,
        b"shared_secret",
        &[enc, pk_r],
        out,
    )
}

/// DHKEM's `ExtractAndExpand` for Auth and AuthPSK modes (RFC 9180 section
/// 7.1): `dh = dh_ephem || dh_auth`, `kem_context = enc || pk_r || pk_s`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dhkem_auth_extract_and_expand(
    kem_id: u16,
    kdf: Kdf,
    dh_ephem: &[u8],
    dh_auth: &[u8],
    enc: &[u8],
    pk_r: &[u8],
    pk_s: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let kem_suite = kem_suite_id(kem_id);
    let mut eae_prk = Zeroizing::new([0u8; MAX_NH]);
    let eae_prk = &mut eae_prk.get_mut()[..kdf.nh()];
    labeled_extract(
        kdf,
        &kem_suite,
        b"",
        b"eae_prk",
        &[dh_ephem, dh_auth],
        eae_prk,
    )?;
    labeled_expand(
        kdf,
        &kem_suite,
        eae_prk,
        b"shared_secret",
        &[enc, pk_r, pk_s],
        out,
    )
}

/// `KeySchedule` in base mode: no PSK, so `psk` and `psk_id` are empty.
///
/// Returns the context by value, which copies it; the slot it was built in
/// is wiped behind it, but what the copy passes through on its way out is
/// the compiler's choice. [`key_schedule_mode_into`] builds it in the caller's
/// memory instead (docs/CONSTANT_TIME.md, "Keyed in place").
pub(crate) fn key_schedule(
    kem_id: u16,
    kdf: Kdf,
    aead: Aead,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<Context> {
    key_schedule_mode(Mode::Base, kem_id, kdf, aead, shared_secret, info, b"", b"")
}

/// `KeySchedule` in any RFC 9180 mode, returning the context through a
/// [`ic_core::WipedSlot`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn key_schedule_mode(
    mode: Mode,
    kem_id: u16,
    kdf: Kdf,
    aead: Aead,
    shared_secret: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
) -> Result<Context> {
    let mut context = ic_core::WipedSlot::new();
    key_schedule_mode_into(
        mode,
        kem_id,
        kdf,
        aead,
        shared_secret,
        info,
        psk,
        psk_id,
        context.slot(),
    )?;
    let Some(ctx) = context.take() else {
        return Err(ic_core::err!(
            Internal,
            "hpke: key schedule left no context"
        ));
    };
    Ok(ctx)
}

/// `KeySchedule` in any RFC 9180 mode into `slot` (two-stage HKDF per RFC 9180
/// section 5.1, or one-stage `CombineSecrets_OneStage` per
/// draft-ietf-hpke-hpke-06 section 5.1): the context is stored there unkeyed,
/// and the base nonce, the exporter secret and the AEAD's keyed state are
/// written into it where it lies. On failure `slot` may hold a partly filled
/// context, which wipes itself as it drops; it seals and opens nothing until
/// the AEAD is keyed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn key_schedule_mode_into(
    mode: Mode,
    kem_id: u16,
    kdf: Kdf,
    aead: Aead,
    shared_secret: &[u8],
    info: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    slot: &mut Option<Context>,
) -> Result<()> {
    verify_psk_inputs(mode, psk, psk_id)?;
    let suite = suite_id(kem_id, kdf, aead);
    let nh = kdf.nh();

    if kdf.is_one_stage() {
        let psk_len = i2osp2(psk.len(), "hpke psk longer than u16::MAX")?;
        let ss_len = i2osp2(
            shared_secret.len(),
            "hpke shared secret longer than u16::MAX",
        )?;
        let psk_id_len = i2osp2(psk_id.len(), "hpke psk_id longer than u16::MAX")?;
        let info_len = i2osp2(info.len(), "hpke info longer than u16::MAX")?;
        let mode_byte = [mode as u8];

        let nk = aead.key_len();
        let nn = aead.nonce_len();
        let total = nk + nn + nh;
        let mut secret = Zeroizing::new([0u8; 32 + NONCE_LEN + MAX_NH]);
        let derived = &mut secret.get_mut()[..total];
        labeled_derive(
            kdf,
            &suite,
            &[&psk_len, psk, &ss_len, shared_secret],
            b"secret",
            &[&mode_byte, &psk_id_len, psk_id, &info_len, info],
            derived,
        )?;

        let context = slot.insert(Context::unkeyed(kdf, aead, suite));
        if aead.is_export_only() {
            context.exporter_secret.get_mut()[..nh].copy_from_slice(derived);
            return Ok(());
        }
        let (key, rest) = derived.split_at(nk);
        let (base_nonce, exporter_secret) = rest.split_at(nn);
        context.base_nonce.get_mut().copy_from_slice(base_nonce);
        context.exporter_secret.get_mut()[..nh].copy_from_slice(exporter_secret);
        return context.cipher.key_in_place(key);
    }

    let mut psk_id_hash = [0u8; MAX_NH];
    labeled_extract(
        kdf,
        &suite,
        b"",
        b"psk_id_hash",
        &[psk_id],
        &mut psk_id_hash[..nh],
    )?;
    let mut info_hash = [0u8; MAX_NH];
    labeled_extract(
        kdf,
        &suite,
        b"",
        b"info_hash",
        &[info],
        &mut info_hash[..nh],
    )?;
    let mut ksc = [0u8; 1 + 2 * MAX_NH];
    ksc[0] = mode as u8;
    ksc[1..1 + nh].copy_from_slice(&psk_id_hash[..nh]);
    ksc[1 + nh..1 + 2 * nh].copy_from_slice(&info_hash[..nh]);
    let ksc = &ksc[..1 + 2 * nh];

    let mut secret = Zeroizing::new([0u8; MAX_NH]);
    let secret = &mut secret.get_mut()[..nh];
    labeled_extract(kdf, &suite, shared_secret, b"secret", &[psk], secret)?;

    let context = slot.insert(Context::unkeyed(kdf, aead, suite));
    labeled_expand(
        kdf,
        &suite,
        secret,
        b"exp",
        &[ksc],
        &mut context.exporter_secret.get_mut()[..nh],
    )?;
    if aead.is_export_only() {
        return Ok(());
    }
    labeled_expand(
        kdf,
        &suite,
        secret,
        b"base_nonce",
        &[ksc],
        context.base_nonce.get_mut(),
    )?;
    let mut key = Zeroizing::new([0u8; 32]);
    let key = &mut key.get_mut()[..aead.key_len()];
    labeled_expand(kdf, &suite, secret, b"key", &[ksc], key)?;
    context.cipher.key_in_place(key)
}

/// Encode `len` as two big-endian bytes (`I2OSP(len, 2)`), refusing anything
/// above `u16::MAX` with `InvalidLength`.
fn i2osp2(len: usize, msg: &'static str) -> Result<[u8; 2]> {
    u16::try_from(len)
        .map(u16::to_be_bytes)
        .map_err(|_| ic_core::Error::new(ic_core::ErrorKind::InvalidLength, msg))
}

/// Bytes of stack scrubbed below [`labeled_derive`] after the SHAKE sponge
/// finishes, in both `std` and `no_std` builds (matching `ic-mac`'s KMAC
/// scrub). The scalar `keccak_f1600` permutation spills output lanes onto its
/// dead stack frame, and in unoptimised builds `copy_words_out` spills an
/// 8-byte word; running the sponge in an `#[inline(never)]` callee and
/// scrubbing 2 KiB on return clears those dead frames before returning.
const LABELED_DERIVE_SCRUB: usize = 2048;

/// One-stage `LabeledDerive(ikm, label, context, L)`, draft-ietf-hpke-hpke-06
/// section 4.4: `out.len()` bytes of SHAKE128 or SHAKE256 over
/// `ikm || "HPKE-v1" || suite_id || I2OSP(len(label), 2) || label ||
/// I2OSP(L, 2) || context`, with `ikm` and `context` streamed in parts so no
/// concatenation buffer is allocated.
pub(crate) fn labeled_derive(
    kdf: Kdf,
    suite: &[u8],
    ikm: &[&[u8]],
    label: &[u8],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    let outcome = labeled_derive_unscrubbed(kdf, suite, ikm, label, context, out);
    ic_core::stack_scrub::<LABELED_DERIVE_SCRUB>();
    outcome
}

#[inline(never)]
fn labeled_derive_unscrubbed(
    kdf: Kdf,
    suite: &[u8],
    ikm: &[&[u8]],
    label: &[u8],
    context: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    let label_len = i2osp2(
        label.len(),
        "hpke labeled derive label longer than u16::MAX",
    )?;
    let out_len = i2osp2(out.len(), "hpke labeled derive output longer than u16::MAX")?;
    match kdf {
        Kdf::Shake128 => {
            let mut x = Shake128::default();
            for part in ikm {
                <Shake128 as Xof>::update(&mut x, part);
            }
            <Shake128 as Xof>::update(&mut x, b"HPKE-v1");
            <Shake128 as Xof>::update(&mut x, suite);
            <Shake128 as Xof>::update(&mut x, &label_len);
            <Shake128 as Xof>::update(&mut x, label);
            <Shake128 as Xof>::update(&mut x, &out_len);
            for part in context {
                <Shake128 as Xof>::update(&mut x, part);
            }
            x.finalize_xof_in_place(out);
            Ok(())
        }
        Kdf::Shake256 => {
            let mut x = Shake256::default();
            for part in ikm {
                <Shake256 as Xof>::update(&mut x, part);
            }
            <Shake256 as Xof>::update(&mut x, b"HPKE-v1");
            <Shake256 as Xof>::update(&mut x, suite);
            <Shake256 as Xof>::update(&mut x, &label_len);
            <Shake256 as Xof>::update(&mut x, label);
            <Shake256 as Xof>::update(&mut x, &out_len);
            for part in context {
                <Shake256 as Xof>::update(&mut x, part);
            }
            x.finalize_xof_in_place(out);
            Ok(())
        }
        Kdf::Sha256 | Kdf::Sha384 | Kdf::Sha512 => Err(ic_core::err!(
            Internal,
            "hpke labeled derive called on two-stage kdf"
        )),
    }
}

/// `"KEM" || I2OSP(kem_id, 2)`.
pub(crate) fn kem_suite_id(kem_id: u16) -> [u8; 5] {
    let [a, b] = kem_id.to_be_bytes();
    [b'K', b'E', b'M', a, b]
}

/// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
fn suite_id(kem_id: u16, kdf: Kdf, aead: Aead) -> [u8; 10] {
    let mut s = [0u8; 10];
    s[..4].copy_from_slice(b"HPKE");
    s[4..6].copy_from_slice(&kem_id.to_be_bytes());
    s[6..8].copy_from_slice(&kdf.id().to_be_bytes());
    s[8..].copy_from_slice(&aead.id().to_be_bytes());
    s
}

/// `LabeledExtract(salt, label, ikm)`: HKDF-Extract with key `salt` over
/// `"HPKE-v1" || suite_id || label || ikm`, the ikm given in parts so that no
/// concatenation is ever built. `out` is `Nh` bytes.
///
/// An empty salt is the HKDF default of `Nh` zero bytes, which HMAC's key
/// padding makes the same key.
pub(crate) fn labeled_extract(
    kdf: Kdf,
    suite: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    let mut parts: [&[u8]; 8] = [b"HPKE-v1", suite, label, &[], &[], &[], &[], &[]];
    ensure!(
        ikm.len() <= 5,
        Internal,
        "hpke labeled extract: too many parts"
    );
    parts[3..3 + ikm.len()].copy_from_slice(ikm);
    kdf.hmac(salt, &parts[..3 + ikm.len()], out)
}

/// `LabeledExpand(prk, label, info, L)`: HKDF-Expand over
/// `I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info`, info in parts.
pub(crate) fn labeled_expand(
    kdf: Kdf,
    suite: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<()> {
    let nh = kdf.nh();
    ensure!(
        out.len() <= 255 * nh,
        InvalidLength,
        "hpke expand longer than 255 * Nh"
    );
    ensure!(
        info.len() <= 3,
        Internal,
        "hpke labeled expand: too many parts"
    );
    let length = (out.len() as u16).to_be_bytes();
    let mut previous = Zeroizing::new([0u8; MAX_NH]);
    for (i, chunk) in out.chunks_mut(nh).enumerate() {
        let counter = [i as u8 + 1];
        let prev: &[u8] = if i > 0 { &previous.get()[..nh] } else { &[] };
        let mut parts: [&[u8]; 9] = [prev, &length, b"HPKE-v1", suite, label, &[], &[], &[], &[]];
        parts[5..5 + info.len()].copy_from_slice(info);
        parts[5 + info.len()] = &counter;
        let mut block = [0u8; MAX_NH];
        kdf.hmac(prk, &parts[..6 + info.len()], &mut block[..nh])?;
        previous.get_mut()[..nh].copy_from_slice(&block[..nh]);
        block.zeroize();
        chunk.copy_from_slice(&previous.get()[..chunk.len()]);
    }
    Ok(())
}

impl SelfTest for Hpke {
    /// RFC 9180 appendix A.1.1: base mode, AES-128-GCM, the first encryption.
    ///
    /// The ciphertext depends on every stage -- the X25519 exchange, DHKEM's
    /// extract and expand, the key schedule and the AEAD -- so one comparison
    /// covers the construction. The receiver then opens it.
    fn self_test() -> Result<()> {
        let sk_e = hex32("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736")?;
        let sk_r = hex32("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")?;
        let mut info = [0u8; 20];
        ic_core::codec::hex_decode(b"4f6465206f6e2061204772656369616e2055726e", &mut info)?;
        let mut message = [0u8; 29];
        ic_core::codec::hex_decode(
            b"4265617574792069732074727574682c20747275746820626561757479",
            &mut message,
        )?;
        let mut want = [0u8; 29 + TAG_LEN];
        ic_core::codec::hex_decode(
            b"f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
            &mut want,
        )?;

        let ephemeral = KeyPair::from_private(&sk_e)?;
        let recipient = KeyPair::from_private(&sk_r)?;
        let (enc, mut sender) =
            setup_sender_with_ephemeral(recipient.public(), &info, Aead::Aes128Gcm, &ephemeral)?;
        let plaintext = message;
        let mut tag = [0u8; TAG_LEN];
        sender.seal_in_place(b"Count-0", &mut message, &mut tag)?;
        let sealed =
            ic_core::ct::verify(&want[..29], &message) && ic_core::ct::verify(&want[29..], &tag);
        ensure!(
            sealed,
            SelfTestFailed,
            "hpke: sealed ciphertext differs from RFC 9180 A.1.1"
        );

        let mut receiver = setup_receiver(&enc, &recipient, &info, Aead::Aes128Gcm)?;
        receiver.open_in_place(b"Count-0", &mut message, &tag)?;
        ensure!(
            ic_core::ct::verify(&plaintext, &message),
            SelfTestFailed,
            "hpke: opened plaintext differs"
        );
        Ok(())
    }
}

fn hex32(hex: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    ic_core::codec::hex_decode(hex.as_bytes(), &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(seed: u8) -> KeyPair {
        KeyPair::from_private(&[seed; 32]).unwrap()
    }

    /// The pairwise consistency test must actually reject a pair whose halves
    /// do not correspond, and a generated pair must pass it.
    #[test]
    fn the_pairwise_consistency_test_rejects_a_mismatched_pair() {
        let (a, b) = (pair(1), pair(2));
        a.pairwise_consistency().unwrap();
        b.pairwise_consistency().unwrap();
        let crossed = KeyPair {
            private: Zeroizing::new(*a.private.get()),
            public: b.public,
        };
        assert_eq!(
            crossed.pairwise_consistency().unwrap_err().kind(),
            ic_core::ErrorKind::SelfTestFailed
        );
        // One bit of the public key is enough.
        let mut flipped = pair(1);
        flipped.public[31] ^= 0x01;
        assert!(flipped.pairwise_consistency().is_err());

        let mut rng = Counter(0);
        let generated = KeyPair::generate(&mut rng).unwrap();
        generated.pairwise_consistency().unwrap();
        // The untested path makes the same key from the same randomness: the
        // test adds a check and changes nothing else.
        let mut rng = Counter(0);
        assert_eq!(
            KeyPair::generate_untested(&mut rng).unwrap().public,
            generated.public
        );
    }

    /// A source that counts, so two runs draw the same bytes.
    struct Counter(u8);
    impl RandomSource for Counter {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            for b in out {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
    }

    #[test]
    fn the_self_test_passes() {
        Hpke::self_test().unwrap();
    }

    #[test]
    fn identifiers_round_trip_and_unknown_ones_are_none() {
        for (aead, id, nk, nn, export_only) in [
            (Aead::Aes128Gcm, 0x0001, 16, NONCE_LEN, false),
            (Aead::Aes256Gcm, 0x0002, 32, NONCE_LEN, false),
            (Aead::ChaCha20Poly1305, 0x0003, 32, NONCE_LEN, false),
            (Aead::ExportOnly, 0xFFFF, 0, 0, true),
        ] {
            assert_eq!(aead.id(), id);
            assert_eq!(Aead::from_id(id), Some(aead));
            assert_eq!(aead.key_len(), nk);
            assert_eq!(aead.nonce_len(), nn);
            assert_eq!(aead.is_export_only(), export_only);
        }
        for id in [0x0000, 0x0004, 0xFFFE] {
            assert_eq!(Aead::from_id(id), None, "{id:#06x}");
        }
        for (kdf, id, nh, one_stage, max_exp) in [
            (Kdf::Sha256, 0x0001, 32, false, 255 * 32),
            (Kdf::Sha384, 0x0002, 48, false, 255 * 48),
            (Kdf::Sha512, 0x0003, 64, false, 255 * 64),
            (Kdf::Shake128, 0x0010, 32, true, u16::MAX as usize),
            (Kdf::Shake256, 0x0011, 64, true, u16::MAX as usize),
        ] {
            assert_eq!(kdf.id(), id);
            assert_eq!(Kdf::from_id(id), Some(kdf));
            assert_eq!(kdf.nh(), nh);
            assert_eq!(kdf.is_one_stage(), one_stage);
            assert_eq!(kdf.max_export_len(), max_exp);
        }
        for id in [0x0000, 0x0004, 0x0012, 0x0013, 0xFFFF] {
            assert_eq!(Kdf::from_id(id), None, "{id:#06x}");
        }
    }

    /// One-stage `LabeledDerive` and `CombineSecrets_OneStage` refuse any
    /// length-prefixed input or output above `u16::MAX` rather than truncating.
    #[test]
    fn one_stage_u16_bounds_are_enforced_internally() {
        let too_long = std::vec![0x5au8; u16::MAX as usize + 1];
        let mut out_ok = [0u8; 32];
        let mut out_too_long = std::vec![0u8; u16::MAX as usize + 1];
        for kdf in [Kdf::Shake128, Kdf::Shake256] {
            assert_eq!(
                labeled_derive(
                    kdf,
                    b"HPKE\x00\x50\x00\x10\x00\x02",
                    &[b"ikm"],
                    &too_long,
                    &[],
                    &mut out_ok
                )
                .unwrap_err()
                .kind(),
                ic_core::ErrorKind::InvalidLength
            );
            assert_eq!(
                labeled_derive(
                    kdf,
                    b"HPKE\x00\x50\x00\x10\x00\x02",
                    &[b"ikm"],
                    b"sec",
                    &[],
                    &mut out_too_long
                )
                .unwrap_err()
                .kind(),
                ic_core::ErrorKind::InvalidLength
            );
            let mut slot = None;
            assert_eq!(
                key_schedule_mode_into(
                    Mode::Base,
                    0x0050,
                    kdf,
                    Aead::Aes256Gcm,
                    &too_long,
                    b"",
                    b"",
                    b"",
                    &mut slot,
                )
                .unwrap_err()
                .kind(),
                ic_core::ErrorKind::InvalidLength
            );
            assert!(slot.is_none());
        }
    }

    /// Contexts stay in step over several messages, a tampered message is
    /// refused without advancing either side, and a different `info` gives a
    /// context that cannot open.
    #[test]
    fn contexts_stay_in_step_and_refuse_tampering() {
        let recipient = pair(3);
        for aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
            let (enc, mut tx) =
                setup_sender_with_ephemeral(recipient.public(), b"info", aead, &pair(4)).unwrap();
            let mut rx = setup_receiver(&enc, &recipient, b"info", aead).unwrap();
            for i in 0..3u8 {
                let mut m = [i; 7];
                let mut tag = [0u8; TAG_LEN];
                tx.seal_in_place(&[i], &mut m, &mut tag).unwrap();
                let mut bad = m;
                bad[0] ^= 1;
                assert!(rx.open_in_place(&[i], &mut bad, &tag).is_err());
                assert_eq!(
                    rx.sequence(),
                    u64::from(i),
                    "a failed open must not advance"
                );
                rx.open_in_place(&[i], &mut m, &tag).unwrap();
                assert_eq!(m, [i; 7]);
            }
            let mut other = setup_receiver(&enc, &recipient, b"other", aead).unwrap();
            let mut m = [9u8; 4];
            let mut tag = [0u8; TAG_LEN];
            tx.seal_in_place(b"", &mut m, &mut tag).unwrap();
            assert!(other.open_in_place(b"", &mut m, &tag).is_err());
        }
    }

    /// RFC 9180 section 5.2: a context never reuses a nonce, so it refuses
    /// once the sequence number would wrap.
    #[test]
    fn an_exhausted_context_refuses_rather_than_reusing_a_nonce() {
        let recipient = pair(5);
        let (enc, mut tx) =
            setup_sender_with_ephemeral(recipient.public(), b"", Aead::Aes128Gcm, &pair(6))
                .unwrap();
        let mut rx = setup_receiver(&enc, &recipient, b"", Aead::Aes128Gcm).unwrap();
        tx.seq = u64::MAX - 1;
        rx.seq = u64::MAX - 1;
        let mut m = *b"last";
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx.open_in_place(b"", &mut m, &tag).unwrap();
        assert_eq!(
            tx.seal_in_place(b"", &mut m, &mut tag).unwrap_err().kind(),
            ic_core::ErrorKind::CounterExhausted
        );
        assert_eq!(
            rx.open_in_place(b"", &mut m, &tag).unwrap_err().kind(),
            ic_core::ErrorKind::CounterExhausted
        );
    }

    /// RFC 9180 section 7.1.4: an all-zero DH output is refused. X25519
    /// refuses it first, for a low-order key; this module's own check is
    /// exercised directly.
    #[test]
    fn an_all_zero_shared_secret_is_refused() {
        let recipient = pair(7);
        assert!(setup_sender_with_ephemeral(&[0u8; 32], b"", Aead::Aes128Gcm, &pair(8)).is_err());
        assert!(setup_receiver(&[0u8; 32], &recipient, b"", Aead::Aes128Gcm).is_err());
        let err = extract_and_expand(&[0u8; 32], &[1u8; 32], &[2u8; 32]).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::InvalidParameter);
        assert!(extract_and_expand(&[1u8; 32], &[1u8; 32], &[2u8; 32]).is_ok());
    }

    /// RFC 9180 appendix A.1.1's key derivation: `ikmE` and `ikmR` give the
    /// appendix's `skEm` and `skRm`, and with them `pkEm`. The two private keys
    /// are the ones `the_self_test_passes` and `tests/hpke.rs` already use, so
    /// the whole appendix case now runs from its seeds. The `ikm` values were
    /// confirmed by an independent derivation reaching the same keys.
    #[test]
    fn derive_key_pair_matches_rfc9180_a1_1() {
        let hex = |h: &str| {
            let mut out = [0u8; 32];
            ic_core::codec::hex_decode(h.as_bytes(), &mut out).unwrap();
            out
        };
        let e = KeyPair::derive(&hex(
            "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        ))
        .unwrap();
        let r = KeyPair::derive(&hex(
            "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        ))
        .unwrap();
        assert_eq!(
            *e.private.get(),
            hex("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736"),
            "skEm"
        );
        assert_eq!(
            *e.public(),
            hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"),
            "pkEm"
        );
        assert_eq!(
            *r.private.get(),
            hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8"),
            "skRm"
        );
        assert!(KeyPair::derive(&[7u8; 31]).is_err(), "31 bytes of ikm");
        assert!(KeyPair::derive(&[7u8; 64]).is_ok(), "longer ikm");
    }

    #[test]
    fn wrong_lengths_are_refused() {
        let recipient = pair(9);
        for len in [0usize, 31, 33] {
            let v = [9u8; 33];
            assert!(
                KeyPair::from_private(&v[..len]).is_err(),
                "private key of {len}"
            );
            assert!(
                setup_sender_with_ephemeral(&v[..len], b"", Aead::Aes128Gcm, &pair(1)).is_err(),
                "public key of {len}"
            );
            assert!(
                setup_receiver(&v[..len], &recipient, b"", Aead::Aes128Gcm).is_err(),
                "enc of {len}"
            );
        }
        let (_, ctx) =
            setup_sender_with_ephemeral(recipient.public(), b"", Aead::Aes128Gcm, &pair(1))
                .unwrap();
        let mut long = [0u8; MAX_EXPORT_LEN + 1];
        assert!(ctx.export(b"", &mut long).is_err());
        ctx.export(b"", &mut long[..MAX_EXPORT_LEN]).unwrap();
    }

    /// A private key behind [`DhPrivate`] that forwards to an in-memory key
    /// pair, counts its agreements, and can be told to misbehave.
    struct External<'a> {
        inner: &'a dyn DhPrivate,
        agreements: core::cell::Cell<u32>,
        /// Report this length from `agree` instead of the true one.
        dh_len: Option<usize>,
        /// Write zeros as the agreement's output.
        zero: bool,
        /// Report this as the public key instead of the true one.
        public: Option<std::vec::Vec<u8>>,
    }

    impl<'a> External<'a> {
        fn new(inner: &'a dyn DhPrivate) -> Self {
            Self {
                inner,
                agreements: core::cell::Cell::new(0),
                dh_len: None,
                zero: false,
                public: None,
            }
        }
    }

    impl DhPrivate for External<'_> {
        fn kem(&self) -> Kem {
            self.inner.kem()
        }
        fn public_key(&self, out: &mut [u8]) -> Result<usize> {
            match &self.public {
                Some(p) => write_front(p, out),
                None => self.inner.public_key(out),
            }
        }
        fn agree(&self, peer: &[u8], out: &mut [u8]) -> Result<usize> {
            self.agreements.set(self.agreements.get() + 1);
            let n = self.inner.agree(peer, out)?;
            if self.zero {
                out[..n].fill(0);
            }
            Ok(self.dh_len.unwrap_or(n))
        }
    }

    /// One recipient of each KEM, with an `enc` for it and the contexts the
    /// in-memory receiver sets up from it.
    fn recipients() -> std::vec::Vec<(std::boxed::Box<dyn DhPrivate>, std::vec::Vec<u8>)> {
        let x = pair(21);
        let (enc_x, _) =
            setup_sender_with_ephemeral(x.public(), b"i", Aead::Aes128Gcm, &pair(22)).unwrap();
        let p = p256::KeyPair::derive(&[21u8; 32]).unwrap();
        let (enc_p, _) = p256::setup_sender_with_ephemeral(
            p.public(),
            b"i",
            Aead::Aes128Gcm,
            &p256::KeyPair::derive(&[22u8; 32]).unwrap(),
        )
        .unwrap();
        let q = p384::KeyPair::derive(&[21u8; 48]).unwrap();
        let (enc_q, _) = p384::setup_sender_with_ephemeral(
            q.public(),
            b"i",
            Aead::Aes128Gcm,
            &p384::KeyPair::derive(&[22u8; 48]).unwrap(),
        )
        .unwrap();
        std::vec![
            (
                std::boxed::Box::new(x) as std::boxed::Box<dyn DhPrivate>,
                enc_x.to_vec()
            ),
            (std::boxed::Box::new(p), enc_p.to_vec()),
            (std::boxed::Box::new(q), enc_q.to_vec()),
        ]
    }

    fn exported(ctx: &Context) -> [u8; 32] {
        let mut out = [0u8; 32];
        ctx.export(b"probe", &mut out).unwrap();
        out
    }

    #[test]
    fn kem_identifiers_and_lengths_are_rfc_9180s() {
        for (kem, id, npk, ndh) in [
            (Kem::X25519Sha256, 0x0020, 32, 32),
            (Kem::P256Sha256, 0x0010, 65, 32),
            (Kem::P384Sha384, 0x0011, 97, 48),
        ] {
            assert_eq!(kem.id(), id);
            assert_eq!(Kem::from_id(id), Some(kem));
            assert_eq!(kem.public_key_len(), npk);
            assert_eq!(kem.dh_len(), ndh);
        }
        for id in [0x0000, 0x0012, 0x0021, 0x0041, 0xFFFF] {
            assert_eq!(Kem::from_id(id), None, "{id:#06x}");
        }
    }

    /// A key behind the trait sets up the same context as the in-memory
    /// receiver, through a `&dyn` as well as generically, and the sender's
    /// messages open under it.
    #[test]
    fn an_external_key_sets_up_the_same_context() {
        for (key, enc) in recipients() {
            let ext = External::new(key.as_ref());
            let direct = setup_receiver_with(&enc, key.as_ref(), b"i", Aead::Aes128Gcm).unwrap();
            let via = setup_receiver_with(&enc, &ext, b"i", Aead::Aes128Gcm).unwrap();
            let dyn_ref: &dyn DhPrivate = &ext;
            let via_dyn = setup_receiver_with(&enc, dyn_ref, b"i", Aead::Aes128Gcm).unwrap();
            assert_eq!(exported(&direct), exported(&via), "{:?}", key.kem());
            assert_eq!(exported(&direct), exported(&via_dyn), "{:?}", key.kem());
            assert_eq!(ext.agreements.get(), 2);
        }
    }

    /// Every malformed `enc` is refused before the key is asked to multiply
    /// by it: RFC 9180 section 7.1.4's validation is this crate's, not the
    /// hardware's.
    #[test]
    fn an_invalid_enc_never_reaches_the_key() {
        for (key, enc) in recipients() {
            let kem = key.kem();
            let ext = External::new(key.as_ref());
            let mut bad: std::vec::Vec<(std::vec::Vec<u8>, ic_core::ErrorKind)> =
                std::vec::Vec::new();
            for len in [0, 1, enc.len() - 1, enc.len() + 1, 33, 49] {
                if len != enc.len() {
                    let mut v = enc.clone();
                    v.resize(len, 0);
                    bad.push((v, ic_core::ErrorKind::InvalidLength));
                }
            }
            if kem != Kem::X25519Sha256 {
                // Off the curve: y changed.
                let mut off = enc.clone();
                *off.last_mut().unwrap() ^= 1;
                bad.push((off, ic_core::ErrorKind::InvalidParameter));
                // A hybrid or compressed tag on a valid point.
                for tag in [0x02, 0x03, 0x06, 0x07, 0x00] {
                    let mut t = enc.clone();
                    t[0] = tag;
                    bad.push((t, ic_core::ErrorKind::InvalidParameter));
                }
                // The identity has no uncompressed encoding.
                bad.push((
                    std::vec![0u8; enc.len()],
                    ic_core::ErrorKind::InvalidParameter,
                ));
                let mut zero_xy = std::vec![0u8; enc.len()];
                zero_xy[0] = 0x04;
                bad.push((zero_xy, ic_core::ErrorKind::InvalidParameter));
            }
            for (b, kind) in &bad {
                let e = setup_receiver_with(b, &ext, b"i", Aead::Aes128Gcm).unwrap_err();
                assert_eq!(e.kind(), *kind, "{kem:?} {b:02x?}");
            }
            assert_eq!(ext.agreements.get(), 0, "{kem:?}: a bad enc reached agree");
            // And the good one does.
            setup_receiver_with(&enc, &ext, b"i", Aead::Aes128Gcm).unwrap();
            assert_eq!(ext.agreements.get(), 1);
        }
    }

    /// An agreement result of any length but `Ndh` is refused, including
    /// lengths longer than the buffer it was given.
    #[test]
    fn an_agreement_of_the_wrong_length_is_refused() {
        for (key, enc) in recipients() {
            let ndh = key.kem().dh_len();
            for wrong in [0, 1, ndh - 1, ndh + 1, 48, 66, 67, 1000, usize::MAX] {
                if wrong == ndh {
                    continue;
                }
                let mut ext = External::new(key.as_ref());
                ext.dh_len = Some(wrong);
                let e = setup_receiver_with(&enc, &ext, b"i", Aead::Aes128Gcm).unwrap_err();
                assert_eq!(e.kind(), ic_core::ErrorKind::InvalidLength, "{wrong}");
            }
        }
    }

    /// The recipient's public key goes into the KEM context, so one of the
    /// wrong length, compressed, or off the curve is refused.
    #[test]
    fn a_malformed_recipient_public_key_is_refused() {
        for (key, enc) in recipients() {
            let kem = key.kem();
            let mut pk = [0u8; MAX_PUBLIC_KEY_LEN];
            let n = key.public_key(&mut pk).unwrap();
            let pk = pk[..n].to_vec();
            let mut cases = std::vec![pk[..n - 1].to_vec(), [&pk[..], &[0]].concat()];
            if kem != Kem::X25519Sha256 {
                let mut off = pk.clone();
                off[n - 1] ^= 1;
                cases.push(off);
                cases.push(pk[..1 + (n - 1) / 2].to_vec()); // a compressed-length key
            }
            for c in cases {
                let mut ext = External::new(key.as_ref());
                ext.public = Some(c.clone());
                assert!(
                    setup_receiver_with(&enc, &ext, b"i", Aead::Aes128Gcm).is_err(),
                    "{kem:?} {c:02x?}"
                );
            }
            // Too short a buffer for the public key is the key's own refusal.
            assert!(key.public_key(&mut [0u8; 16]).is_err());
            assert!(key.agree(&enc, &mut [0u8; 16]).is_err());
        }
    }

    /// An all-zero X25519 result is refused whatever the key reports, as RFC
    /// 9180 section 7.1.4 requires: an external X25519 may not check it.
    #[test]
    fn an_all_zero_external_x25519_result_is_refused() {
        let (key, enc) = recipients().remove(0);
        let mut ext = External::new(key.as_ref());
        ext.zero = true;
        let e = setup_receiver_with(&enc, &ext, b"i", Aead::Aes128Gcm).unwrap_err();
        assert_eq!(e.kind(), ic_core::ErrorKind::InvalidParameter);
    }

    #[cfg(feature = "std")]
    #[test]
    fn the_vec_forms_agree_with_the_in_place_ones() {
        let recipient = pair(11);
        let (enc, mut tx) = setup_sender_with_ephemeral(
            recipient.public(),
            b"i",
            Aead::ChaCha20Poly1305,
            &pair(12),
        )
        .unwrap();
        let mut rx = setup_receiver(&enc, &recipient, b"i", Aead::ChaCha20Poly1305).unwrap();
        let ct = tx.seal(b"a", b"payload").unwrap();
        assert_eq!(ct.len(), 7 + TAG_LEN);
        for short in 0..TAG_LEN {
            assert!(rx.open(b"a", &ct[..short]).is_err());
            assert_eq!(rx.sequence(), 0);
        }
        assert_eq!(rx.open(b"a", &ct).unwrap(), b"payload");
    }

    /// Independent transcription of RFC 9180 §5.1/§5.3 (`Kdf::Sha512` and
    /// `Aead::ExportOnly`) and `draft-ietf-hpke-hpke-06` §5.1 (one-stage
    /// `ExportOnly`), checking internal `Context` fields (`base_nonce` and
    /// `exporter_secret`) directly.
    #[test]
    fn sha512_and_export_only_internal_key_schedule_fields_match_spec() {
        use std::vec;
        use std::vec::Vec;

        let hmac512 = |key: &[u8], parts: &[&[u8]]| -> Vec<u8> {
            let mut m = HmacSha512::new(key).unwrap();
            for p in parts {
                m.update(p);
            }
            m.finalize().to_vec()
        };
        let extract512 = |suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| -> Vec<u8> {
            let zeros = [0u8; 64];
            let s = if salt.is_empty() { &zeros[..] } else { salt };
            hmac512(s, &[b"HPKE-v1", suite, label, ikm])
        };
        let expand512 =
            |suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: usize| -> Vec<u8> {
                let mut inp = (len as u16).to_be_bytes().to_vec();
                inp.extend_from_slice(b"HPKE-v1");
                inp.extend_from_slice(suite);
                inp.extend_from_slice(label);
                inp.extend_from_slice(info);
                let mut out = Vec::new();
                let mut prev = Vec::new();
                for c in 1u8.. {
                    if out.len() >= len {
                        break;
                    }
                    prev = hmac512(prk, &[&prev, &inp, &[c]]);
                    out.extend_from_slice(&prev);
                }
                out.truncate(len);
                out
            };

        let kem_id = 0x0051u16;
        let shared = [0x42u8; 32];
        let info = b"sha512-internal-info";
        let psk = [0x7bu8; 32];
        let psk_id = b"sha512-psk-id";
        let aad = b"aad";
        let pt = b"sha512 key schedule payload";

        for (mode, p, pid) in [
            (Mode::Base, &b""[..], &b""[..]),
            (Mode::Psk, &psk[..], &psk_id[..]),
        ] {
            for aead in [Aead::Aes256Gcm, Aead::ExportOnly] {
                let suite = suite_id(kem_id, Kdf::Sha512, aead);
                assert_eq!(&suite[6..8], &[0x00, 0x03]);
                let mut ksc = vec![mode as u8];
                ksc.extend_from_slice(&extract512(&suite, b"", b"psk_id_hash", pid));
                ksc.extend_from_slice(&extract512(&suite, b"", b"info_hash", info));
                let secret = extract512(&suite, &shared, b"secret", p);
                let want_exp_secret = expand512(&suite, &secret, b"exp", &ksc, 64);

                let mut ctx =
                    key_schedule_mode(mode, kem_id, Kdf::Sha512, aead, &shared, info, p, pid)
                        .unwrap();
                assert_eq!(ctx.aead(), aead);
                assert_eq!(ctx.exporter_secret.get().as_slice(), want_exp_secret);

                if aead.is_export_only() {
                    // RFC 9180 §5.3: base_nonce and key are skipped.
                    assert_eq!(*ctx.base_nonce.get(), [0u8; NONCE_LEN]);
                    let mut buf = [0xA5u8; 16];
                    let mut tag = [0u8; TAG_LEN];
                    assert_eq!(
                        ctx.seal_in_place(aad, &mut buf, &mut tag)
                            .unwrap_err()
                            .kind(),
                        ic_core::ErrorKind::InvalidParameter
                    );
                    assert_eq!(ctx.sequence(), 0);
                    assert_eq!(
                        ctx.open_in_place(aad, &mut buf, &tag).unwrap_err().kind(),
                        ic_core::ErrorKind::InvalidParameter
                    );
                    assert!(
                        buf.iter().all(|&b| b == 0),
                        "open_in_place must wipe in_out"
                    );
                    assert_eq!(ctx.sequence(), 0);
                } else {
                    let want_key = expand512(&suite, &secret, b"key", &ksc, 32);
                    let want_nonce = expand512(&suite, &secret, b"base_nonce", &ksc, NONCE_LEN);
                    assert_eq!(ctx.base_nonce.get().as_slice(), want_nonce);

                    let mut body = pt.to_vec();
                    let mut tag = [0u8; TAG_LEN];
                    ctx.seal_in_place(aad, &mut body, &mut tag).unwrap();
                    let mut want_body = pt.to_vec();
                    let mut want_tag = [0u8; TAG_LEN];
                    Aes256Gcm::new(&want_key)
                        .unwrap()
                        .seal_detached(&want_nonce, aad, &mut want_body, &mut want_tag)
                        .unwrap();
                    assert_eq!(body, want_body);
                    assert_eq!(tag, want_tag);
                }

                // Export matches and honours the exact 255 * 64 = 16_320 boundary.
                let mut exp = [0u8; 64];
                ctx.export(b"ctx", &mut exp).unwrap();
                assert_eq!(
                    exp.as_slice(),
                    expand512(&suite, &want_exp_secret, b"sec", b"ctx", 64)
                );
                let mut max_out = vec![0u8; 16_320];
                ctx.export(b"max", &mut max_out).unwrap();
                let mut over = vec![0u8; 16_321];
                assert_eq!(
                    ctx.export(b"max", &mut over).unwrap_err().kind(),
                    ic_core::ErrorKind::InvalidLength
                );
            }
        }

        // One-stage KDFs with Aead::ExportOnly: Nk = 0, Nn = 0, so L = Nh and
        // base_nonce stays zero.
        let lp = |x: &[u8]| -> Vec<u8> {
            let mut v = (x.len() as u16).to_be_bytes().to_vec();
            v.extend_from_slice(x);
            v
        };
        let shake_derive = |kdf: Kdf, suite: &[u8], ikm: &[u8], ctx: &[u8], l: usize| -> Vec<u8> {
            let mut msg = Vec::new();
            msg.extend_from_slice(ikm);
            msg.extend_from_slice(b"HPKE-v1");
            msg.extend_from_slice(suite);
            msg.extend_from_slice(&(6u16).to_be_bytes());
            msg.extend_from_slice(b"secret");
            msg.extend_from_slice(&(l as u16).to_be_bytes());
            msg.extend_from_slice(ctx);
            let mut out = vec![0u8; l];
            match kdf {
                Kdf::Shake128 => {
                    let mut x = Shake128::default();
                    <Shake128 as Xof>::update(&mut x, &msg);
                    x.finalize_xof(&mut out);
                }
                Kdf::Shake256 => {
                    let mut x = Shake256::default();
                    <Shake256 as Xof>::update(&mut x, &msg);
                    x.finalize_xof(&mut out);
                }
                _ => unreachable!(),
            }
            out
        };

        for kdf in [Kdf::Shake128, Kdf::Shake256] {
            let nh = kdf.nh();
            let suite = suite_id(kem_id, kdf, Aead::ExportOnly);
            for (mode, p, pid) in [
                (Mode::Base, &b""[..], &b""[..]),
                (Mode::Psk, &psk[..], &psk_id[..]),
            ] {
                let mut secrets = lp(p);
                secrets.extend_from_slice(&lp(&shared));
                let mut ctx_bytes = vec![mode as u8];
                ctx_bytes.extend_from_slice(&lp(pid));
                ctx_bytes.extend_from_slice(&lp(info));

                let want_exp_secret = shake_derive(kdf, &suite, &secrets, &ctx_bytes, nh);
                let wrong_slice =
                    shake_derive(kdf, &suite, &secrets, &ctx_bytes, 32 + NONCE_LEN + nh);
                assert_ne!(
                    want_exp_secret.as_slice(),
                    &wrong_slice[32 + NONCE_LEN..],
                    "L = Nh must domain-separate from L = Nk + Nn + Nh"
                );

                let ctx =
                    key_schedule_mode(mode, kem_id, kdf, Aead::ExportOnly, &shared, info, p, pid)
                        .unwrap();
                assert_eq!(*ctx.base_nonce.get(), [0u8; NONCE_LEN]);
                assert_eq!(&ctx.exporter_secret.get()[..nh], want_exp_secret.as_slice());
            }
        }
    }
}
