//! End-to-end encryption for one-to-one messaging: PQXDH session setup and
//! the Triple Ratchet, built from Signal's published, public-domain
//! specifications. **Not wire-compatible with Signal**, and not Signal's
//! protocol: identities are separate Ed25519 and X25519 keys (no XEdDSA),
//! every protocol string is IronCrypto's own, and the deviations below are
//! deliberate.
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_ratchet::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey};
//! let mut rng = ic_drbg::Rng::from_os()?;
//! let key = StateKey::generate(&mut rng)?;
//! let (alice_keys, bob_keys) = (SoftwareIdentity::generate(&mut rng)?, SoftwareIdentity::generate(&mut rng)?);
//! let (alice, bob) = (alice_keys.identity(&mut rng)?, bob_keys.identity(&mut rng)?);
//!
//! // Bob's device publishes prekeys; a server hands Alice a bundle.
//! let mut store = PrekeyStore::new(DeviceId::new(1)?);
//! store.generate_signed_prekey(&bob, &mut rng)?;
//! store.generate_last_resort_kem_prekey(&bob, &mut rng)?;
//! let bundle = store.bundle(bob.public(), true)?;
//!
//! // Alice starts a session and sends. Nothing leaves before it is stored.
//! let mut a = Session::initiate(&alice, DeviceId::new(1)?, &bundle, &mut rng)?;
//! let envelope = a.encrypt(b"hello", &mut rng)?
//!     .commit(&key, |blob| -> Result<(), ()> { /* store `blob` durably */ Ok(()) })
//!     .expect("stored");
//!
//! // Bob accepts; the session and the prekey store are stored together.
//! let (mut b, text) = Session::accept(&bob, &mut store, &envelope, &mut rng)?
//!     .commit(&key, |_session, _prekeys| -> Result<(), ()> { Ok(()) })
//!     .expect("stored");
//! assert_eq!(&*text, b"hello");
//! # let _ = &mut b;
//! # Ok(())
//! # }
//! # #[cfg(ic_approved_only)]
//! # fn main() {}
//! ```
//!
//! The design, the wire formats, the crash-consistency contract and the
//! threat model are in `docs/RATCHET.md` in the repository.
//!
//! # Specifications
//!
//! Fetched from signal.org on 2026-12-03; each says "This document is hereby
//! placed in the public domain". No libsignal code (AGPL) was used.
//!
//! - *The PQXDH Key Agreement Protocol*, revision 3, 2023-05-24, last updated
//!   2024-01-23.
//! - *The Double Ratchet Algorithm*, revision 4, 2025-11-04, including the
//!   Sparse Post-Quantum Ratchet (section 5) and the Triple Ratchet (section 6).
//! - *The ML-KEM Braid Protocol*, revision 1, 2025-02-21, last updated
//!   2025-09-26.
//! - *The X3DH Key Agreement Protocol*, revision 1, 2016-11-04, and *The Sesame
//!   Algorithm*, revision 2, 2017-04-14, as background.
//!
//! None publishes test vectors. `src/transcription.rs` recomputes every key
//! derivation, and PQXDH end to end from the responder's secrets, on nothing
//! but HMAC-SHA256, independently of the code it checks.
//!
//! # Deviations from the specifications
//!
//! 1. Separate Ed25519 (signing) and X25519 (agreement) identity keys, bound
//!    by an Ed25519 signature over the X25519 key, instead of XEdDSA.
//! 2. New protocol strings throughout ([`kdf`]).
//! 3. One-time curve prekeys are signed too; every prekey signature covers a
//!    label, the device id and the key id.
//! 4. PQXDH's `KDF` info is the protocol string followed by a SHA-256 hash of
//!    the whole transcript (both identities, both devices, every prekey, the
//!    KEM ciphertext and the ephemeral key).
//! 5. `KDF_RK_HE`'s info carries both ratchet public keys.
//! 6. ENCRYPT and HENCRYPT are ChaCha20-Poly1305 under a key and nonce derived
//!    from the message (or header) key and a 16-byte random salt, so a state
//!    restored from a backup cannot repeat a `(key, nonce)` pair.
//! 7. Header encryption (Double Ratchet section 4) is always on.
//! 8. AD carries both keys of both identities and both device ids.
//! 9. Initial messages are replay-filtered by the recipient's prekey store.
//!
//! Gaps and inconsistencies in the specifications, and how each is closed:
//!
//! 1. `KDF_SCKA_CK`'s printed recommendation (Double Ratchet 7.2) is
//!    `KDF_SCKA_INIT`'s text and uses neither the chain key nor the counter.
//!    Here: HKDF(salt 0, ikm `ck`, info `SPQR_PROTOCOL_INFO || "Chain Next" ||
//!    u32be(ctr)`), 64 bytes, next chain key then message key.
//! 2. Section 6.4 calls an undefined `RatchetInitSCKA`; each party calls its
//!    role's `RatchetInitAliceSCKA` or `RatchetInitBobSCKA`.
//! 3. `SCKA_HEADER` is given `pn` in 6.3 and `n` in 5.5 and 6.5; the header
//!    carries `n`, and old epochs go by `ClearOldEpochs`.
//! 4. The Braid prints `hek = SHA3-256(ek_seed || ek_vector)`; FIPS 203's
//!    `H(ek)` hashes `ek_vector || rho`, and only that order makes the
//!    incremental encapsulation equal `ML-KEM.Encaps` (tested).
//! 5. The Braid returns the receiver's `epoch - 1` as `receiving_epoch`; the
//!    sender's (`msg.epoch - 1`) is what agrees under reordering.
//! 6. The erasure code is a parameter: here systematic Reed-Solomon over
//!    GF(2^16) with 64-byte chunks ([`erasure`]).
//! 7. No test vectors (above).
//! 8. The Braid's authenticator compares tags with `!=`; here
//!    `ic_core::ct::verify`.
//! 9. Section 5.6's receiver skips to `n` and then derives, which is the key
//!    for `n + 1` given 5.5's sender; here it skips to `n - 1`.
//! 10. Braid transition 8 is read as the inner alternative of the `EkCt1Ack`
//!     branch, the only reading under which both parties reach one epoch.
//!
//! # Security properties and limits
//!
//! Session keys rest on X25519 and ML-KEM-1024 together; every message key on
//! both the elliptic-curve ratchet and the ML-KEM Braid, so a future quantum
//! computer recording traffic today learns nothing unless it also breaks
//! ML-KEM. Authentication is Ed25519 and X25519: an active quantum adversary
//! could impersonate. Forward secrecy comes from erasing chain and message
//! keys as they are used; post-compromise security from the next DH round
//! trip (classically) and the next Braid epoch (post-quantum).
//!
//! # Not FIPS-approved
//!
//! X25519, X-Wing and the ratchet's key schedule are not approved functions,
//! so under `ic_approved_only` this crate is empty, like `ic-hpke`.

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg(not(ic_approved_only))]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

extern crate alloc;

pub mod agreement;
mod braid;
mod dr;
pub mod erasure;
mod fingerprint;
mod identity;
pub mod kdf;
mod pqxdh;
mod prekey;
pub mod provision;
pub mod sealed;
mod session;
mod spqr;
#[cfg(test)]
mod transcription;
mod wire;

pub use agreement::{AgreementAlgorithm, KeyAgreement};
pub use fingerprint::{safety_number, SafetyNumber, RENDERED_LEN, SCANNABLE_LEN};
pub use identity::{Identity, IdentityPublic, SoftwareIdentity};
pub use prekey::{
    DeviceId, EcPrekeyPublic, KemPrekeyKind, KemPrekeyPublic, MailboxPublic, PrekeyBundle,
    PrekeyPublication, PrekeyStore, MAX_DEVICES_PER_IDENTITY, SEEN_INITIAL_CAPACITY,
};
pub use session::{
    classify, CommitError, EnvelopeKind, Pending, PendingAccept, Plaintext, Session, StateKey,
    PADDING_BLOCK,
};
pub use wire::SecretBytes;

/// The most message keys one chain may skip in one step (Double Ratchet
/// section 3.1's `MAX_SKIP`). A message further ahead is refused.
pub const MAX_SKIP: usize = 1000;

/// The most skipped message keys a session stores per ratchet (EC and SPQR
/// each); past it the oldest are erased.
pub const MAX_STORED_SKIPPED: usize = 2000;

/// How many DH ratchet steps a skipped message key outlives before it is
/// erased (Double Ratchet section 8.4).
pub const SKIPPED_KEY_LIFETIME: u32 = 8;

/// The protocol, for logs and the ontology: `ic-ratchet-v1`.
pub const PROTOCOL: &str = "ic-ratchet-v1";

impl ic_core::traits::Algorithm for Session {
    const ID: &'static str = "ic-ratchet-pqxdh-triple";
    const NAME: &'static str = "ic-ratchet: PQXDH (ML-KEM-1024) and the Triple Ratchet";
}

mod selftest;

impl ic_core::traits::SelfTest for Session {
    /// No published vectors exist for these protocols, so this runs no
    /// asserted constants. It checks two key-derivation steps against an
    /// independent RFC 5869 transcription, then runs a whole session between
    /// two identities from a deterministic random source: the first message,
    /// the reply, and refusal of a tampered and of a replayed message.
    fn self_test() -> ic_core::Result<()> {
        selftest::run().map_err(|_| ic_core::err!(SelfTestFailed, "ic-ratchet-pqxdh-triple"))
    }
}
