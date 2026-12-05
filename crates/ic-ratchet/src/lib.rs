//! End-to-end encryption for one-to-one messaging: PQXDH session setup and
//! the Triple Ratchet, built from Signal's published, public-domain
//! specifications. **Not wire-compatible with Signal**, and not Signal's
//! protocol: identities are separate signing and agreement keys (no XEdDSA),
//! every protocol string is IronCrypto's own, and the deviations below are
//! deliberate.
//!
//! **Not yet externally reviewed.** No external review of this crate has
//! taken place. IronChat will not carry real messages over it until one has,
//! and the same is advised for any other use.
//!
//! Two suites ([`Suite`]): **CNSA 2.0** ([`Suite::Cnsa2`], the default for new
//! identities, stores and sessions) runs PQXDH and the ratchets on ML-KEM-1024
//! with ECDH P-384, ECDSA P-384, SHA-512 and AES-256-GCM, following the
//! recommendations of NSA's CNSA 2.0 (CSA PP-26-4956); **X25519**
//! ([`Suite::X25519`], the post-quantum fallback) on ML-KEM-1024 with X25519,
//! Ed25519, SHA-256 and ChaCha20-Poly1305. Both are hybrids; there is no
//! classical-only suite. [`SuitePolicy::Cnsa2Exclusive`] refuses the fallback
//! with the typed [`SUITE_REFUSED`]; [`Session::suite_report`] says which
//! suite a session reached. See [`suite`].
//!
//! A person who must reach contacts of both suites holds one identity per
//! suite and publishes them as an [`IdentitySet`], which every member signs.
//! Each conversation uses the strongest suite both sets share
//! ([`IdentitySet::strongest_common`], [`select_bundle_for_set`]), and the
//! safety number to show is [`safety_number_set`], over both whole sets. The
//! app enforces one rule from its own contact records: **a contact once seen
//! with a CNSA 2.0 member is never accepted on the X25519 suite** (record
//! [`IdentitySet::has`]`(Suite::Cnsa2)`, check [`Session::suite`] and
//! [`PendingAccept::suite`]). See [`set`].
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_ratchet::{DeviceId, PrekeyStore, Session, SoftwareIdentity, StateKey, Suite};
//! let mut rng = ic_drbg::Rng::from_os()?;
//! let key = StateKey::generate(&mut rng)?;
//! // New identities are of the CNSA 2.0 suite.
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
//! assert_eq!(a.suite(), Suite::Cnsa2);
//! let envelope = a.encrypt(b"hello", &mut rng)?
//!     .commit(&key, |blob| -> Result<(), ()> { /* store `blob` durably */ Ok(()) })
//!     .expect("stored");
//!
//! // Bob accepts; the session and the prekey store are stored together.
//! let (mut b, text) = Session::accept(&bob, &mut store, &envelope, &mut rng)?
//!     .commit(&key, |_session, _prekeys| -> Result<(), ()> { Ok(()) })
//!     .expect("stored");
//! assert_eq!(&*text, b"hello");
//! assert!(!b.suite_report().fallback);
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
//! but HMAC (HMAC-SHA-256 for the X25519 suite, HMAC-SHA-512 for the CNSA
//! suite), independently of the code it checks.
//!
//! # Deviations from the specifications (both suites)
//!
//! 1. Separate signing and agreement identity keys (Ed25519 and X25519, or
//!    ECDSA P-384 and ECDH P-384), bound by a signature over the agreement
//!    key, instead of XEdDSA.
//! 2. New protocol strings throughout ([`kdf`]), distinct per suite.
//! 3. One-time curve prekeys are signed too; every prekey signature covers a
//!    label, the device id and the key id.
//! 4. PQXDH's `KDF` info is the protocol string followed by a hash (the
//!    suite's) of the whole transcript (both identities, both devices, every
//!    prekey, the KEM ciphertext and the ephemeral key).
//! 5. `KDF_RK_HE`'s info carries both ratchet public keys.
//! 6. ENCRYPT and HENCRYPT are the suite's AEAD under a key and nonce derived
//!    from the message (or header) key and a 16-byte random salt, so a state
//!    restored from a backup cannot repeat a `(key, nonce)` pair.
//! 7. Header encryption (Double Ratchet section 4) is always on.
//! 8. AD carries both keys of both identities and both device ids.
//! 9. Initial messages are replay-filtered by the recipient's prekey store.
//!
//! # The CNSA 2.0 suite's parameters, and why the arguments carry over
//!
//! Each line: what the specification says, what the CNSA suite uses, and why
//! the security argument still applies. The PQXDH argument cited is section
//! 4's: CryptoVerif proves secrecy and authentication "under the GapDH
//! assumption for the X25519 curve, the UF-CMA assumption on XEdDSA (assuming
//! no key reuse between XEdDSA and X25519), the hash function modeled as a
//! random oracle, and the IND-CPA+INT-CTXT assumptions for the AEAD", and
//! forward secrecy assuming IND-CCA for the KEM and the hash as a PRF.
//!
//! - **C1. PQXDH `curve`.** Spec (2.1): "curve25519 or curve448". Here:
//!   P-384, keys SEC1 uncompressed (97 bytes), shared secret the 48-byte
//!   x-coordinate. GapDH is the assumption the proof needs of the group; it
//!   is the standard assumption for P-384, a prime-order group (cofactor 1)
//!   at about 192-bit classical strength. X25519's contributory check (no
//!   all-zero output) becomes SP 800-56A's full public-key validation of
//!   every peer key, which `ic_ec::EcdhP384` performs; with cofactor 1 there
//!   is no small subgroup to confine a key to. A provider-held identity key
//!   only ever sees a peer key that a software agreement has validated
//!   first ([`agreement::KeyAgreement`]).
//! - **C2. PQXDH `F`.** Spec (2.2): 32 or 57 0xFF bytes, which "ensures that
//!   the first bits of the HKDF input key material are never a valid encoding
//!   of a scalar or elliptic curve point". Here: 48 0xFF bytes. As an integer
//!   that is `2^384 - 1`, above P-384's `p` and `n`, so it is never a field
//!   element (an x-coordinate, the form DH1 takes), never a scalar, and never
//!   a SEC1 point (which starts 0x02, 0x03 or 0x04). The property holds.
//! - **C3. Signatures.** Spec: XEdDSA with the identity's agreement key.
//!   Here: ECDSA P-384 with SHA-384 (FIPS 186-5, deterministic per RFC 6979)
//!   with a separate key. The proof assumes UF-CMA of the signature and no
//!   key reuse with the DH key; ECDSA P-384 is UF-CMA under the usual
//!   assumptions, and separate keys satisfy "no key reuse" by construction.
//!   ECDSA is malleable (`s` and `n - s`); signatures are made and accepted
//!   only in low-`s` form, and no signature enters the transcript or `AD`,
//!   so malleability could not move a key anyway. Deterministic signing
//!   removes section 4.11's weak-randomness risk for signatures.
//! - **C4. `hash`.** Spec (2.1): "A 256 or 512-bit hash function (e.g.
//!   SHA-256 or SHA-512)"; Double Ratchet 7.2: SHA-256 or SHA-512. Here:
//!   SHA-512, within both specifications. SHA-384 is CNSA 2.0's preferred
//!   hash but is neither 256- nor 512-bit, so it would leave PQXDH's
//!   parameter space; SHA-512 is CNSA 2.0's listed alternative. PQXDH's zero
//!   salt is 64 bytes; `KDF_SCKA_*`'s printed "zero-filled 32 bytes" salt is
//!   kept, and for HMAC-SHA-512 it is the same key as 64 zero bytes (HMAC
//!   pads short keys with zeros).
//! - **C5. `KDF_CK` output.** Spec (3.1, 7.2): HMAC with constants 0x01 and
//!   0x02, 32-byte keys. Here: HMAC-SHA-512's output cut to its first 32
//!   bytes. A truncated PRF output is still a PRF output.
//! - **C6. Splitting `SK`.** For the X25519 suite, HKDF-Expand with `SK` as
//!   the PRK. RFC 5869 wants a PRK of the hash's length, and `SK` is 32 bytes
//!   (PQXDH's `KDF` output), so for SHA-512 it is full HKDF (zero salt, `SK`
//!   as input). `SK` is uniform, so Extract's output is pseudorandom under
//!   HMAC's PRF properties, the assumption HKDF's analysis makes.
//! - **C7. Braid `MAC`.** Spec (2.4): "HMAC-SHA256 is recommended", with
//!   `MAC_SIZE` its output size. Here: HMAC-SHA-512, `MAC_SIZE` 64. A
//!   stronger instance of the recommended construction; tags are compared in
//!   constant time.
//! - **C8. `aead`.** Spec (4.7): `aead` must give post-quantum IND-CPA and
//!   INT-CTXT, and "using an appropriate AEAD mode of AES256 will suffice".
//!   Here: AES-256-GCM, each key and nonce derived together and used once
//!   (deviation 6), which is the condition GCM's IND-CPA and INT-CTXT bounds
//!   need.
//! - **C9. `pqkem`.** ML-KEM-1024 in both suites. Section 4.12's
//!   re-encapsulation concern does not arise: ML-KEM binds the public key
//!   into the shared secret, as the section says of Kyber. The Braid's `hek`
//!   stays SHA3-256 because it is FIPS 203's own `H`, part of ML-KEM.
//! - **C10. DH ratchet.** Double Ratchet 7.2 recommends Curve25519 or
//!   Curve448 for `GENERATE_DH`. Here: P-384, every received ratchet key
//!   validated before the state changes; the ratchet's argument rests on the
//!   DH output being pseudorandom, which C1 covers.
//! - **C11. Sealed sender and provisioning** are IronCrypto's own
//!   constructions, not Signal's; the CNSA suite uses MLKEM1024-P384 (never
//!   ML-KEM-1024 alone), HKDF-SHA-512 and AES-256-GCM. MLKEM1024-P384's
//!   combiner is SHA3-256, which CNSA 2.0's Table I does not list for general
//!   use; see [`sealed`] (owner decision D4).
//!
//! Not carried over, and stated rather than argued: the published proofs
//! were done for X25519 and XEdDSA. Nobody has re-run CryptoVerif or ProVerif
//! with P-384 and ECDSA. The argument above is that each assumption the
//! proofs make is one the substitutes meet; that needs external review, like
//! the rest of this crate, which has not had one yet. Authentication stays classical in
//! both suites (PQXDH 4.8: not designed for active quantum adversaries), and
//! CNSA 2.0 names ML-DSA-87 for signatures where this suite uses ECDSA P-384
//! (owner decision D3, "ECDSA P-384 for now").
//!
//! # Gaps and inconsistencies in the specifications, and how each is closed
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
//! Session keys rest on ML-KEM-1024 and the suite's curve (P-384 or X25519)
//! together; every message key on both the elliptic-curve ratchet and the
//! ML-KEM Braid, so a future quantum computer recording traffic today learns
//! nothing unless it also breaks ML-KEM. Authentication is the suite's
//! signature and curve (ECDSA P-384 and ECDH P-384, or Ed25519 and X25519):
//! an active quantum adversary could impersonate. Forward secrecy comes from
//! erasing chain and message keys as they are used; post-compromise security
//! from the next DH round trip (classically) and the next Braid epoch
//! (post-quantum).
//!
//! # Not FIPS-approved
//!
//! X25519, X-Wing and the ratchet's key schedule are not approved functions,
//! so under `ic_approved_only` this crate is empty, like `ic-hpke`. The CNSA
//! suite's primitives are FIPS algorithms, but the protocol built from them
//! is not an approved scheme, and IronCrypto is not CMVP validated.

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
pub mod set;
mod spqr;
pub mod suite;
#[cfg(test)]
mod transcription;
mod wire;

pub use agreement::{AgreementAlgorithm, KeyAgreement};
pub use fingerprint::{
    safety_number, safety_number_set, SafetyNumber, RENDERED_LEN, SCANNABLE_LEN,
};
pub use identity::{Identity, IdentityPublic, SoftwareIdentity, MAX_SIGNATURE_LABEL};
pub use prekey::{
    DeviceId, EcPrekeyPublic, KemPrekeyKind, KemPrekeyPublic, MailboxPublic, PrekeyBundle,
    PrekeyPublication, PrekeyStore, MAX_DEVICES_PER_IDENTITY, SEEN_INITIAL_CAPACITY,
};
pub use session::{
    classify, CommitError, EnvelopeKind, Pending, PendingAccept, Plaintext, Session, StateKey,
    PADDING_BLOCK,
};
pub use set::{
    select_bundle_for_set, IdentitySet, SET_BAD_SIGNATURE, SET_BUNDLE_MISMATCH,
    SET_DUPLICATE_SUITE, SET_MALFORMED, SET_NOT_CANONICAL, SET_TRAILING_BYTES,
};
pub use suite::{
    select_bundle, Suite, SuiteError, SuiteErrorKind, SuitePolicy, SuiteReport, SUITE_MISMATCH,
    SUITE_REFUSED,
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

/// The session protocol as an algorithm, for the ontology and the
/// conditional self-test of the X25519 suite; [`suite::Cnsa2`] is the CNSA
/// 2.0 suite's.
impl ic_core::traits::Algorithm for Session {
    const ID: &'static str = "ic-ratchet-pqxdh-triple";
    const NAME: &'static str = "ic-ratchet: PQXDH (ML-KEM-1024) and the Triple Ratchet";
}

mod selftest;

impl ic_core::traits::SelfTest for Session {
    /// The X25519 suite's self-test. No published vectors exist for these
    /// protocols, so this runs no asserted constants. It checks two
    /// key-derivation steps against an independent RFC 5869 transcription,
    /// then runs a whole session between two identities from a deterministic
    /// random source: the first message, the reply, and refusal of a tampered
    /// and of a replayed message. [`suite::Cnsa2`]'s self-test does the same
    /// for the CNSA 2.0 suite.
    fn self_test() -> ic_core::Result<()> {
        selftest::run(Suite::X25519)
            .map_err(|_| ic_core::err!(SelfTestFailed, "ic-ratchet-pqxdh-triple"))
    }
}
