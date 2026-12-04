# ic-ratchet: design

Status: milestone 1 as built, 2026-12-03 (crate `ic-ratchet`, branch
`ic-ratchet`), with the CNSA 2.0 suite added the same day (branch
`ratchet-cnsa`; section 0a). Written by the IronCrypto session for the IronChat messenger
session and the owner. Every protocol identifier in
this document is IronCrypto's own; nothing here is Signal's protocol on the
wire, and nothing here may be called "Signal".

## 0. Public API (as implemented in milestone 1)

Types are in `ic_ratchet` unless a path says otherwise. Everything that holds a
secret zeroizes on drop and has no `Debug` that prints it. Nothing panics on
caller input; every fallible call returns `ic_core::Result`. `rng` below is
`&mut dyn ic_core::traits::RandomSource` (in an app, `ic_drbg::Rng::from_os()`).

```rust
// ---- identity custody ----------------------------------------------------
// Signing: ic_core::sig::Signer (IronKeys implements it already).
// Agreement: defined in ic-ratchet (IronKeys is downstream of IronCrypto), the
// same shape as ironkeys::KeyAgreement, so IronChat's adapter is one impl
// forwarding four methods.
pub mod agreement {
    #[non_exhaustive] pub enum AgreementAlgorithm { X25519, EcdhP384 }
    impl AgreementAlgorithm { pub const fn id(self) -> &'static str;
                              pub const fn shared_secret_len(self) -> usize; }
    pub trait KeyAgreement: Send + Sync {
        fn algorithm(&self) -> AgreementAlgorithm;
        fn public_key(&self) -> &[u8];               // DER SubjectPublicKeyInfo
        fn custody(&self) -> ic_core::sig::Custody;
        /// Raw shared secret into the front of `out`; refuses a low-order,
        /// off-curve or wrong-length peer key (InvalidParameter) and a short
        /// `out` (InvalidLength). ic-ratchet re-checks X25519 for an all-zero
        /// output, and validates a P-384 peer key itself before the provider
        /// sees it.
        fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize>;
    }
}
pub use agreement::{AgreementAlgorithm, KeyAgreement};

// ---- identity ------------------------------------------------------------
pub struct IdentityPublic { /* suite, signing pub, agreement pub, binding signature */ }
impl IdentityPublic {
    pub const fn encoded_len(suite: Suite) -> usize;   // 291 CNSA 2.0, 129 X25519
    pub fn from_bytes(b: &[u8]) -> Result<Self>;   // suite code first; verifies the binding
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn suite(&self) -> Suite;
    pub fn signing_key(&self) -> &[u8];            // SEC1 P-384 (97) or Ed25519 (32)
    pub fn agreement_key(&self) -> &[u8];          // SEC1 P-384 (97) or X25519 (32)
    pub fn same_keys(&self, other: &IdentityPublic) -> bool;
}
pub struct Identity<'k> { /* &dyn Signer, &dyn KeyAgreement, IdentityPublic */ }
impl<'k> Identity<'k> {
    // The agreer's algorithm picks the suite; the signer must match it
    // (ECDSA P-384 with ECDH P-384, Ed25519 with X25519).
    pub fn new(signer: &'k dyn Signer, agreer: &'k dyn KeyAgreement, rng) -> Result<Self>;
    pub fn public(&self) -> &IdentityPublic;
    pub fn suite(&self) -> Suite;
}
pub struct SoftwareIdentity { /* two key pairs of one suite */ }  // Signer + KeyAgreement
impl SoftwareIdentity {
    pub const fn secret_len(suite: Suite) -> usize;     // 97 CNSA 2.0, 65 X25519
    pub fn generate(rng) -> Result<Self>;               // CNSA 2.0
    pub fn generate_suite(suite: Suite, rng) -> Result<Self>;
    pub fn from_secret(bytes: &[u8]) -> Result<Self>;   // suite code first
    pub fn export_secret(&self) -> SecretBytes;         // provisioning only
    pub fn suite(&self) -> Suite;
    pub fn identity(&self, rng) -> Result<Identity<'_>>;
}
pub struct DeviceId(u32);                          // nonzero; new(u32) -> Result, get()
pub const MAX_DEVICES_PER_IDENTITY: usize = 6;

// ---- prekeys (the recipient device) -------------------------------------
pub struct PrekeyStore { /* private */ }
impl PrekeyStore {
    pub fn new(device: DeviceId) -> Self;               // CNSA 2.0
    pub fn with_suite(suite: Suite, device: DeviceId) -> Self;
    pub fn suite(&self) -> Suite;
    pub fn device(&self) -> DeviceId;
    // Generation changes the store in place: store it (to_blob) before uploading.
    pub fn generate_signed_prekey(&mut self, id: &Identity, rng) -> Result<u32>;
    pub fn generate_one_time_prekeys(&mut self, id: &Identity, count: usize, rng) -> Result<()>;
    pub fn generate_kem_prekeys(&mut self, id: &Identity, count: usize, rng) -> Result<()>;
    pub fn generate_last_resort_kem_prekey(&mut self, id: &Identity, rng) -> Result<u32>;
    pub fn generate_mailbox_key(&mut self, id: &Identity, rng) -> Result<u32>;
    pub fn retire_signed_prekeys(&mut self, keep: usize);
    pub fn publication(&self, identity: &IdentityPublic) -> PrekeyPublication;
    pub fn bundle(&self, identity: &IdentityPublic, with_one_time: bool) -> Result<PrekeyBundle>;
    pub fn one_time_remaining(&self) -> (usize, usize);
    pub fn to_blob(&self, key: &StateKey, rng) -> Result<Vec<u8>>;
    pub fn from_blob(key: &StateKey, blob: &[u8]) -> Result<Self>;
}
pub struct PrekeyPublication { pub identity, pub device, pub signed_prekey: Option<EcPrekeyPublic>,
    pub one_time_prekeys: Vec<EcPrekeyPublic>, pub kem_one_time_prekeys: Vec<KemPrekeyPublic>,
    pub kem_last_resort_prekey: Option<KemPrekeyPublic>, pub mailbox: Option<MailboxPublic> }
pub struct PrekeyBundle { /* identity, device, SPK, optional OPK, KEM prekey */ }
impl PrekeyBundle {
    pub fn new(identity, device, signed_prekey, one_time_prekey: Option<_>, kem_prekey) -> Self;
    pub fn from_bytes(b: &[u8]) -> Result<Self>;   // fixed layout, section 7.1
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn identity(&self) -> &IdentityPublic;
    pub fn suite(&self) -> Suite;                  // its identity's
    pub fn device(&self) -> DeviceId;
}

// ---- sessions ------------------------------------------------------------
pub struct StateKey(..);                           // new(&[u8; 32]) or generate(rng)
pub struct Session { /* private; not Clone */ }
impl Session {
    pub fn initiate(local: &Identity, local_device: DeviceId, bundle: &PrekeyBundle, rng)
        -> Result<Session>;                        // verifies everything first
    pub fn accept<'s>(local: &Identity, store: &'s mut PrekeyStore, envelope: &[u8], rng)
        -> Result<PendingAccept<'s>>;
    // The two above use SuitePolicy::CnsaFirst; these take the policy.
    pub fn initiate_with_policy(policy: SuitePolicy, local, local_device, bundle, rng)
        -> Result<Session>;
    pub fn accept_with_policy<'s>(policy: SuitePolicy, local, store, envelope, rng)
        -> Result<PendingAccept<'s>>;
    pub fn suite(&self) -> Suite;
    pub fn suite_report(&self) -> SuiteReport;
    pub fn encrypt<'s>(&'s mut self, plaintext: &[u8], rng) -> Result<Pending<'s, Vec<u8>>>;
    pub fn decrypt<'s>(&'s mut self, envelope: &[u8], rng) -> Result<Pending<'s, Plaintext>>;
    pub fn remote_identity(&self) -> &IdentityPublic;   pub fn remote_device(&self) -> DeviceId;
    pub fn local_identity(&self) -> &IdentityPublic;    pub fn local_device(&self) -> DeviceId;
    pub fn is_initiator(&self) -> bool;  pub fn awaiting_reply(&self) -> bool;
    pub fn base(&self) -> [u8; 32];      // the session id; see EnvelopeKind and sealed sender
    pub fn generation(&self) -> u64;     // +1 per committed change
    pub fn post_quantum_epoch(&self) -> u64;  pub fn ratchet_steps(&self) -> u32;
    pub fn skipped_keys(&self) -> (usize, usize);
    pub fn to_blob(&self, key: &StateKey, rng) -> Result<Vec<u8>>;
    pub fn from_blob(key: &StateKey, blob: &[u8]) -> Result<Session>;
    pub fn from_blob_with_policy(policy: SuitePolicy, key, blob) -> Result<Session>;
}
/// The next state and the output that must not escape before it is stored.
/// Holds `&mut Session`, so no second next state can be made meanwhile.
pub struct Pending<'s, T>;
impl<T> Pending<'_, T> {
    pub fn commit<E>(self, key: &StateKey, persist: impl FnOnce(&[u8]) -> Result<(), E>)
        -> Result<T, CommitError<E>>;      // installs the next state only if persist is Ok
}
pub struct PendingAccept<'s>;              // holds &mut PrekeyStore
impl PendingAccept<'_> {
    pub fn remote_identity(&self) -> &IdentityPublic;  pub fn remote_device(&self) -> DeviceId;
    pub fn suite(&self) -> Suite;                      pub fn suite_report(&self) -> SuiteReport;
    pub fn commit<E>(self, key: &StateKey,
                     persist: impl FnOnce(&[u8] /*session*/, &[u8] /*store*/) -> Result<(), E>)
        -> Result<(Session, Plaintext), CommitError<E>>;
}
pub enum CommitError<E> { Seal(ic_core::Error), Persist(E) }
pub struct Plaintext(..);                  // Deref<Target = [u8]>, erased on drop
pub fn classify(envelope: &[u8]) -> Result<EnvelopeKind>;
pub enum EnvelopeKind { Initial { suite: Suite, sender: IdentityPublic, sender_device: DeviceId,
                                  recipient_device: DeviceId, base: [u8; 32] },
                        Ratchet { suite: Suite } }      // EnvelopeKind::suite()

// ---- sealed sender -------------------------------------------------------
pub struct MailboxPublic { pub suite, pub device, pub id: u32, pub public: Vec<u8>,
                          pub signature: Vec<u8> }
pub mod sealed {
    /// Seals for the session's remote device; checks the mailbox key's device
    /// and its signature by the session's remote identity first.
    pub fn seal(to: &MailboxPublic, session: &Session, certificate: &[u8],
                envelope: &[u8], rng) -> Result<Vec<u8>>;
    pub fn open(store: &PrekeyStore, recipient: &IdentityPublic, sealed: &[u8])
        -> Result<SealedContent>;
    pub struct SealedContent { pub sender: IdentityPublic, pub sender_device: DeviceId,
                               pub session_id: [u8; 32], pub certificate: Vec<u8>,
                               pub envelope: Vec<u8> }
    impl SealedContent { pub fn check(&self, session: &Session) -> Result<()>; }
}

// ---- device provisioning -------------------------------------------------
pub mod provision {
    pub const QR_LEN: usize = 65;                 // version 2: SHA-384 key hash
    pub fn offer(rng) -> Result<(ProvisioningSecret, ProvisioningOffer)>;   // new device
    impl ProvisioningOffer { pub fn qr(&self) -> [u8; 65]; pub fn key_bytes(&self) -> &[u8];
                             pub fn channel(&self) -> &[u8; 16]; }
    pub fn provision(qr: &[u8], offered_key: &[u8], payload: &ProvisioningPayload, rng)
        -> Result<(Vec<u8>, ConfirmationCode)>;                              // existing device
    impl ProvisioningSecret {
        pub fn open(self, message: &[u8]) -> Result<(ProvisioningPayload, ConfirmationCode)>;
    }
    pub struct ProvisioningPayload { pub identity_secret: SecretBytes, pub device: DeviceId,
                                     pub app_data: SecretBytes }
    impl ConfirmationCode { pub fn digits(&self) -> &[u8; 8]; pub fn matches(&self, o: &[u8]) -> bool; }
}

// ---- safety numbers (section 9) ------------------------------------------
pub fn safety_number(a: &IdentityPublic, a_account: &[u8],
                     b: &IdentityPublic, b_account: &[u8]) -> SafetyNumber;
impl SafetyNumber {
    pub fn digits(&self) -> &[u8; 60];             // ASCII digits
    pub fn rendered(&self) -> [u8; 71];            // "12345 67890 ..." 12 groups of 5
    pub fn matches(&self, typed: &[u8]) -> bool;   // ignores non-digits; constant time
    pub fn scannable(&self) -> &[u8; 65];
    pub fn matches_scanned(&self, scanned: &[u8]) -> bool;
}
```

## 0a. Suites: CNSA 2.0 first, the X25519 suite as the post-quantum fallback

The owner's direction is that IronChat follow the NSA/CISA guidance (CNSA 2.0,
CSA PP-26-4956). ic-ratchet therefore has two suites, both post-quantum
hybrids; nothing classical-only exists in either.

| | `Suite::Cnsa2` (default) | `Suite::X25519` (fallback) |
|---|---|---|
| id | `cnsa2-p384-mlkem1024` | `pq-x25519-mlkem1024` |
| code byte | `0x02` | `0x01` |
| PQXDH and DH ratchet curve | ECDH P-384 (SEC1 uncompressed, 97 bytes) | X25519 |
| identity and prekey signatures | ECDSA P-384 with SHA-384, low-s, 96 bytes `r ‖ s` | Ed25519 |
| PQXDH KEM, Braid KEM | ML-KEM-1024 | ML-KEM-1024 |
| hash, HKDF, HMAC | SHA-512 | SHA-256 |
| ENCRYPT, HENCRYPT, blobs | AES-256-GCM | ChaCha20-Poly1305 |
| sealed sender | MLKEM1024-P384 | X-Wing |

Provisioning (section 8.3) uses MLKEM1024-P384, SHA-384, HKDF-SHA-512 and
AES-256-GCM for either suite: the channel carries an identity secret before
any suite has been negotiated.

```rust
pub mod suite {
    #[derive(Default)] pub enum Suite { #[default] Cnsa2, X25519 }
    impl Suite {
        pub const DEFAULT: Suite;                       // Cnsa2
        pub const PREFERENCE: [Suite; 2];              // [Cnsa2, X25519]
        pub const fn id(self) -> &'static str;          pub const fn code(self) -> u8;
        pub fn from_code(c: u8) -> Result<Suite>;       pub fn from_id(id: &str) -> Option<Suite>;
        pub const fn is_cnsa2(self) -> bool;            pub const fn is_hybrid(self) -> bool;  // always true
        pub const fn description(self) -> &'static str;
        pub const fn signature_algorithm(self) -> SignatureAlgorithm;
        pub const fn agreement_algorithm(self) -> AgreementAlgorithm;
    }
    #[derive(Default)] pub enum SuitePolicy { #[default] CnsaFirst, Cnsa2Exclusive }
    impl SuitePolicy { pub const fn id(self) -> &'static str;
                       pub const fn permits(self, s: Suite) -> bool;
                       pub fn admit(self, s: Suite) -> core::result::Result<(), SuiteError>; }
    pub const SUITE_REFUSED: ic_core::Error;   // the policy refuses the peer's suite
    pub const SUITE_MISMATCH: ic_core::Error;  // two parts of different suites
    pub enum SuiteError { Refused { policy, suite }, Mismatch { expected, found } }
    impl SuiteError { pub fn kind_of(e: &ic_core::Error) -> Option<SuiteErrorKind>; }
    pub struct SuiteReport { pub suite, pub cnsa2: bool, pub fallback: bool,
                             pub reason: Option<&'static str>,
                             pub recommendation: Option<&'static str> }
    impl SuiteReport { pub const fn for_suite(s: Suite) -> Self; pub fn to_json(&self) -> String; }
    pub fn select_bundle<'b>(policy: SuitePolicy, local: &[Suite], offered: &'b [PrekeyBundle])
        -> Result<(&'b PrekeyBundle, SuiteReport)>;
    pub struct Cnsa2;                          // Algorithm + SelfTest (the suite's CAST)
}
```

Selection and binding:

- New identities and prekey stores are CNSA 2.0 (`generate`, `PrekeyStore::new`).
  The X25519 suite is chosen explicitly (`generate_suite(Suite::X25519, ..)`,
  `PrekeyStore::with_suite`), for a peer that has no P-384 identity yet.
- A peer that publishes both identities is reached on CNSA 2.0:
  `select_bundle` takes the most preferred suite both sides hold that the
  policy admits.
- The suite is bound everywhere: its code byte begins every identity, mailbox
  key, envelope (after the `0xC1` magic), sealed envelope and state blob (in
  the authenticated header); every protocol string differs between the suites
  (section 3); the PQXDH transcript and the AD carry the suite's type bytes.
  Parts of different suites (an identity, a store, a bundle, an envelope) are
  refused with `SUITE_MISMATCH`, before any key is used.
- `SuitePolicy::Cnsa2Exclusive` refuses the X25519 suite with
  `SUITE_REFUSED` in `initiate_with_policy`, `accept_with_policy`,
  `from_blob_with_policy` and `select_bundle`. Both errors are
  `ic_core::Error` constants (compare with `==`), and
  `SuiteError::kind_of` turns them into a typed value.
- `Session::suite_report().to_json()` is the machine-readable answer, for
  example
  `{"suite":"cnsa2-p384-mlkem1024","description":"…","cnsa2":true,"fallback":false}`.
  For the fallback it adds `"reason"` ("CNSA 2.0 was not reached because the
  peer did not offer it: …") and `"recommendation"` ("the peer can enable the
  CNSA 2.0 suite cnsa2-p384-mlkem1024 by publishing a P-384 identity, …"), the
  D6 form: say that it fell back, why, and what would reach CNSA 2.0. The app
  should show it.
- Safety numbers bind the suite (section 9): a CNSA 2.0 identity and an
  X25519 identity never share a safety number, even over equal key bytes.

### 0b. Identity sets: one identity per suite, bound together

IronChat's default policy (`cnsa_first`) has to reach contacts that have only
the fallback suite, so each user holds one identity per suite and publishes
them as an `IdentitySet`. Binding the members together, choosing the suite and
the safety number over both are cryptographic, so they are in ic-ratchet.

```rust
pub mod set {
    pub const MAX_MEMBERS: usize = 2;
    pub struct IdentitySet { /* members sorted by suite code, one signature each */ }
    impl IdentitySet {
        pub fn sign(identities: &[&Identity<'_>], rng) -> Result<IdentitySet>;  // 1 or 2, suites unique
        pub fn parse(bytes: &[u8]) -> Result<IdentitySet>;  // canonical, every signature verified
        pub fn to_bytes(&self) -> Vec<u8>;
        pub fn members(&self) -> &[IdentityPublic];
        pub fn get(&self, suite: Suite) -> Option<&IdentityPublic>;
        pub fn has(&self, suite: Suite) -> bool;
        pub fn suites(&self) -> impl Iterator<Item = Suite> + '_;
        pub fn strongest_common(&self, other: &IdentitySet, policy: SuitePolicy) -> Result<Suite>;
    }
    pub fn select_bundle_for_set<'b>(policy: SuitePolicy, local: &IdentitySet, peer: &IdentitySet,
                                     offered: &'b [PrekeyBundle])
        -> Result<(&'b PrekeyBundle, SuiteReport)>;
    // Typed refusals (ic_core::Error constants, compare with ==):
    pub const SET_MALFORMED: Error;        // version, count, unknown suite, truncated member
    pub const SET_DUPLICATE_SUITE: Error;  // two members of one suite
    pub const SET_NOT_CANONICAL: Error;    // members not sorted by suite code
    pub const SET_TRAILING_BYTES: Error;   // bytes after the last signature
    pub const SET_BAD_SIGNATURE: Error;    // a member's set signature missing or invalid
    pub const SET_BUNDLE_MISMATCH: Error;  // no bundle of the chosen suite from the set's member
}
pub fn safety_number_set(a: &IdentitySet, a_account: &[u8],
                         b: &IdentitySet, b_account: &[u8]) -> SafetyNumber;   // version 3
```

Encoding:

```
body   = u8 version (1) ‖ u8 count (1 | 2) ‖ member_1 ‖ … ‖ member_count
member = IdentityPublic::to_bytes()   (its suite code, then keys and binding)
set    = body ‖ sig_1 ‖ … ‖ sig_count (each its member's suite's wire form, 96 | 64)
sig_i  = Sign_i("IronCrypto-ic-ratchet-v1 identity-set v1" ‖ u8 len(id(S_i)) ‖ id(S_i) ‖ body)
```

Members are sorted by suite code (X25519, 0x01, before CNSA 2.0, 0x02), each
suite at most once; nothing may follow the last signature. Every member's
signing key signs the whole body under its own suite's scheme (ECDSA P-384
with SHA-384, low-s, or Ed25519) and a label naming its suite, and `parse`
requires every signature. So a member cannot be stripped (the other's
signature covers a body with a count of two), swapped for another identity of
its suite (that identity's owner did not sign the rest), or added (the
existing member did not sign the new body), and nobody can list another
person's identity as their own member.

`strongest_common` takes the most preferred suite both sets have that the
policy admits; under `Cnsa2Exclusive` a set (either) without a CNSA 2.0
member gives `SUITE_REFUSED`, and sets sharing no suite give
`SUITE_MISMATCH`. `select_bundle_for_set` then requires a bundle of that suite
from the peer set's member for it, with every prekey signature valid, and
never falls back to a weaker bundle: a server that withholds the CNSA 2.0
bundle gets `SET_BUNDLE_MISMATCH`, not an X25519 session.

**The downgrade rule, enforced by the app.** A contact once seen with a CNSA
2.0 member is never accepted on the X25519 suite: not from an X25519-only set,
an X25519 bundle, or an X25519 initial message. The record of who was seen
with what is IronChat's contact store, so ic-ratchet cannot enforce this
alone. It exposes what the app needs: `IdentitySet::has(Suite::Cnsa2)` to
record when a contact's set is verified, `Session::suite` and
`PendingAccept::suite` to check each session against the record before
committing, and `SuitePolicy::Cnsa2Exclusive` to refuse the fallback outright
for that contact. A set that loses its CNSA member also changes the set safety
number.

The deviations the CNSA 2.0 suite adds to Signal's specifications, and the
argument that each of PQXDH's security assumptions still holds, are in the
crate documentation (`crates/ic-ratchet/src/lib.rs`, items C1 to C11) and
summarized in section 2 below. The published proofs (CryptoVerif, ProVerif)
cover X25519 and XEdDSA; nobody has re-run them for P-384 and ECDSA, so the
substitution rests on that argument and needs external review.

### Mapping onto IronChat's seam (`ironchat-crypto`)

- `IdentityKeys` (public, sign, agree) becomes `Identity`, built from an
  `ic_core::sig::Signer` and an `ic_ratchet::KeyAgreement`. For IronKeys keys
  the adapter forwards `ironkeys::KeyAgreement`'s four methods.
- IronChat's `PrekeyStore` trait (signed_prekey_public, agree_signed_prekey,
  agree_one_time_prekey consuming) becomes the concrete `PrekeyStore`. The
  consuming behaviour is kept and made crash-safe: `accept` does not mutate;
  `PendingAccept::commit` hands the app the session and the store with the
  one-time keys deleted, to store in one transaction. Prekey private keys are
  device-local and short-lived, so they are not routed through IronKeys.
- `Session::encrypt(&self) -> (Envelope, Self)` and `decrypt` become
  `encrypt(&mut self) -> Pending` and `decrypt(&mut self, rng) -> Pending`.
  The next state is still computed without touching the current one; the
  difference is that the only way to the envelope or plaintext is `commit`,
  which hands the app the sealed next state first. That is the owner's
  persist-before-send rule enforced by the type system.
- `decrypt` and `accept` take an `rng`: a DH ratchet step on receipt makes a
  key pair, and blobs are sealed with a fresh salt.
- `to_blob`/`from_blob` take a `StateKey` and the blob is sealed by
  ic-ratchet as well as by the store.
- `Envelope` is `Vec<u8>`; `PrekeyBundle` has a fixed byte layout
  (section 7.1); `Rng` is `ic_core::traits::RandomSource`.
- `safety_number(a, b)` gains the two account identifiers (pass empty slices
  on both ends to cover the keys alone). Rendering is section 9.
- Receive without trial decryption: with sealed sender, `open` returns the
  session id (`Session::base`) and the claimed sender; one lookup, then
  `SealedContent::check`, then `decrypt`. Without sealed sender, an initial
  message's `classify` gives the same id; ratchet envelopes carry none in the
  clear (header encryption), so the transport must say which session.

## 1. Sources, versions, licences

All fetched from signal.org on 2026-12-03 and read as specifications. No
libsignal code was read for or copied into this crate.

| Document | Version | Licence |
|---|---|---|
| The PQXDH Key Agreement Protocol, Ehren Kret and Rolfe Schmidt | Revision 3, 2023-05-24, last updated 2024-01-23 | "This document is hereby placed in the public domain." (section 5, IPR) |
| The Double Ratchet Algorithm, Trevor Perrin (ed.), Moxie Marlinspike, Rolfe Schmidt | Revision 4, 2025-11-04. Contains the Sparse Post-Quantum Ratchet (section 5) and the Triple Ratchet (section 6) | "This document is hereby placed in the public domain." (section 9, IPR) |
| The ML-KEM Braid Protocol, Rolfe Schmidt | Revision 1, 2025-02-21, last updated 2025-09-26 | "This document is hereby placed in the public domain." (section 4, IPR) |
| The X3DH Key Agreement Protocol, Moxie Marlinspike and Trevor Perrin | Revision 1, 2016-11-04 (background only) | "This document is hereby placed in the public domain." |
| The Sesame Algorithm, Moxie Marlinspike and Trevor Perrin | Revision 2, 2017-04-14 (background for multi-device) | "This document is hereby placed in the public domain." |

The specifications are public domain, so implementing them carries no licence
obligation; the site's footer reserves the "Signal" name and marks as Signal
Technology Foundation's, which is why nothing here uses them. libsignal is
AGPL-3.0 and Signal Messenger LLC's; it was not used.

### SPQR status, and what milestone 1 does with it

SPQR is published: Double Ratchet revision 4 (2025-11-04) specifies the Sparse
Post-Quantum Ratchet over any Sparse Continuous Key Agreement (SCKA) and the
Triple Ratchet that hybridises it with the elliptic-curve Double Ratchet, and
the ML-KEM Braid document specifies the SCKA. The owner has decided SPQR ships
in the first release, so **milestone 1 implements the Triple Ratchet with the
ML-KEM Braid**, not a design that is merely ready for it.

The specifications are complete enough to implement, with these gaps and
inconsistencies, each resolved here as stated:

1. **`KDF_SCKA_CK` recommendation is wrong as printed.** Double Ratchet section
   7.2 recommends for `KDF_SCKA_CK(ck, ctr)`: "salt: zero-filled 32 bytes, ikm:
   sk, info: SPQR_PROTOCOL_INFO followed by 'Chain Start', length: 64". That is
   `KDF_SCKA_INIT`'s text; it uses neither `ck` nor `ctr`, so every message key
   in a chain would be equal. Here: salt = 32 zero bytes, ikm = `ck`, info =
   `SPQR_PROTOCOL_INFO || "Chain Next" || u32be(ctr)`, length 64, split as
   (next chain key, message key) in the order section 5.2 returns them.
2. **`RatchetInitSCKA` is undefined.** Section 6.4 calls
   `RatchetInitSCKA(state.spqr_state, SKscka)` for both parties; section 5.4
   defines `RatchetInitAliceSCKA` and `RatchetInitBobSCKA`. Here each party calls
   its own role's function, which is the only reading under which the chains
   line up.
3. **SCKA header fields disagree.** Section 6.3 defines `SCKA_HEADER(scka_msg,
   pn)`; section 6.5 says the header carries `(msg, n)`, and section 5.5 calls
   `SCKA_HEADER(msg, n)`. Here the header carries `n`; old epochs are cleared by
   section 5.5's `ClearOldEpochs`, so no `pn` is needed.
4. **The encapsulation-key hash is written in the wrong order.** ML-KEM Braid
   section 1.2.1 and its pseudocode compute `hek = SHA3-256(ek_seed ||
   ek_vector)`. FIPS 203 encodes `ek = ByteEncode12(t) || rho`, the vector first,
   and its FO transform hashes `H(ek)`. A `hek` computed in the printed order
   would make the encapsulator's `K` differ from what `ML-KEM.Decaps` computes.
   Here `hek = SHA3-256(ek_vector || ek_seed) = H(ek)`, which is what makes the
   incremental encapsulation equal FIPS 203 `Encaps` byte for byte (tested).
5. **`receiving_epoch` under reordering.** The Braid pseudocode returns the
   receiver's own `state.epoch - 1` as `receiving_epoch`. Every sender state
   sends `msg.epoch = state.epoch` with `sending_epoch = state.epoch - 1`, so
   the value the epoch-agreement property requires is `msg.epoch - 1`; the
   receiver's own epoch differs from it when a message from an earlier epoch
   arrives late, and the ratchet would then look in the wrong chain. Here
   `receiving_epoch = msg.epoch - 1`, refused if it names an epoch the receiver
   has not reached or has already cleared.
6. **The erasure code is a parameter.** The Braid recommends Reed-Solomon over
   GF(2^16) without fixing an encoding. Here: a systematic Reed-Solomon code over
   GF(2^16) (polynomial `x^16 + x^12 + x^3 + x + 1`), 64-byte chunks, codeword
   `i` the evaluation at `x = i` of the degree-`< k` interpolant of the data
   chunks, defined in section 6.4 below.
7. **No test vectors.** None of the five documents publishes test vectors
   (checked: none has a vectors section or appendix, and none links one). See
   section 9.
8. **Comparisons in the Braid authenticator use `!=`.** Here `ic_core::ct::verify`.
9. **SPQR receives the key one past the message.** Section 5.5's sender
   increments `N` before deriving, so message `n` carries the key derived at
   counter `n`. Section 5.6's receiver calls `SkipMessageKeys(until = n)` and
   then increments and derives, which yields the key for `n + 1`. Here the
   receiver skips to `n - 1`, then derives key `n`; message numbers start at 1,
   and `n = 0` is refused.
10. **One Braid transition is ambiguous.** Transition 8 (state `Ct1Sampled`)
    is printed after the `EkCt1Ack` branch without saying whether it is that
    branch's alternative; read as its inner `else`, which is the only reading
    under which both parties reach the same epoch in the tests.

## 2. Deviations from the specifications

ic-ratchet is not wire-compatible with Signal's deployment and must not be
presented as such. The deviations:

1. **Separate identity keys, no XEdDSA.** PQXDH section 2.1 requires a curve
   "for which XEdDSA is specified" and section 2.2 signs prekeys with XEdDSA
   under the X25519 identity key. Here an identity is two keys: an Ed25519 key
   (RFC 8032) that signs, and an X25519 key that does Diffie-Hellman. An
   Ed25519 *binding signature* over the X25519 key makes them one verifiable
   unit (section 4.1). CryptoVerif's PQXDH proof already assumes "no key reuse
   between XEdDSA and X25519" (PQXDH section 4); separate keys meet that
   assumption by construction rather than by assumption.
2. **Every protocol string is new** (section 3), so no key derived here can
   collide with one derived by Signal's protocol from the same inputs.
3. **All prekeys are signed**, including one-time curve prekeys, which PQXDH
   leaves unsigned. Signatures cover a label, the device id, the key id, and,
   for KEM prekeys, whether the key is one-time or last-resort. This closes the
   "weak forward secrecy" substitution of section 4.5 for one-time keys too.
4. **The transcript is bound into the KDF.** PQXDH's `KDF` info is a constant.
   Here it is that constant followed by a hash of the whole handshake
   transcript: both identities (both keys each), both device ids, the signed
   prekey, the one-time prekey or its absence, the KEM prekey and its kind, the
   KEM ciphertext, and Alice's ephemeral key. ML-KEM already binds its key into
   the shared secret (section 4.12); the transcript binds it again.
5. **The DH ratchet's KDF binds the ratchet public keys.** `KDF_RK`'s info is a
   constant in section 7.2. Here it is a constant followed by the initiator-side
   and responder-side ratchet public keys, in role order, as this library's
   standing rule for raw X25519 outputs requires.
6. **ENCRYPT uses a per-message salt.** Section 7.2 recommends an AEAD with
   some misuse resistance "in case a key is mistakenly used multiple times".
   Here ENCRYPT is ChaCha20-Poly1305 under a key and nonce derived by HKDF from
   the message key and a 16-byte random salt carried in the encrypted header.
   The salt is what keeps a restored-from-backup state (which re-derives the
   same message keys) from encrypting two plaintexts under one key and nonce.
7. **Header encryption is always on** (section 4 of the Double Ratchet), with
   HENCRYPT as ChaCha20-Poly1305 under a key and nonce derived from the header
   key and a 16-byte random salt, which meets section 4.2's "random
   non-repeating value ... with at least 128 bits of entropy". The SPQR part of
   the header is inside the encrypted header.
8. **Identity material in AD** is both keys of both identities and both device
   ids, not `EncodeEC(IKA) || EncodeEC(IKB)` alone.
9. **Initial messages are replay-filtered** (PQXDH section 4.2's mitigation):
   the recipient's `PrekeyStore` remembers the bases of recent initial messages
   and refuses a repeat.

The CNSA 2.0 suite deviates further. The argument for each is in the crate
documentation (C1 to C11); in short:

10. **Curve P-384** (C1, C10). PQXDH section 2.1 names curve25519 or curve448.
    Its CryptoVerif model assumes gap-Diffie-Hellman in the curve's group
    (section 4), which is the standard assumption for P-384 as well; P-384 has
    cofactor 1, and every peer key gets SP 800-56A's full public-key
    validation (`ic_ec::EcdhP384`) before use, by the software path ahead of
    any provider. Keys are SEC1 uncompressed points.
11. **F is 48 bytes of 0xFF** (C2). Section 2.2 sets F to 32 bytes for
    curve25519 and 57 for curve448, "of the same length as" an encoded key's
    group element. For P-384, 48 bytes: 2^384 − 1 exceeds both p and n, so F
    is not a valid scalar or x-coordinate, and it is not a SEC1 prefix.
12. **ECDSA P-384 with SHA-384 instead of XEdDSA** (C3). The model assumes the
    signature is UF-CMA and that the signing key is not reused for DH; ECDSA
    is UF-CMA under standard assumptions, and the separate agreement key meets
    the second by construction. Signatures are deterministic (RFC 6979) and
    must be low-s; signatures are not in the transcript, so malleability would
    not reach the keys, but low-s is enforced anyway. CNSA 2.0 names ML-DSA-87
    for signatures; owner decision D3 keeps ECDSA P-384 for now, so
    authentication stays classical (as it is for the X25519 suite).
13. **SHA-512** (C4, C5, C6, C7). Within PQXDH's "256 or 512-bit hash" and the
    Double Ratchet's "SHA-256 or SHA-512". The salt is 64 zero bytes where the
    hash length sets it, 32 where the specification fixes it (KDF_SCKA). Chain
    outputs used as AES-256 or ChaCha keys are the first 32 bytes; SK's split
    uses HKDF in full; the Braid's MAC is HMAC-SHA-512, MAC_SIZE 64.
14. **AES-256-GCM** (C8), which PQXDH section 4.7 names ("an appropriate AEAD
    mode of AES256 will suffice"), under per-use derived keys and nonces.
15. **Sealed sender over MLKEM1024-P384** (C11), never ML-KEM-1024 alone. Its
    combiner is SHA3-256, which CNSA 2.0's Table I does not list for general
    use (it lists SHA3-384 and SHA3-512 only for internal hardware
    functionality); the draft defines no SHA-384 variant, so owner decision D4
    ("prefer SHA-384-based combiners where the protocol has one") cannot be
    met here. Recorded as a gap. The Braid's `hek` likewise stays SHA3-256:
    it is FIPS 203's own `H` for ML-KEM.

## 3. Parameters and protocol identifiers

| Name | CNSA 2.0 suite (default) | X25519 suite |
|---|---|---|
| curve | P-384 (ECDH); ECDSA P-384 with SHA-384 for signatures | X25519 for agreement; Ed25519 for identity signatures |
| hash | SHA-512 (HKDF-SHA-512, HMAC-SHA-512) | SHA-256 (HKDF-SHA256, HMAC-SHA256) |
| F (PQXDH) | 48 × 0xFF | 32 × 0xFF |
| pqkem (PQXDH) | ML-KEM-1024 (FIPS 203) | ML-KEM-1024 |
| SCKA KEM (Braid) | ML-KEM-1024 | ML-KEM-1024 |
| aead | AES-256-GCM (SP 800-38D) | ChaCha20-Poly1305 (RFC 8439) |
| MAC_SIZE (Braid) | 64 | 32 |

Common to both:

| Name | Value |
|---|---|
| MAX_SKIP | 1000 per chain |
| MAX_STORED_SKIPPED | 2000 per ratchet (EC and SPQR each) |
| SKIPPED_KEY_LIFETIME | 8 DH ratchet steps |
| chunk size | 64 bytes |
| padding | ISO/IEC 7816-4 to a multiple of 64 bytes |

Encodings: `EncodeEC(k) = 0x21 || k` for X25519, `0x22 || k` for Ed25519,
`0x24 || k` for a P-384 agreement key and `0x25 || k` for an ECDSA P-384 key
(SEC1 uncompressed), `EncodeKEM(k) = 0x23 || k` for ML-KEM-1024. The first
bytes differ, so the ranges are pairwise disjoint (PQXDH section 2.1), across
the suites too.

Protocol strings of the X25519 suite (ASCII, no terminator). The CNSA 2.0
suite's are different throughout: PQXDH `info` is
`IronCrypto-ic-ratchet-v1_P-384+ECDSA-P-384_SHA-512_ML-KEM-1024`; the three
protocol infos are `IronCrypto-ic-ratchet-v1-cnsa2_SPQR_ML-KEM-1024_SHA-512`,
`IronCrypto-ic-ratchet-v1-cnsa2_Braid_ML-KEM-1024_SHA-512` and
`IronCrypto-ic-ratchet-v1-cnsa2_TripleRatchet_SHA-512`; every other string
below has the prefix `IronCrypto-ic-ratchet-v1-cnsa2` in place of
`IronCrypto-ic-ratchet-v1` (`kdf::CNSA2_LABELS`; a unit test checks that no
label is shared). Provisioning and safety numbers have one string each, shared,
with the suite bound by other means.

| Use | String |
|---|---|
| PQXDH `info` (section 2.2 form) | `IronCrypto-ic-ratchet-v1_X25519+Ed25519_SHA-256_ML-KEM-1024` |
| SK split | `IronCrypto-ic-ratchet-v1 split` |
| `KDF_RK` (EC) | `IronCrypto-ic-ratchet-v1 DR root` |
| `SPQR_PROTOCOL_INFO` | `IronCrypto-ic-ratchet-v1_SPQR_ML-KEM-1024_SHA-256` |
| Braid `PROTOCOL_INFO` | `IronCrypto-ic-ratchet-v1_Braid_ML-KEM-1024_SHA-256` |
| `TR_PROTOCOL_INFO` | `IronCrypto-ic-ratchet-v1_TripleRatchet_SHA-256` |
| ENCRYPT | `IronCrypto-ic-ratchet-v1 message` |
| HENCRYPT | `IronCrypto-ic-ratchet-v1 header` |
| state blobs | `IronCrypto-ic-ratchet-v1 state` |
| sealed sender | `IronCrypto-ic-ratchet-v1 sealed sender` |
| provisioning | `IronCrypto-ic-ratchet-v1 provisioning` |
| safety numbers | `IronCrypto-ic-ratchet-v1 safety number` |
| signatures | `IronCrypto-ic-ratchet-v1 <what is signed>` (section 4.2) |

## 4. Keys and their lifetimes

### 4.1 Identity

An identity is `(IK_ed, IK_x)`: Ed25519 and X25519 public keys, plus
`binding = Ed25519.Sign(IK_ed, "IronCrypto-ic-ratchet-v1 identity binding" ||
IK_ed || IK_x)`. `IdentityPublic::from_bytes` refuses an identity whose binding
does not verify, so an attacker cannot pair someone's signing key with their own
agreement key. One identity per account, shared by up to six devices (owner
decision); the private keys stay in IronKeys and are reached through
`ic_core::sig::Signer` and `ic_ratchet::KeyAgreement` (section 0). They are copied to
a new device only by provisioning (section 8).

### 4.2 Per-device prekeys

| Key | Kind | Signed message | Lifetime |
|---|---|---|---|
| `SPK` | X25519, one current | `"…ec signed prekey" ‖ device ‖ id ‖ EncodeEC(SPK)` | rotate weekly to monthly; old private kept until its grace period ends, then deleted |
| `OPK` | X25519, many | `"…ec one-time prekey" ‖ device ‖ id ‖ EncodeEC(OPK)` | deleted at the first accepted use |
| `PQOPK` | ML-KEM-1024, many | `"…kem prekey" ‖ device ‖ id ‖ 0x01 ‖ EncodeKEM(PQOPK)` | deleted at the first accepted use |
| `PQSPK` | ML-KEM-1024, last resort | `"…kem prekey" ‖ device ‖ id ‖ 0x02 ‖ EncodeKEM(PQSPK)` | rotate with SPK |
| mailbox | X-Wing, one current | `"…mailbox key" ‖ device ‖ id ‖ pk` | rotate with SPK; for sealed sender |

### 4.3 Session secrets

| Secret | Lifetime |
|---|---|
| Alice's ephemeral `EK_A`, the DH outputs, `SS` | the `initiate` call |
| `SK` | split immediately into `SK_ec`, `SK_scka`, `HK_a`, `NHK_b`, then erased |
| root keys (EC and SPQR) | replaced at every DH step / SCKA epoch |
| chain keys | replaced at every message; the old one is erased in the same step |
| message keys | used for exactly one message, then erased; skipped ones stored at most `SKIPPED_KEY_LIFETIME` DH steps, at most `MAX_STORED_SKIPPED` of them |
| DH ratchet private key | until the next DH step |
| Braid `dk`, encapsulation secret | one SCKA epoch |
| header keys | two DH steps |

## 5. PQXDH flows

### 5.1 Publish (recipient device B)

B's `PrekeyStore` generates keys (section 4.2) and signs each through the
identity's `Signer`. `PrekeyStore::publication` returns everything to upload:
`IdentityPublic`, device id, `SPK`, the `OPK`s, the `PQOPK`s, `PQSPK`, the
mailbox key, each with id and signature. The server hands out one OPK and one
PQOPK per bundle and deletes them, falling back to `PQSPK` and no OPK.

### 5.2 Initiate (A, from a bundle)

`Session::initiate(identity_A, device_A, bundle)`:

1. Verify B's binding signature, then the signatures on `SPK`, `PQPK` and
   `OPK` (if present), each with its label, device and id. Any failure aborts
   before any secret is computed.
2. Refuse `ek` failing FIPS 203's modulus check (inside `ML-KEM.Encaps`).
3. `EK_A` fresh; `(CT, SS) = ML-KEM-1024.Encaps(PQPK)`.
4. `DH1 = DH(IK_A_x, SPK)` (through A's `KeyAgreement`), `DH2 = DH(EK_A, IK_B_x)`,
   `DH3 = DH(EK_A, SPK)`, `DH4 = DH(EK_A, OPK)` if present. An all-zero DH
   output is refused (X25519 does this).
5. `TH = SHA-256(transcript)`, with
   ```
   transcript = "IronCrypto-ic-ratchet-v1 transcript"
     ‖ EncodeEC(IK_A_ed) ‖ EncodeEC(IK_A_x) ‖ u32be(device_A)
     ‖ EncodeEC(IK_B_ed) ‖ EncodeEC(IK_B_x) ‖ u32be(device_B)
     ‖ u32be(spk_id) ‖ EncodeEC(SPK)
     ‖ (0x01 ‖ u32be(opk_id) ‖ EncodeEC(OPK)  |  0x00)
     ‖ u32be(kem_id) ‖ kind ‖ 0x23 ‖ u32be(len(PQPK)) ‖ PQPK
     ‖ u32be(len(CT)) ‖ CT ‖ EncodeEC(EK_A)
   ```
   Every field is fixed-length or length-prefixed.
6. `SK = HKDF-SHA256(salt = 0^32, ikm = 0xFF^32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS,
   info = PQXDH_INFO ‖ TH, L = 32)` (PQXDH section 2.2 with info extended).
7. `SK_ec ‖ SK_scka ‖ HK_a ‖ NHK_b = HKDF-Expand(SK, "…split", 128)`.
8. `AD = "IronCrypto-ic-ratchet-v1 AD" ‖ EncodeEC(IK_A_ed) ‖ EncodeEC(IK_A_x) ‖
   u32be(device_A) ‖ EncodeEC(IK_B_ed) ‖ EncodeEC(IK_B_x) ‖ u32be(device_B)`.
9. Triple Ratchet `RatchetInitAliceTR(SK_ec, SK_scka, SPK)` with header keys
   `HK_a`, `NHK_b` (Double Ratchet section 4.4).
10. Erase `EK_A`, DH outputs, `SS`, `SK`.

Every message A sends before she has decrypted one from B is an *initial
message*: the prekey header (A's identity, device ids, `EK_A`, prekey ids, KEM
kind, `CT`) followed by the ratchet message (Double Ratchet section 7.1's
recommended pattern).

### 5.3 Respond (B)

`Session::accept(identity_B, store, envelope)`:

1. Parse; verify A's binding signature; check the recipient device is B's.
2. Look up `SPK`, `OPK`, `PQPK` by id; refuse an unknown id (so a one-time
   prekey already used is refused, because it is gone).
3. Refuse an initial message whose base (`SHA-256(EK_A ‖ CT)`) the store has
   seen.
4. `SS = ML-KEM-1024.Decaps(PQPK_dk, CT)`; the DH values; `TH`; `SK`; split;
   `RatchetInitBobTR(SK_ec, SK_scka, SPK pair)`.
5. Decrypt the inner ratchet message. If it fails, nothing changes and the
   error is returned.
6. Return `PendingAccept`: the session, a store with the one-time prekeys
   deleted and the base remembered, and the plaintext, released only by
   `commit` after the app has stored both.

## 6. The Triple Ratchet

### 6.1 State

```
TripleRatchet {
  role, AD, local/remote identity and device, generation,
  initial: Option<PrekeyHeader>,        // A, until B's first message decrypts
  ec:   DHs, DHr, RK, CKs, CKr, Ns, Nr, PN, HKs, HKr, NHKs, NHKr,
        step, MKSKIPPED{(HK, n) -> (mk, step)}
  spqr: RK, epoch, direction, chains{epoch -> (send, receive)},
        MKSKIPPED{(epoch, n) -> mk}, braid: BraidState
}
```

### 6.2 Encrypt

```
ec_n, ec_mk = RatchetSendKey(ec)                     // DR 3.4
scka_msg, pq_n, pq_mk = SCKARatchetSendKey(spqr)     // DR 5.5 (may emit an epoch)
mk = KDF_HYBRID(ec_mk, pq_mk)                        // DR 6.3/7.2
salt = random(16)
header = (version, salt, DHs.pub, PN, ec_n, pq_n, scka_msg)
enc_header = HENCRYPT(HKs, header)                   // DR 4.5
body = ENCRYPT(mk, salt, pad(plaintext), CONCAT(AD, enc_header))
```

### 6.3 Decrypt

```
(header, how) = DecryptHeader: HKr -> same chain; NHKr -> DH step;
                skipped header keys -> skipped        // DR 4.6
ec_mk  = skipped key, or SkipMessageKeysHE(pn), DHRatchetHE, SkipMessageKeysHE(n), KDF_CK
pq_mk  = SCKARatchetReceiveKey(spqr, header.scka)    // DR 5.6, epoch from msg.epoch - 1
mk = KDF_HYBRID(ec_mk, pq_mk)
plaintext = unpad(DECRYPT(mk, header.salt, body, CONCAT(AD, enc_header)))
```

Any failure returns an error and the old state is untouched (the new state
exists only inside the `Result`). A message whose key has been used is gone from
every store, so a replay fails to decrypt. A message more than `MAX_SKIP` ahead
in its chain is refused before any key is derived.

### 6.4 The ML-KEM Braid and its erasure code

The Braid is transcribed state for state from the Braid document's section 2.5
(eleven states, transitions 1-13), with ML-KEM-1024's incremental interface
(`Encaps1`/`Encaps2`, added to `ic-mlkem`, tested equal to `Encaps`), the
authenticator of section 2.4 (HMAC-SHA256, `MAC_SIZE` 32), epochs as `u64`
big-endian, and the corrections in section 1. Message sizes at ML-KEM-1024 with
64-byte chunks: header+MAC 96 bytes (2 chunks), `ek_vector` 1536 (24), `ct1`
1408 (22), `ct2`+MAC 192 (3).

Erasure code: a message of length `L` is zero-padded to `k = ceil(L/64)`
chunks. Each chunk is 32 symbols of GF(2^16) (big-endian byte pairs). Column
`c` defines the polynomial `P_c` of degree `< k` with `P_c(i) = chunk_i[c]` for
`i < k`. Codeword `j` is `(u16be(j), P_0(j) … P_31(j))`; codewords `0..k` are
the data (systematic), `j >= k` are evaluated by Lagrange interpolation. The
encoder emits `j = 0, 1, 2, …` modulo 65536. The decoder keeps the first
codeword for each distinct index and reconstructs once it holds `k` of them.
Everything coded is public (KEM keys and ciphertexts, MACs), and the codewords
travel inside the authenticated, encrypted header.

## 7. Sessions, persistence and crash consistency

The contract, stated once:

1. A session's state changes only through `Pending::commit` (or
   `PendingAccept::commit`).
2. `commit` seals the next state, calls the app's `persist` closure with the
   blob, and returns the ciphertext or plaintext only if `persist` returned
   `Ok`. If `persist` fails, the output is erased and the caller keeps the old
   state; nothing has been sent or shown, so nothing is lost but the attempt.
3. The app must not report `Ok` from `persist` until the blob is durable (for
   SQLite, the transaction committed).
4. A crash after `persist` and before sending leaves a stored state one message
   ahead of what the peer has seen; the peer treats the gap as a lost message.
   A crash before `persist` leaves the old state, and the message was never
   sent. Either way no message key encrypts twice.
5. Restoring an *older* blob (from a backup) re-derives message keys already
   used. The per-message salt (section 2 item 6) means the AEAD key and nonce
   still differ, so no keystream is reused; the peer refuses the duplicated
   message numbers as replays. `Session::generation` lets the app notice a
   rollback.

Blobs (version 2): `"ICR1" ‖ u16be(2) ‖ kind ‖ suite ‖ salt(16) ‖
AEAD(body)`, with key and nonce from the suite's HKDF (`ikm = StateKey, salt,
info = "…state" ‖ kind`) and AEAD (AES-256-GCM or ChaCha20-Poly1305), and the
first eight bytes (`"ICR1" ‖ version ‖ kind ‖ suite`) as associated data. A blob from a newer
version, of the wrong kind, under another key, or altered by one bit is refused.
The body is a length-checked binary encoding owned by this crate; the version
field lets a later release read today's blobs.

### 7.1 Wire formats

All integers big-endian. `K` is the suite's curve key (97 bytes P-384 SEC1,
32 X25519), `S` its signature (96 bytes ECDSA P-384 `r ‖ s`, 64 Ed25519), `I`
its identity (291 or 129 bytes).

```
bundle   = 0x01 ‖ identity (I) ‖ u32 device
           ‖ u32 spk_id ‖ SPK (K) ‖ sig (S)
           ‖ (0x00 | 0x01 ‖ u32 opk_id ‖ OPK (K) ‖ sig (S))
           ‖ u32 kem_id ‖ kind (1 one-time, 2 last-resort) ‖ PQPK (1568) ‖ sig (S)
identity = suite code ‖ IK_sign (97 | 32) ‖ IK_agree (K) ‖ binding (S)

envelope = 0xC1 ‖ suite code ‖ kind ‖ [prekey header if kind = 1] ‖ ratchet body
prekey header = sender identity (I) ‖ u32 sender device ‖ u32 recipient device
           ‖ EK_A (K) ‖ u32 spk_id ‖ (0x00 | 0x01 ‖ u32 opk_id)
           ‖ u32 kem_id ‖ kind ‖ CT (1568)
ratchet body = header salt (16) ‖ u16 len ‖ HENCRYPT(header) ‖ ENCRYPT(padded plaintext)
header   = 0x01 ‖ message salt (16) ‖ DHs (K) ‖ u32 PN ‖ u32 N ‖ u32 pq_N
           ‖ Braid msg (u64 epoch ‖ type ‖ [u16 index ‖ 64-byte chunk])
HENCRYPT: key ‖ nonce = HKDF(salt = header salt, ikm = HK, "…header", 44),
          AEAD the suite's (AES-256-GCM's nonce is the same 12 bytes),
          associated data = envelope prefix (everything before the header salt)
ENCRYPT:  key ‖ nonce = HKDF(salt = message salt, ikm = mk, "…message", 44),
          associated data = u32 len(AD) ‖ AD ‖ envelope up to the end of the
          encrypted header
```

## 8. Multi-device, sealed sender, provisioning

### 8.1 Multi-device

One session per (remote identity, remote device). Every session's AD and KDF
transcript carry both device ids, so a message for one device cannot be replayed
to another. The app fans out: one `encrypt` per recipient device and per own
other device (sessions with one's own identity are allowed, between different
devices). Milestone 1 tests one device per identity and two devices sharing an
identity; the device-list management of Sesame (which devices exist, stale
devices) is the app's, with these hooks: `classify` reads sender identity and
device from an initial message without keys; `Session::remote_device`;
`MAX_DEVICES_PER_IDENTITY = 6`.

### 8.2 Sealed sender

The relay should learn the recipient (it must deliver) but not the sender, and
the recipient should find the session in one lookup rather than by trial
decryption across every session.

```
sealed  = 0x02 ‖ suite code ‖ u32be(mailbox key id) ‖ KEM ct ‖ AEAD(content)
content = sender identity (I) ‖ u32be(sender device) ‖ session id (32)
          ‖ u32be(len(certificate)) ‖ certificate ‖ envelope
ss      = KEM.Encaps(mailbox pk)
key ‖ nonce = HKDF(salt = empty, ikm = ss, info = suite's "…sealed sender"
              ‖ H(mailbox pk) ‖ recipient identity (I) ‖ KEM ct, 44)
associated data = the version, suite code, key id and KEM ct
```

| suite | KEM (ct bytes) | H, HKDF | AEAD |
|---|---|---|---|
| CNSA 2.0 | MLKEM1024-P384 (1665) | SHA-512 | AES-256-GCM |
| X25519 | X-Wing, ML-KEM-768 + X25519 (1120) | SHA-256 | ChaCha20-Poly1305 |

The mailbox key is a KEM key per device, of the identity's suite, signed by
the identity and published with the prekeys. The CNSA 2.0 suite uses
MLKEM1024-P384, never ML-KEM-1024 alone, so the sender stays hidden while
either half holds; its combiner is SHA3-256, which CNSA 2.0's Table I does not
list for general use (section 2 item 15, owner decision D4). The X25519 suite
uses X-Wing because size dominates per message: 1120 bytes of ciphertext
rather than 1665 (`ic recommend agree-key --post-quantum` says to choose X-Wing
"where size dominates, and say so"). A mailbox key of the other suite is
refused with `SUITE_MISMATCH`.

`seal(to, session, certificate, envelope)` takes the sender, device, recipient
and session id from the session, and refuses a mailbox key for another device
or not signed by the session's remote identity. The session id is
`Session::base` (`SHA-256("…base" ‖ EK_A ‖ CT)`), equal on both ends, and equal
to `EnvelopeKind::Initial`'s `base` for the messages that start the session
(for the CNSA 2.0 suite, the first 32 bytes of SHA-512 over the same input).

Receiving: `open` → look the session up by `session_id` (one lookup; none
exists for an initial message, which goes to `accept`) → `content.check(&session)`
(sender identity, device and session id must be the session's) → `decrypt`.
The outer layer does not authenticate the sender; the inner envelope does,
because it decrypts only in the session bound to that sender's identity and
device. For an initial message the app compares the claimed sender with the
identity `PendingAccept::remote_identity` reports before committing.

Cost per message, X25519 suite: one X-Wing encapsulation to send (one
ML-KEM-768 encapsulation and two X25519 operations), one decapsulation to
receive, a SHA-256 of the 1216-byte mailbox key, one HKDF and one
ChaCha20-Poly1305 pass; 1311 bytes plus the certificate over the inner
envelope. CNSA 2.0 suite: one MLKEM1024-P384 encapsulation (ML-KEM-1024 and
two P-384 scalar multiplications), SHA-512 of the 1665-byte key, HKDF-SHA-512
and AES-256-GCM; 2018 bytes plus the certificate.

Metadata: the relay sees the mailbox key id (names the recipient device, which
the delivery address already does), the size (inner plaintext padded to 64
bytes; the certificate is not padded), and timing. It does not see the sender
identity or device, the session id, or whether the inner envelope starts a
session (an unsealed initial envelope shows the sender's identity). A mailbox
secret stolen while current opens every message sealed to it until rotation,
revealing senders but not contents (the inner envelope is the ratchet's).
`certificate` is opaque to ic-ratchet (a server-issued sender certificate, for
abuse control).

### 8.3 Provisioning (QR, then HPKE-style KEM encryption)

1. New device N: `provision::offer` makes an MLKEM1024-P384 key pair (the
   registry's recommendation for post-quantum key agreement) and a random
   16-byte channel id. The QR carries `version (2) ‖ SHA-384(ek) ‖ channel id`
   (65 bytes, a small QR). Version 2 uses SHA-384, HKDF-SHA-512 and
   AES-256-GCM, the CNSA 2.0 primitives, whatever the identity's suite. N uploads `ek` to the relay under the channel id.
2. Existing device P scans the QR, fetches `ek` from the relay, refuses it
   unless its hash matches the QR, encapsulates, and seals the
   `ProvisioningPayload` (the identity secret as IronKeys exports it, the new
   device's id, app data) under a key and nonce from `HKDF(ss, info = "…
   provisioning" ‖ SHA-384(ek) ‖ channel id ‖ ct)`. The identity secret
   begins with its suite code, so the new device gets the identity's suite.
3. Both derive an 8-digit confirmation code from `ss` and the transcript. P
   shows it; N shows it after opening; the user confirms they match before N
   uses the identity. Someone who photographed the QR cannot substitute `ek`
   (the hash) and cannot make N show P's code (they would need to find an
   encapsulation whose code matches, about 2^26.6 tries, during the user's
   comparison).

## 9. Safety numbers

Replaces IronChat's placeholder. For a party with identity `(IK_sign,
IK_agree)` of suite `s` and account identifier `acct` (the app's stable
account id; empty on both ends if there is none), version 2:

```
F = SHA-512("IronCrypto-ic-ratchet-v1 safety number" ‖ u16be(2) ‖
            code(s) ‖ u8(len(id(s))) ‖ id(s) ‖
            u16be(len(IK_sign)) ‖ IK_sign ‖ u16be(len(IK_agree)) ‖ IK_agree ‖
            u32be(len(acct)) ‖ acct)
digits(F) = for i in 0..6: (u40be(F[5i..5i+5]) mod 100000) as 5 decimal digits
```

The suite's code and id are in the hash input, so a CNSA 2.0 identity and an
X25519 identity never share a fingerprint, even if their key bytes were equal
(a test checks exactly that, and removing the suite from the input fails it).

Where a contact is known by an identity set (section 0b), the number to show
is `safety_number_set`, version 3, over both whole sets:

```
F_set = SHA-512("IronCrypto-ic-ratchet-v1 safety number set" ‖ u16be(3) ‖
                u32be(len(K)) ‖ K ‖ u32be(len(acct)) ‖ acct)
K = u8 set version ‖ u8 count ‖ for each member, sorted by suite code:
    code ‖ u8(len(id)) ‖ id ‖ u16be(len(IK_sign)) ‖ IK_sign ‖ u16be(len(IK_agree)) ‖ IK_agree
```

Digits, ordering between the sides, rendering and matching are as below; the
scannable form begins with `0x03`. Every suite and key of both sets is in it,
so removing a member from either side or changing one changes the number.
Signatures are left out: `parse` verifies them, and a key holder whose
signatures are randomised must not change the number by signing again.

The safety number is the two 30-digit strings in ascending order (bytewise on
the ASCII digits): 60 digits, the same on both ends. Rendering: twelve groups
of five digits separated by one ASCII space, 71 characters
(`"12345 67890 … 13579"`), the same layout as IronChat's placeholder. Typed
input matches if its ASCII digits, every other character ignored, are exactly
the 60 digits (constant time in the digits). The scannable form is
`0x02 ‖ F_first[0..32] ‖ F_second[0..32]` (65 bytes, the version first), the fingerprints in the
same order as the digits; `matches_scanned` compares in constant time. 30
digits is about 99.7 bits per party.

## 10. Threat model

Protected against:
- a network and relay that read, drop, delay, reorder, replay, inject and modify
  messages, and a server that substitutes prekeys (signatures) or withholds
  one-time prekeys (forward secrecy then rests on the signed prekey's lifetime);
- harvest-now-decrypt-later by a future quantum adversary: session keys rest on
  the curve (P-384, or X25519 in the fallback) *and* ML-KEM-1024 (PQXDH), and every message key on both ratchets
  (Triple Ratchet), so breaking one does not expose messages;
- compromise of a device's state at time T: earlier messages stay secret
  (forward secrecy: erased chain and message keys); later messages heal after a
  DH ratchet round trip (classical post-compromise security) and after a Braid
  epoch (post-quantum post-compromise security, slower: about 25 messages each
  way at 64-byte chunks);
- a restored backup reusing a message key (section 7 item 5);
- the relay learning the sender (sealed sender) or ratchet metadata (header
  encryption).

Not protected against:
- an active quantum adversary impersonating a party: authentication is ECDSA
  and ECDH P-384 (Ed25519 and X25519 in the fallback); PQXDH section 4.1 says
  the same of itself;
- a downgrade to the fallback that the app does not show: the suite is bound
  into every encoding and label, but the default policy admits the fallback,
  so the app must show `suite_report`, or pass `SuitePolicy::Cnsa2Exclusive`;
- a compromised device while it is compromised, or malware with the app's
  keys;
- a user who does not compare safety numbers (the app must surface key changes
  and never auto-accept them);
- traffic analysis beyond what padding to 64 bytes hides; the relay sees
  recipient, size bucket and timing;
- an identity misbinding attacker who lies about whose key is whose (PQXDH
  section 4.10); the account identifiers in the safety number make this harder.

## 11. Ontology and recommend

Ontology entry `ic-ratchet-pqxdh-triple`, in a new class `secure-messaging`,
not FIPS-approved, `rust_path` `ic_ratchet::Session`, strength 128 classical
and 128 quantum (confidentiality; authentication is classical, constraint
below), standards `Signal PQXDH r3`, `Signal Double Ratchet r4`, `Signal
ML-KEM Braid r1` (added to the standards knowledgebase as literature with no
DOI, with five requirements each tied to a test), built on x25519, ed25519,
ml-kem-1024, hkdf-sha2-256, hmac-sha2-256, chacha20-poly1305, sha3-256,
sha2-512, x-wing and mlkem1024-p384. Constraints:

- critical `ratchet-message-key-once`, `ratchet-chain-key-erased`,
  `ratchet-skipped-keys-bounded`, `ratchet-prekey-signature-first`,
  `ratchet-one-time-prekey-once`, `ratchet-identities-bound`;
- serious `ratchet-persist-before-release`, `ratchet-classical-authentication`.

Since the CNSA 2.0 suite, that entry describes the X25519 suite, with a further
serious constraint `ratchet-fallback-suite-reported`, and the provisioning
channel's edges (sha2-384, hkdf-sha2-512, aes-256-gcm). A second entry,
`ic-ratchet-cnsa2` (`rust_path` `ic_ratchet::suite::Cnsa2`, strength 192
classical and 128 quantum, not FIPS-approved, the same three standards), is
built on ecdh-p384, ecdsa-p384-sha384, ml-kem-1024, hkdf-sha2-512,
hmac-sha2-512, sha2-512, sha2-384, aes-256-gcm, mlkem1024-p384 and sha3-256,
with constraints critical `ratchet-cnsa2-suite-bound`, serious
`ratchet-cnsa2-exclusive-when-required` and
`ratchet-cnsa2-classical-authentication`, and advisory
`ratchet-cnsa2-unproven-substitution`. Its example is compiled by
`ironcrypto/tests/examples_compile.rs`, its CAST (`ic-ratchet-cnsa2`) is in
ic-fips's table, and the five Signal requirements apply to both entries.

New intent `e2ee-messaging`: `ic recommend e2ee-messaging` answers
`ic-ratchet-cnsa2` (also under `--post-quantum`), with
`ic-ratchet-pqxdh-triple` as the alternative, rejecting the X25519 suite
(outside CNSA 2.0; the fallback), hpke-x25519-sha256 (no forward secrecy
within a conversation) and x-wing (a KEM, not a protocol). Under `--fips` it answers `impossible`
(`NothingSatisfiesPolicy`): no messaging protocol in the registry is approved,
and `unavailable` would wrongly suggest a validated module offers one.
AGENTS.md's list of intents does not yet include `e2ee-messaging`; that file
is the owner's to change.

### Approved mode

The crate is empty under `ic_approved_only`, like `ic-hpke`, for both suites:
X25519, Ed25519 over a separate identity (as used here), X-Wing,
MLKEM1024-P384 and the Double Ratchet's KDF chains are not approved functions (X25519 and X-Wing are not approved; Ed25519
is, under FIPS 186-5, but the protocol around it is not an approved scheme).
Not every piece is approved, so the composite cannot be.

## 12. Tests, as built

Vectors: none published (section 1 item 7), and none invented. None exist for
the CNSA 2.0 suite either: it is this library's substitution.

- **Independent transcription** (`src/transcription.rs`), for both suites: a
  table of literal parameters per suite (hash length, F's length, type bytes,
  protocol strings), and every key derivation written out again from the
  formulas here on the suite's HMAC and RFC 5869's equations alone (KDF_CK, KDF_RK_HE, KDF_SCKA_INIT, KDF_SCKA_RK,
  KDF_SCKA_CK, KDF_HYBRID, Braid KDF_AUTH, KDF_OK and MAC, ENCRYPT's key and
  nonce), the AD layout, and PQXDH end to end: the crate's initiator against
  the responder's side recomputed from the responder's secrets with the curve
  (X25519, or P-384 through `ic_ec` directly) and ML-KEM-1024, with and
  without each one-time key.
- **Sub-primitives** are vector-tested upstream. Incremental ML-KEM is tested
  equal to `Encaps` byte for byte on random keys.
- **Property tests** (`tests/session.rs`, 31; every behaviour test runs for
  both suites): in and out of order; late
  messages from an earlier chain; MAX_SKIP exactly accepted and MAX_SKIP + 1
  refused; replays (in order and of skipped messages); every byte and bit of
  an envelope and every prefix refused with the session unchanged; altered
  initial messages; initial message accepted once (with and without one-time
  keys); one-time prekey serves one session; uncommitted and failed accepts
  leave the store alone; a failed persist releases nothing; every field of a
  bundle altered; prekeys signed by another identity; wrong device; no session
  with oneself; initial-header repetition until the reply; blobs (round trip,
  wrong key, wrong kind, altered, truncated); the committed blob is the next
  state; two devices of one identity provisioned by QR; provisioning refuses a
  substituted key and an altered message; sealed sender (names the session,
  hides the sender, refuses tampering, a mismatched session, a wrong-device or
  forged mailbox key); safety numbers (symmetric, cover each key and the
  account ids, rendering and matching). Suite tests: new identities, stores
  and sessions default to CNSA 2.0 and report it in JSON; a fallback session
  reports itself with reason and recommendation; the suites do not mix
  (identity, store, bundle, envelope, relabelled suite byte, sealed sender,
  blob suite byte authenticated); the exclusive policy refuses the fallback
  with `SUITE_REFUSED` in initiate, accept, from_blob and select_bundle;
  `select_bundle` prefers CNSA 2.0; safety numbers differ between suites; a
  high-s ECDSA prekey signature is refused although ECDSA itself accepts it.
  Identity sets (`tests/identity_set.rs`, 10): round trip, sorted whichever
  order they are signed in, and the rule's encoding built independently in the
  test parses to the same bytes; `sign` refuses no member, three, and two of
  one suite; `parse` refuses a duplicate suite and unsorted members even when
  every signature is valid (the test signs those bodies itself), a bad version,
  count or suite code, truncation and trailing bytes, each signature altered
  or missing, and a set signed by only one of its members either way;
  stripping, swapping and adding a member; `strongest_common` under both
  policies, both orders; `select_bundle_for_set` picks the CNSA bundle of the
  set's own member, refuses a withheld CNSA bundle and another identity's
  bundle, and refuses an X25519-only contact under the exclusive policy; the
  set safety number is symmetric, independent of signing order, changes when
  a suite is removed from either side or a member or account changes, and
  differs from the single-identity number. A unit test checks that each
  member's signed message names its suite.
  Braid, erasure-code, KDF (both suites, including that no label is shared and
  that one suite's sealed data does not open under the other) and wire unit
  tests in their modules. `ironcrypto/tests/hostile_input.rs` feeds every
  parser random and altered input; `error_state.rs` shows the crate refusing
  in the module error state.
- **libsignal cross-check:** not done. libsignal's source is not in the local
  cargo cache, and nothing was fetched.

Break checks (each failed a test, then was restored): a used skipped key kept;
the sending chain key not advanced; the responder's X25519 key dropped from AD
(caught only by the transcription's AD layout test); bundle verification
skipped; the transcript hash dropped; the SPQR chain direction swapped; the
initial-message replay filter removed; MAX_SKIP one too large; commit
installing state when persist fails; the sealed-sender check ignoring the
session id; the SPQR receiver's printed off-by-one; and in ic-mlkem an
untransposed matrix in the incremental encapsulation. For the CNSA 2.0 suite,
see `docs/FIPS.md`'s ic-ratchet row for the further break checks (suite
binding, exclusive policy, default selection, the low-s check and the suite in
the safety number) and the identity set's (one signature not verified,
duplicates allowed, sort order not enforced, one side left out of the set
safety number, the suite left out of the signature label).
