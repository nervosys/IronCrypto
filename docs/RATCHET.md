# ic-ratchet: design

Status: milestone 1 as built, 2026-12-03 (crate `ic-ratchet`, branch
`ic-ratchet`). Written by the IronCrypto session for the IronChat messenger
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
    #[non_exhaustive] pub enum AgreementAlgorithm { X25519 }
    impl AgreementAlgorithm { pub const fn id(self) -> &'static str;
                              pub const fn shared_secret_len(self) -> usize; }
    pub trait KeyAgreement: Send + Sync {
        fn algorithm(&self) -> AgreementAlgorithm;
        fn public_key(&self) -> &[u8];               // DER SubjectPublicKeyInfo
        fn custody(&self) -> ic_core::sig::Custody;
        /// Raw shared secret into the front of `out`; refuses a low-order or
        /// wrong-length peer key (InvalidParameter) and a short `out`
        /// (InvalidLength). ic-ratchet re-checks for an all-zero output.
        fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize>;
    }
}
pub use agreement::{AgreementAlgorithm, KeyAgreement};

// ---- identity ------------------------------------------------------------
pub struct IdentityPublic { /* Ed25519 pub, X25519 pub, binding signature */ }
impl IdentityPublic {
    pub const LEN: usize = 128;
    pub fn from_bytes(b: &[u8]) -> Result<Self>;   // verifies the binding
    pub fn to_bytes(&self) -> [u8; 128];
    pub fn ed25519(&self) -> &[u8; 32];
    pub fn x25519(&self) -> &[u8; 32];
    pub fn same_keys(&self, other: &IdentityPublic) -> bool;
}
pub struct Identity<'k> { /* &dyn Signer, &dyn KeyAgreement, IdentityPublic */ }
impl<'k> Identity<'k> {
    pub fn new(signer: &'k dyn Signer, agreer: &'k dyn KeyAgreement, rng) -> Result<Self>;
    pub fn public(&self) -> &IdentityPublic;
}
pub struct SoftwareIdentity { /* Ed25519 seed, X25519 secret */ }  // Signer + KeyAgreement
impl SoftwareIdentity {
    pub const SECRET_LEN: usize = 64;
    pub fn generate(rng) -> Result<Self>;
    pub fn from_secret(bytes: &[u8; 64]) -> Result<Self>;
    pub fn export_secret(&self) -> Zeroizing<[u8; 64]>;   // provisioning only
    pub fn identity(&self, rng) -> Result<Identity<'_>>;
}
pub struct DeviceId(u32);                          // nonzero; new(u32) -> Result, get()
pub const MAX_DEVICES_PER_IDENTITY: usize = 6;

// ---- prekeys (the recipient device) -------------------------------------
pub struct PrekeyStore { /* private */ }
impl PrekeyStore {
    pub fn new(device: DeviceId) -> Self;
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
    pub fn commit<E>(self, key: &StateKey,
                     persist: impl FnOnce(&[u8] /*session*/, &[u8] /*store*/) -> Result<(), E>)
        -> Result<(Session, Plaintext), CommitError<E>>;
}
pub enum CommitError<E> { Seal(ic_core::Error), Persist(E) }
pub struct Plaintext(..);                  // Deref<Target = [u8]>, erased on drop
pub fn classify(envelope: &[u8]) -> Result<EnvelopeKind>;
pub enum EnvelopeKind { Initial { sender: IdentityPublic, sender_device: DeviceId,
                                  recipient_device: DeviceId, base: [u8; 32] },
                        Ratchet }

// ---- sealed sender -------------------------------------------------------
pub struct MailboxPublic { pub device, pub id: u32, pub public: Vec<u8>, pub signature: [u8; 64] }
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
    pub const QR_LEN: usize = 49;
    pub fn offer(rng) -> Result<(ProvisioningSecret, ProvisioningOffer)>;   // new device
    impl ProvisioningOffer { pub fn qr(&self) -> [u8; 49]; pub fn key_bytes(&self) -> &[u8];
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

## 3. Parameters and protocol identifiers

| Name | Value |
|---|---|
| curve | X25519 for agreement; Ed25519 for identity signatures |
| hash | SHA-256 (HKDF-SHA256, HMAC-SHA256) |
| pqkem (PQXDH) | ML-KEM-1024 (FIPS 203) |
| SCKA KEM (Braid) | ML-KEM-1024 |
| aead | ChaCha20-Poly1305 (RFC 8439) |
| MAX_SKIP | 1000 per chain |
| MAX_STORED_SKIPPED | 2000 per ratchet (EC and SPQR each) |
| SKIPPED_KEY_LIFETIME | 8 DH ratchet steps |
| chunk size | 64 bytes |
| padding | ISO/IEC 7816-4 to a multiple of 64 bytes |

Encodings: `EncodeEC(k) = 0x21 || k` for X25519, `0x22 || k` for Ed25519,
`EncodeKEM(k) = 0x23 || k` for ML-KEM-1024. The first bytes differ, so the
ranges are pairwise disjoint (PQXDH section 2.1).

Protocol strings (ASCII, no terminator):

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

Blobs: `"ICR1" ‖ u16be(version) ‖ kind ‖ salt(16) ‖ ChaCha20-Poly1305(body)`,
with key and nonce from `HKDF-SHA256(ikm = StateKey, salt, info = "…state" ‖
kind)`, and `"ICR1" ‖ version ‖ kind` as associated data. A blob from a newer
version, of the wrong kind, under another key, or altered by one bit is refused.
The body is a length-checked binary encoding owned by this crate; the version
field lets a later release read today's blobs.

### 7.1 Wire formats

All integers big-endian.

```
bundle   = 0x01 ‖ identity (128) ‖ u32 device
           ‖ u32 spk_id ‖ SPK (32) ‖ sig (64)
           ‖ (0x00 | 0x01 ‖ u32 opk_id ‖ OPK (32) ‖ sig (64))
           ‖ u32 kem_id ‖ kind (1 one-time, 2 last-resort) ‖ PQPK (1568) ‖ sig (64)
identity = IK_ed (32) ‖ IK_x (32) ‖ binding (64)

envelope = 0xC1 ‖ kind ‖ [prekey header if kind = 1] ‖ ratchet body
prekey header = sender identity (128) ‖ u32 sender device ‖ u32 recipient device
           ‖ EK_A (32) ‖ u32 spk_id ‖ (0x00 | 0x01 ‖ u32 opk_id)
           ‖ u32 kem_id ‖ kind ‖ CT (1568)
ratchet body = header salt (16) ‖ u16 len ‖ HENCRYPT(header) ‖ ENCRYPT(padded plaintext)
header   = 0x01 ‖ message salt (16) ‖ DHs (32) ‖ u32 PN ‖ u32 N ‖ u32 pq_N
           ‖ Braid msg (u64 epoch ‖ type ‖ [u16 index ‖ 64-byte chunk])
HENCRYPT: key ‖ nonce = HKDF(salt = header salt, ikm = HK, "…header", 44),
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
sealed  = 0x01 ‖ u32be(mailbox key id) ‖ X-Wing ct (1120) ‖ AEAD(content)
content = sender identity (128) ‖ u32be(sender device) ‖ session id (32)
          ‖ u32be(len(certificate)) ‖ certificate ‖ envelope
ss      = X-Wing.Encaps(mailbox pk)
key ‖ nonce = HKDF-SHA256(salt = empty, ikm = ss, info = "…sealed sender"
              ‖ SHA-256(mailbox pk) ‖ recipient identity (128) ‖ X-Wing ct, 44)
AEAD    = ChaCha20-Poly1305, associated data = the first 1125 bytes
```

The mailbox key is an X-Wing key (ML-KEM-768 + X25519) per device, signed by
the identity and published with the prekeys. X-Wing rather than the registry's
first choice MLKEM1024-P384 because it is per message and size dominates: 1120
bytes of ciphertext rather than 1665 (`ic recommend agree-key --post-quantum`
says to choose X-Wing "where size dominates, and say so").

`seal(to, session, certificate, envelope)` takes the sender, device, recipient
and session id from the session, and refuses a mailbox key for another device
or not signed by the session's remote identity. The session id is
`Session::base` (`SHA-256("…base" ‖ EK_A ‖ CT)`), equal on both ends, and equal
to `EnvelopeKind::Initial`'s `base` for the messages that start the session.

Receiving: `open` → look the session up by `session_id` (one lookup; none
exists for an initial message, which goes to `accept`) → `content.check(&session)`
(sender identity, device and session id must be the session's) → `decrypt`.
The outer layer does not authenticate the sender; the inner envelope does,
because it decrypts only in the session bound to that sender's identity and
device. For an initial message the app compares the claimed sender with the
identity `PendingAccept::remote_identity` reports before committing.

Cost per message: one X-Wing encapsulation to send (one ML-KEM-768
encapsulation and two X25519 operations), one decapsulation to receive, a
SHA-256 of the 1216-byte mailbox key, one HKDF and one ChaCha20-Poly1305 pass.
1309 bytes plus the certificate over the inner envelope.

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
   16-byte channel id. The QR carries `version ‖ SHA3-256(ek) ‖ channel id` (49
   bytes, a small QR). N uploads `ek` to the relay under the channel id.
2. Existing device P scans the QR, fetches `ek` from the relay, refuses it
   unless its hash matches the QR, encapsulates, and seals the
   `ProvisioningPayload` (the identity secret as IronKeys exports it, the new
   device's id, app data) under a key and nonce from `HKDF(ss, info = "…
   provisioning" ‖ SHA3-256(ek) ‖ channel id ‖ ct)`.
3. Both derive an 8-digit confirmation code from `ss` and the transcript. P
   shows it; N shows it after opening; the user confirms they match before N
   uses the identity. Someone who photographed the QR cannot substitute `ek`
   (the hash) and cannot make N show P's code (they would need to find an
   encapsulation whose code matches, about 2^26.6 tries, during the user's
   comparison).

## 9. Safety numbers

Replaces IronChat's placeholder. For a party with identity `(IK_ed, IK_x)` and
account identifier `acct` (the app's stable account id; empty on both ends if
there is none):

```
F = SHA-512("IronCrypto-ic-ratchet-v1 safety number" ‖ u16be(1) ‖
            0x22 ‖ IK_ed ‖ 0x21 ‖ IK_x ‖ u32be(len(acct)) ‖ acct)
digits(F) = for i in 0..6: (u40be(F[5i..5i+5]) mod 100000) as 5 decimal digits
```

The safety number is the two 30-digit strings in ascending order (bytewise on
the ASCII digits): 60 digits, the same on both ends. Rendering: twelve groups
of five digits separated by one ASCII space, 71 characters
(`"12345 67890 … 13579"`), the same layout as IronChat's placeholder. Typed
input matches if its ASCII digits, every other character ignored, are exactly
the 60 digits (constant time in the digits). The scannable form is
`0x01 ‖ F_first[0..32] ‖ F_second[0..32]` (65 bytes), the fingerprints in the
same order as the digits; `matches_scanned` compares in constant time. 30
digits is about 99.7 bits per party.

## 10. Threat model

Protected against:
- a network and relay that read, drop, delay, reorder, replay, inject and modify
  messages, and a server that substitutes prekeys (signatures) or withholds
  one-time prekeys (forward secrecy then rests on the signed prekey's lifetime);
- harvest-now-decrypt-later by a future quantum adversary: session keys rest on
  X25519 *and* ML-KEM-1024 (PQXDH), and every message key on both ratchets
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
- an active quantum adversary impersonating a party: authentication is Ed25519
  and X25519 (PQXDH section 4.1 says the same of itself);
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

New intent `e2ee-messaging`: `ic recommend e2ee-messaging` answers
`ic-ratchet-pqxdh-triple` (also under `--post-quantum`), rejecting
hpke-x25519-sha256 (no forward secrecy within a conversation) and x-wing (a
KEM, not a protocol). Under `--fips` it answers `impossible`
(`NothingSatisfiesPolicy`): no messaging protocol in the registry is approved,
and `unavailable` would wrongly suggest a validated module offers one.
AGENTS.md's list of intents does not yet include `e2ee-messaging`; that file
is the owner's to change.

### Approved mode

The crate is empty under `ic_approved_only`, like `ic-hpke`: X25519, Ed25519
over a separate identity (as used here), X-Wing and the Double Ratchet's KDF
chains are not approved functions (X25519 and X-Wing are not approved; Ed25519
is, under FIPS 186-5, but the protocol around it is not an approved scheme).
Not every piece is approved, so the composite cannot be.

## 12. Tests, as built

Vectors: none published (section 1 item 7), and none invented.

- **Independent transcription** (`src/transcription.rs`): every key
  derivation written out again from the formulas here on HMAC-SHA256 and RFC
  5869's equations alone (KDF_CK, KDF_RK_HE, KDF_SCKA_INIT, KDF_SCKA_RK,
  KDF_SCKA_CK, KDF_HYBRID, Braid KDF_AUTH, KDF_OK and MAC, ENCRYPT's key and
  nonce), the AD layout, and PQXDH end to end: the crate's initiator against
  the responder's side recomputed from the responder's secrets with X25519 and
  ML-KEM-1024 directly, with and without each one-time key.
- **Sub-primitives** are vector-tested upstream. Incremental ML-KEM is tested
  equal to `Encaps` byte for byte on random keys.
- **Property tests** (`tests/session.rs`, 24): in and out of order; late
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
  account ids, rendering and matching). Braid, erasure-code and wire unit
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
untransposed matrix in the incremental encapsulation.
