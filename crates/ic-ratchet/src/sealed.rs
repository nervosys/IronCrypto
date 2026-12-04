//! Sealed sender: an envelope encrypted to the recipient device's mailbox key,
//! so that the relay delivering it learns the recipient but not the sender.
//!
//! IronCrypto's own construction (Signal's sealed sender is described in a
//! blog post, not a specification). One hybrid KEM encapsulation to the
//! mailbox key, HKDF over the shared secret and the context, and one AEAD
//! seal, all of the session's suite:
//!
//! | suite | KEM | HKDF | AEAD |
//! |---|---|---|---|
//! | CNSA 2.0 | MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems) | HKDF-SHA-512 | AES-256-GCM |
//! | X25519 | X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) | HKDF-SHA-256 | ChaCha20-Poly1305 |
//!
//! ```text
//! sealed  = u8 version 2 || u8 suite code || u32 mailbox key id
//!           || KEM ciphertext (1665 or 1120) || AEAD(content)
//! key, nonce = HKDF(salt = empty, ikm = ss,
//!              info = suite's sealed-sender label || H(mailbox key)
//!                     || recipient identity || KEM ciphertext)
//! content = sender identity || u32 sender device || session id (32)
//!           || u32 len || certificate || envelope
//! ```
//!
//! `H` is the suite's hash (SHA-512 or SHA-256). The version, suite byte,
//! key id and ciphertext are the AEAD's associated data.
//!
//! # The CNSA suite's combiner (D4)
//!
//! The CNSA suite never seals to ML-KEM-1024 alone: MLKEM1024-P384 keeps the
//! message's sender hidden while either ML-KEM-1024 or ECDH P-384 holds. Its
//! combiner is SHA3-256. CNSA 2.0's Table I (CSA PP-26-4956) names SHA-384 or
//! SHA-512 as its hashes and allows SHA-3 (SHA3-384 or SHA3-512) only "for
//! internal hardware functionality"; SHA3-256 is not in the table. The
//! combiner is fixed by the draft (it defines no SHA-384 variant), and
//! SHA3-256 is already FIPS 203's internal `H` inside ML-KEM-1024, so no new
//! primitive is added. Owner decision D4 is "prefer SHA-384-based combiners
//! where the protocol has one"; this KEM has none, so it is recorded as a
//! gap rather than worked around with a combiner of our own. The
//! derivation after the combiner, which is this construction's own, is
//! HKDF-SHA-512.
//!
//! # One lookup, not a trial decryption
//!
//! Ratchet envelopes carry no session identifier in the clear (their headers
//! are encrypted), so without this layer a recipient would try every session.
//! The sealed content names the session: its id is [`Session::base`](crate::Session::base), the
//! same on both ends, and the recipient finds the session by it in one lookup,
//! then calls [`SealedContent::check`] (sender identity and device must be the
//! session's) and `Session::decrypt`. For an initial message the id equals
//! [`crate::EnvelopeKind::Initial`]'s `base` and no session exists yet:
//! `Session::accept` it and check the identity it reports.
//!
//! # Cost
//!
//! Per message: one hybrid encapsulation to send, one decapsulation to
//! receive, one hash of the mailbox key, two HKDF and one AEAD pass. Size for
//! the X25519 suite: 6 + 1120 + 129 + 4 + 32 + 4 + certificate + 16 bytes
//! over the inner envelope, 1311 plus the certificate; for the CNSA suite
//! 6 + 1665 + 291 + 4 + 32 + 4 + 16, 2018 plus the certificate.
//!
//! # Metadata
//!
//! The relay sees the recipient device's mailbox key id (it must know where to
//! deliver; the id names the device, which the delivery address already
//! does), the suite, the length (the inner plaintext is padded to 64 bytes;
//! the certificate is not padded), and timing. It does not see the sender's
//! identity or device, the session id, or whether the inner envelope starts a
//! session (an unsealed initial envelope shows the sender's identity in the
//! clear). Mailbox keys rotate with the signed prekey
//! (`PrekeyStore::retire_signed_prekeys`); after rotation, a captured mailbox
//! secret no longer opens new messages, but one stolen while current opens
//! every message sealed to it until then, which reveals senders, not
//! contents: the inner envelope is still the ratchet's.
//!
//! The X25519 suite uses X-Wing rather than MLKEM1024-P384 because this runs
//! once per message and size dominates: 1120 bytes of ciphertext against
//! 1665. `ic recommend agree-key --post-quantum` says to choose X-Wing "where
//! size dominates, and say so". The CNSA suite pays the 545 bytes.
//!
//! The outer layer does not authenticate the sender. The inner envelope does:
//! it opens only in the session bound to the sender's identity and device.
//! [`SealedContent::check`] ties the claim to that session; for an initial
//! message the app compares the claim with the identity `accept` reports.

use crate::identity::{require_suite, IdentityPublic};
use crate::kdf::{hash, open_once, seal_once};
use crate::prekey::{DeviceId, MailboxPublic, PrekeyStore};
use crate::session::Session;
use crate::suite::{same_suite, Suite};
use crate::wire::{Key32, Reader, Writer};
use alloc::vec::Vec;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hpke::{mlkem1024_p384, xwing};

/// Version 2 added the suite byte.
const VERSION: u8 = 2;
/// `version || suite || u32 key id`.
const HEAD_LEN: usize = 6;

/// What a sealed envelope carries.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedContent {
    /// The claimed sender: check it against the session the envelope opens in.
    pub sender: IdentityPublic,
    /// The claimed sender's device.
    pub sender_device: DeviceId,
    /// The session the envelope belongs to: look it up by
    /// [`Session::base`].
    pub session_id: [u8; 32],
    /// Opaque to ic-ratchet: a server-issued sender certificate, for abuse
    /// control.
    pub certificate: Vec<u8>,
    /// The ratchet envelope.
    pub envelope: Vec<u8>,
}

impl core::fmt::Debug for SealedContent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedContent")
            .field("sender", &self.sender)
            .field("sender_device", &self.sender_device)
            .finish_non_exhaustive()
    }
}

impl SealedContent {
    /// Check that the claimed sender, device and session id are `session`'s
    /// remote identity, remote device and base. Call it before
    /// `session.decrypt(&content.envelope, ..)`; the decryption itself then
    /// proves the envelope came from the holder of that session.
    pub fn check(&self, session: &Session) -> Result<()> {
        ensure!(
            self.sender.same_keys(session.remote_identity())
                && self.sender_device == session.remote_device()
                && self.session_id == session.base(),
            AuthenticationFailed,
            "ic-ratchet: sealed sender does not match the session"
        );
        Ok(())
    }
}

fn info(suite: Suite, mailbox_pk: &[u8], recipient: &IdentityPublic, ct: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(suite.labels().sealed)
        .raw(&hash(suite, &[mailbox_pk]))
        .raw(&recipient.to_bytes())
        .raw(ct);
    w.into_vec()
}

/// One encapsulation to `pk` with the suite's KEM: (ciphertext, secret).
fn encapsulate(suite: Suite, pk: &[u8], rng: &mut dyn RandomSource) -> Result<(Vec<u8>, Key32)> {
    ensure!(
        pk.len() == suite.mailbox_ek_len(),
        MalformedEncoding,
        "ic-ratchet: mailbox key length"
    );
    let mut ss: Key32 = Zeroizing::new([0u8; 32]);
    match suite {
        Suite::Cnsa2 => {
            let mut ek = [0u8; mlkem1024_p384::ENCAPS_KEY_LEN];
            ek.copy_from_slice(pk);
            let mut ct = [0u8; mlkem1024_p384::CIPHERTEXT_LEN];
            mlkem1024_p384::encapsulate(rng, &ek, &mut ct, &mut ss)?;
            Ok((ct.to_vec(), ss))
        }
        Suite::X25519 => {
            let mut ek = [0u8; xwing::ENCAPS_KEY_LEN];
            ek.copy_from_slice(pk);
            let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
            xwing::encapsulate(rng, &ek, &mut ct, &mut ss)?;
            Ok((ct.to_vec(), ss))
        }
    }
}

fn decapsulate(suite: Suite, seed: &Key32, ct: &[u8]) -> Result<Key32> {
    let mut ss: Key32 = Zeroizing::new([0u8; 32]);
    match suite {
        Suite::Cnsa2 => {
            let mut c = [0u8; mlkem1024_p384::CIPHERTEXT_LEN];
            c.copy_from_slice(ct);
            mlkem1024_p384::decapsulate(seed, &c, &mut ss)?;
        }
        Suite::X25519 => {
            let mut c = [0u8; xwing::CIPHERTEXT_LEN];
            c.copy_from_slice(ct);
            xwing::decapsulate(seed, &c, &mut ss)?;
        }
    }
    Ok(ss)
}

/// Seal `envelope`, just produced by `session`, to the session's remote device
/// whose mailbox key is `to`. The mailbox key must be for that device, of the
/// session's suite, and signed by the session's remote identity; all are
/// checked first.
pub fn seal(
    to: &MailboxPublic,
    session: &Session,
    certificate: &[u8],
    envelope: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>> {
    let suite = session.suite();
    let recipient = session.remote_identity();
    ensure!(
        to.device == session.remote_device(),
        InvalidParameter,
        "ic-ratchet: mailbox key is for another device"
    );
    same_suite(suite, to.suite)?;
    to.verify(recipient)?;
    let (ct, ss) = encapsulate(suite, &to.public, rng)?;

    let mut w = Writer::new();
    w.raw(&session.local_identity().to_bytes())
        .u32(session.local_device().get())
        .raw(&session.base())
        .var(certificate)
        .raw(envelope);
    let content = w.into_secret();
    let mut out = Writer::new();
    out.u8(VERSION).u8(suite.code()).u32(to.id).raw(&ct);
    let head = out.into_vec();
    // The salt is empty: the shared secret is fresh per message, so the key
    // and nonce derived from it are used once.
    let sealed = seal_once(
        suite,
        &ss,
        &[],
        &info(suite, &to.public, recipient, &ct),
        &head,
        &content,
    )?;
    let mut result = head;
    result.extend_from_slice(&sealed);
    Ok(result)
}

/// Open a sealed envelope with the mailbox key it names, from `store`. A
/// sealed envelope of a suite other than the store's and the recipient's is
/// refused with [`crate::SUITE_MISMATCH`], as is a claimed sender of another
/// suite.
pub fn open(
    store: &PrekeyStore,
    recipient: &IdentityPublic,
    sealed: &[u8],
) -> Result<SealedContent> {
    let mut r = Reader::new(sealed);
    ensure!(
        r.u8()? == VERSION,
        Unsupported,
        "ic-ratchet: sealed sender version"
    );
    let suite = Suite::from_code(r.u8()?)?;
    same_suite(store.suite(), suite)?;
    require_suite(suite, recipient)?;
    let id = r.u32()?;
    let ct = r.take(suite.mailbox_ct_len())?;
    let head = &sealed[..HEAD_LEN + suite.mailbox_ct_len()];
    let key = store.find_mailbox(id).ok_or(ic_core::err!(
        InvalidParameter,
        "ic-ratchet: unknown mailbox key"
    ))?;
    let ss = decapsulate(suite, &key.seed, ct)?;
    let content = open_once(
        suite,
        &ss,
        &[],
        &info(suite, &key.public.public, recipient, ct),
        head,
        r.rest(),
    )?;
    let mut c = Reader::new(&content);
    let sender = IdentityPublic::read(&mut c)?;
    require_suite(suite, &sender)?;
    let sender_device = DeviceId::read(&mut c)?;
    let session_id = c.array()?;
    let certificate = c.var()?.to_vec();
    let envelope = c.rest().to_vec();
    Ok(SealedContent {
        sender,
        sender_device,
        session_id,
        certificate,
        envelope,
    })
}
