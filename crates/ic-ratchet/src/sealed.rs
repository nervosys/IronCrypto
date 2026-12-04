//! Sealed sender: an envelope encrypted to the recipient device's mailbox key,
//! so that the relay delivering it learns the recipient but not the sender.
//!
//! IronCrypto's own construction (Signal's sealed sender is described in a
//! blog post, not a specification). One X-Wing encapsulation (ML-KEM-768 and
//! X25519, draft-connolly-cfrg-xwing-kem) to the mailbox key, HKDF over the
//! shared secret and the context, and one ChaCha20-Poly1305 seal:
//!
//! ```text
//! sealed  = u8 version 1 || u32 mailbox key id || X-Wing ciphertext (1120)
//!           || AEAD(content)
//! key, nonce = HKDF-SHA256(salt = 0, ikm = ss,
//!              info = "IronCrypto-ic-ratchet-v1 sealed sender"
//!                     || SHA-256(mailbox key) || recipient identity
//!                     || X-Wing ciphertext)
//! content = sender identity (128) || u32 sender device || session id (32)
//!           || u32 len || certificate || envelope
//! ```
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
//! Per message: one X-Wing encapsulation to send (an ML-KEM-768 encapsulation
//! and two X25519 operations), one decapsulation to receive, one SHA-256 of
//! the 1216-byte mailbox key, two HKDF-SHA256 and one ChaCha20-Poly1305 pass.
//! Size: 5 + 1120 + 128 + 4 + 32 + 4 + certificate + 16 bytes over the inner
//! envelope, 1309 bytes plus the certificate.
//!
//! # Metadata
//!
//! The relay sees the recipient device's mailbox key id (it must know where to
//! deliver; the id names the device, which the delivery address already
//! does), the length (the inner plaintext is padded to 64 bytes; the
//! certificate is not padded), and timing. It does not see the sender's
//! identity or device, the session id, or whether the inner envelope starts a
//! session (an unsealed initial envelope shows the sender's identity in the
//! clear). Mailbox keys rotate with the signed prekey
//! (`PrekeyStore::retire_signed_prekeys`); after rotation, a captured mailbox
//! secret no longer opens new messages, but one stolen while current opens
//! every message sealed to it until then, which reveals senders, not
//! contents: the inner envelope is still the ratchet's.
//!
//! X-Wing rather than the registry's first choice for post-quantum agreement,
//! MLKEM1024-P384, because this runs once per message and size dominates: 1120
//! bytes of ciphertext against 1665. `ic recommend agree-key --post-quantum`
//! says to choose X-Wing "where size dominates, and say so".
//!
//! The outer layer does not authenticate the sender. The inner envelope does:
//! it opens only in the session bound to the sender's identity and device.
//! [`SealedContent::check`] ties the claim to that session; for an initial
//! message the app compares the claim with the identity `accept` reports.

use crate::identity::IdentityPublic;
use crate::kdf::{open_once, seal_once};
use crate::prekey::{DeviceId, MailboxPublic, PrekeyStore};
use crate::session::Session;
use crate::wire::{Key32, Reader, Writer};
use alloc::vec::Vec;
use ic_core::traits::internal::Digest;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hash::Sha256;
use ic_hpke::xwing;

const INFO: &[u8] = b"IronCrypto-ic-ratchet-v1 sealed sender";
const VERSION: u8 = 1;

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

fn info(mailbox_pk: &[u8], recipient: &IdentityPublic, ct: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(mailbox_pk);
    let mut w = Writer::new();
    w.raw(INFO)
        .raw(h.finalize().as_ref())
        .raw(&recipient.to_bytes())
        .raw(ct);
    w.into_vec()
}

/// Seal `envelope`, just produced by `session`, to the session's remote device
/// whose mailbox key is `to`. The mailbox key must be for that device and
/// signed by the session's remote identity; both are checked first.
pub fn seal(
    to: &MailboxPublic,
    session: &Session,
    certificate: &[u8],
    envelope: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<Vec<u8>> {
    let recipient = session.remote_identity();
    ensure!(
        to.device == session.remote_device(),
        InvalidParameter,
        "ic-ratchet: mailbox key is for another device"
    );
    to.verify(recipient)?;
    let mut pk = [0u8; xwing::ENCAPS_KEY_LEN];
    ensure!(
        to.public.len() == pk.len(),
        MalformedEncoding,
        "ic-ratchet: mailbox key length"
    );
    pk.copy_from_slice(&to.public);
    let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
    let mut ss: Key32 = Zeroizing::new([0u8; 32]);
    xwing::encapsulate(rng, &pk, &mut ct, &mut ss)?;

    let mut w = Writer::new();
    w.raw(&session.local_identity().to_bytes())
        .u32(session.local_device().get())
        .raw(&session.base())
        .var(certificate)
        .raw(envelope);
    let content = w.into_secret();
    let mut out = Writer::new();
    out.u8(VERSION).u32(to.id).raw(&ct);
    let head = out.into_vec();
    // The salt is empty: the shared secret is fresh per message, so the key
    // and nonce derived from it are used once.
    let sealed = seal_once(&ss, &[], &info(&pk, recipient, &ct), &head, &content)?;
    let mut result = head;
    result.extend_from_slice(&sealed);
    Ok(result)
}

/// Open a sealed envelope with the mailbox key it names, from `store`.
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
    let id = r.u32()?;
    let ct: [u8; xwing::CIPHERTEXT_LEN] = r.array()?;
    let head = &sealed[..5 + xwing::CIPHERTEXT_LEN];
    let key = store.find_mailbox(id).ok_or(ic_core::err!(
        InvalidParameter,
        "ic-ratchet: unknown mailbox key"
    ))?;
    let mut seed = Zeroizing::new([0u8; xwing::DECAPS_KEY_LEN]);
    seed.copy_from_slice(&key.seed[..]);
    let mut ss: Key32 = Zeroizing::new([0u8; 32]);
    xwing::decapsulate(&seed, &ct, &mut ss)?;
    let content = open_once(
        &ss,
        &[],
        &info(&key.public.public, recipient, &ct),
        head,
        r.rest(),
    )?;
    let mut c = Reader::new(&content);
    let sender = IdentityPublic::from_bytes(c.take(IdentityPublic::LEN)?)?;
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
