//! Sessions: the Triple Ratchet (Double Ratchet revision 4, section 6) over
//! PQXDH, its envelopes, and the commit discipline that keeps a crash from
//! reusing a key.
//!
//! # The crash-consistency contract
//!
//! 1. A session changes only through [`Pending::commit`] or
//!    [`PendingAccept::commit`]. `encrypt`, `decrypt` and `accept` compute the
//!    next state without touching the current one, and borrow the session
//!    (and for `accept` the prekey store) exclusively until the pending value
//!    is committed or dropped, so two next states can never be made from one
//!    state.
//! 2. `commit` seals the next state, calls the app's `persist` closure with
//!    the blob, and only if that returns `Ok` installs the next state and
//!    releases the ciphertext or plaintext. If `persist` fails, the session is
//!    unchanged and nothing has been released.
//! 3. The app must not return `Ok` from `persist` until the blob is durable.
//! 4. A crash after `persist` and before sending leaves the stored state one
//!    message ahead of the peer, who sees a lost message. A crash before
//!    leaves the old state and nothing sent. No message key encrypts twice.
//! 5. A blob restored from an older backup re-derives message keys already
//!    used. Each message's AEAD key and nonce also depend on a fresh random
//!    salt, so even then no `(key, nonce)` pair repeats; the peer refuses the
//!    repeated message numbers. [`Session::generation`] lets the app notice.
//!
//! # Suites
//!
//! Every envelope, session and blob names its [`Suite`] in a byte that is
//! authenticated with everything else: in an envelope it follows the magic
//! byte and so is part of the prefix both AEADs bind; in a blob it is part of
//! the header the AEAD binds. A session refuses an envelope of another suite
//! with [`crate::SUITE_MISMATCH`]; a [`SuitePolicy::Cnsa2Exclusive`] caller
//! refuses an X25519-suite bundle, initial message or blob with
//! [`crate::SUITE_REFUSED`]. The suites' keys, labels and AEADs also differ,
//! so even a rewritten suite byte opens nothing.

use crate::braid::Msg;
use crate::dr::{EcHeader, EcRatchet, HeaderKeyRole};
use crate::identity::{Identity, IdentityPublic};
use crate::kdf::{kdf_hybrid, open_once, seal_once, SALT_LEN};
use crate::pqxdh::{self, associated_data, Handshake, PrekeyHeader};
use crate::prekey::{DeviceId, PrekeyBundle, PrekeyStore};
use crate::spqr::Spqr;
use crate::suite::{same_suite, Suite, SuitePolicy, SuiteReport};
use crate::wire::{key32, Key32, Reader, SecretBytes, Writer};
use alloc::vec::Vec;
use core::ops::Deref;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result};

/// The first byte of every envelope.
const ENVELOPE_MAGIC: u8 = 0xc1;
const KIND_INITIAL: u8 = 1;
const KIND_RATCHET: u8 = 2;
const HEADER_VERSION: u8 = 1;
/// Plaintexts are padded (ISO/IEC 7816-4) to a multiple of this.
pub const PADDING_BLOCK: usize = 64;

const BLOB_MAGIC: &[u8; 4] = b"ICR1";
/// Version 2 added the suite byte.
const BLOB_VERSION: u16 = 2;
const BLOB_SESSION: u8 = 1;
const BLOB_PREKEYS: u8 = 2;
/// `magic || version || kind || suite`, the blob AEAD's associated data.
const BLOB_HEAD_LEN: usize = 8;

/// The key ic-ratchet seals its state blobs under. The app derives it from its
/// own database key (or draws it and keeps it in the platform keystore); the
/// blobs are sealed again by the app's store.
pub struct StateKey(Key32);

impl core::fmt::Debug for StateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StateKey(..)")
    }
}

impl StateKey {
    /// A state key from 32 secret bytes.
    pub fn new(bytes: &[u8; 32]) -> Self {
        Self(ic_core::Zeroizing::new(*bytes))
    }

    /// A fresh state key.
    pub fn generate(rng: &mut dyn RandomSource) -> Result<Self> {
        let mut k = key32();
        rng.fill(&mut k[..])?;
        Ok(Self(k))
    }
}

/// A decrypted message, erased on drop.
pub struct Plaintext(SecretBytes);

impl Deref for Plaintext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Plaintext({} bytes)", self.0.len())
    }
}

/// Why a commit failed.
#[derive(Debug)]
pub enum CommitError<E> {
    /// Sealing the state failed; nothing was persisted.
    Seal(ic_core::Error),
    /// The app's `persist` closure failed; the session is unchanged.
    Persist(E),
}

/// What an envelope is, read without any key, so the app can route it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// The start of a session (or a message from its initiator before the
    /// first reply). Route it to the session whose `base` matches, or, if
    /// there is none, to [`Session::accept`].
    Initial {
        /// The session's suite.
        suite: Suite,
        /// The initiator's identity (binding verified).
        sender: IdentityPublic,
        /// The initiator's device.
        sender_device: DeviceId,
        /// The device it is for.
        recipient_device: DeviceId,
        /// The session it starts; equals [`Session::base`] of that session.
        base: [u8; 32],
    },
    /// A message in an established session; route it by the sender the
    /// transport (or sealed sender) names.
    Ratchet {
        /// The session's suite.
        suite: Suite,
    },
}

impl EnvelopeKind {
    /// The suite the envelope names.
    pub fn suite(&self) -> Suite {
        match self {
            Self::Initial { suite, .. } | Self::Ratchet { suite } => *suite,
        }
    }
}

/// `ENVELOPE_MAGIC || u8 suite code`: an envelope's first two bytes.
fn read_envelope_head(r: &mut Reader<'_>) -> Result<Suite> {
    ensure!(
        r.u8()? == ENVELOPE_MAGIC,
        MalformedEncoding,
        "ic-ratchet: not an envelope"
    );
    Suite::from_code(r.u8()?)
}

/// Read an envelope's kind and, for an initial message, who sent it.
pub fn classify(envelope: &[u8]) -> Result<EnvelopeKind> {
    let mut r = Reader::new(envelope);
    let suite = read_envelope_head(&mut r)?;
    match r.u8()? {
        KIND_INITIAL => {
            let h = PrekeyHeader::decode(&mut r, suite)?;
            Ok(EnvelopeKind::Initial {
                suite,
                base: h.base(),
                sender: h.sender,
                sender_device: h.sender_device,
                recipient_device: h.recipient_device,
            })
        }
        KIND_RATCHET => Ok(EnvelopeKind::Ratchet { suite }),
        _ => Err(ic_core::err!(
            MalformedEncoding,
            "ic-ratchet: envelope kind"
        )),
    }
}

/// A parsed envelope: its prefix (everything before the ratchet body, bound
/// into both AEADs), the prekey header if any, and the body's parts.
struct Parsed<'a> {
    suite: Suite,
    prefix: &'a [u8],
    initial: Option<PrekeyHeader>,
    header_salt: [u8; SALT_LEN],
    enc_header: &'a [u8],
    authenticated: &'a [u8],
    body: &'a [u8],
}

fn parse(envelope: &[u8]) -> Result<Parsed<'_>> {
    let mut r = Reader::new(envelope);
    let suite = read_envelope_head(&mut r)?;
    let initial = match r.u8()? {
        KIND_INITIAL => Some(PrekeyHeader::decode(&mut r, suite)?),
        KIND_RATCHET => None,
        _ => {
            return Err(ic_core::err!(
                MalformedEncoding,
                "ic-ratchet: envelope kind"
            ))
        }
    };
    let prefix_len = envelope.len() - r.remaining();
    let header_salt = r.array()?;
    let hlen = r.u16()? as usize;
    let enc_header = r.take(hlen)?;
    let auth_len = envelope.len() - r.remaining();
    let body = r.rest();
    Ok(Parsed {
        suite,
        prefix: &envelope[..prefix_len],
        initial,
        header_salt,
        enc_header,
        authenticated: &envelope[..auth_len],
        body,
    })
}

/// The plaintext ratchet header: the message salt, the Double Ratchet header,
/// and the SPQR header (message number and Braid message).
struct Header {
    salt: [u8; SALT_LEN],
    ec: EcHeader,
    pq_n: u32,
    scka: Msg,
}

impl Header {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(HEADER_VERSION)
            .raw(&self.salt)
            .raw(&self.ec.dh)
            .u32(self.ec.pn)
            .u32(self.ec.n)
            .u32(self.pq_n);
        self.scka.encode(&mut w);
        w.into_vec()
    }

    fn decode(bytes: &[u8], suite: Suite) -> Result<Self> {
        let mut r = Reader::new(bytes);
        ensure!(
            r.u8()? == HEADER_VERSION,
            Unsupported,
            "ic-ratchet: header version"
        );
        let h = Self {
            salt: r.array()?,
            ec: EcHeader {
                dh: r.vec(suite.ec_public_len())?,
                pn: r.u32()?,
                n: r.u32()?,
            },
            pq_n: r.u32()?,
            scka: Msg::decode(&mut r)?,
        };
        r.finish()?;
        Ok(h)
    }
}

/// The body AEAD's associated data: `CONCAT(AD, header)` with the envelope
/// prefix and the encrypted header as the header.
fn body_aad(ad: &[u8], authenticated: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.var(ad).raw(authenticated);
    w.into_vec()
}

fn pad(plaintext: &[u8]) -> SecretBytes {
    let len = (plaintext.len() + 1).div_ceil(PADDING_BLOCK) * PADDING_BLOCK;
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(plaintext);
    v.push(0x80);
    v.resize(len, 0);
    SecretBytes::new(v)
}

/// Remove ISO/IEC 7816-4 padding. Every byte is read whatever the
/// plaintext, so the time taken depends on the padded length (public) and
/// not on where the message ends.
fn unpad(mut padded: SecretBytes) -> Result<SecretBytes> {
    let mut end = 0usize;
    let mut marker = 0u8;
    let mut seen = 0usize;
    for (i, b) in padded.iter().enumerate().rev() {
        let v = *b as usize;
        // All ones if this byte is nonzero, else zero.
        let nonzero = ((v | v.wrapping_neg()) >> (usize::BITS - 1)).wrapping_neg();
        let take = nonzero & !seen;
        end = (end & !take) | (i & take);
        marker |= *b & (take as u8);
        seen |= nonzero;
    }
    ensure!(
        seen != 0 && marker == 0x80,
        MalformedEncoding,
        "ic-ratchet: padding"
    );
    padded.truncate(end);
    Ok(padded)
}

/// A Triple Ratchet session with one device of one identity.
///
/// Not `Clone`: a copy would be a second state that could reuse a message
/// key. Its only persistent form is the sealed blob [`Pending::commit`] hands
/// the app.
pub struct Session {
    suite: Suite,
    initiator: bool,
    local: IdentityPublic,
    local_device: DeviceId,
    remote: IdentityPublic,
    remote_device: DeviceId,
    generation: u64,
    base: [u8; 32],
    /// The initiator's prekey header, sent with every message until the first
    /// reply decrypts.
    initial: Option<Vec<u8>>,
    ec: EcRatchet,
    pq: Spqr,
}

impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Session")
            .field("suite", &self.suite)
            .field("remote", &self.remote)
            .field("remote_device", &self.remote_device)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Session {
    fn fork(&self) -> Self {
        Self {
            suite: self.suite,
            initiator: self.initiator,
            local: self.local.clone(),
            local_device: self.local_device,
            remote: self.remote.clone(),
            remote_device: self.remote_device,
            generation: self.generation,
            base: self.base,
            initial: self.initial.clone(),
            ec: self.ec.clone(),
            pq: self.pq.clone(),
        }
    }

    fn ad(&self) -> Vec<u8> {
        if self.initiator {
            associated_data(
                &self.local,
                self.local_device,
                &self.remote,
                self.remote_device,
            )
        } else {
            associated_data(
                &self.remote,
                self.remote_device,
                &self.local,
                self.local_device,
            )
        }
    }

    /// Start a session with the device a prekey bundle describes, under the
    /// default policy ([`SuitePolicy::CnsaFirst`]).
    ///
    /// Verifies the bundle's identity binding and every prekey signature
    /// before computing anything; refuses a KEM key failing FIPS 203's input
    /// check. The session is not stored yet: the first [`Session::encrypt`]'s
    /// commit stores it. Compare [`PrekeyBundle::identity`] with the identity
    /// you expect for the contact before you rely on the session.
    ///
    /// The bundle's suite must be the local identity's: a CNSA identity
    /// cannot start an X25519-suite session, nor the reverse
    /// ([`crate::SUITE_MISMATCH`]). To choose among a contact's bundles of
    /// several suites, use [`crate::select_bundle`] first.
    pub fn initiate(
        local: &Identity<'_>,
        local_device: DeviceId,
        bundle: &PrekeyBundle,
        rng: &mut dyn RandomSource,
    ) -> Result<Session> {
        Self::initiate_with_policy(SuitePolicy::default(), local, local_device, bundle, rng)
    }

    /// [`Session::initiate`] under `policy`. Under
    /// [`SuitePolicy::Cnsa2Exclusive`] an X25519-suite bundle is refused with
    /// [`crate::SUITE_REFUSED`] before anything else is checked.
    pub fn initiate_with_policy(
        policy: SuitePolicy,
        local: &Identity<'_>,
        local_device: DeviceId,
        bundle: &PrekeyBundle,
        rng: &mut dyn RandomSource,
    ) -> Result<Session> {
        policy.check(bundle.suite())?;
        policy.check(local.suite())?;
        let suite = local.suite();
        same_suite(suite, bundle.suite())?;
        let (hs, header): (Handshake, PrekeyHeader) =
            pqxdh::initiate(local, local_device, bundle, rng)?;
        let ec = EcRatchet::init_alice(
            suite,
            &hs.sk_ec,
            &bundle.signed_prekey.public,
            &hs.hk_a,
            &hs.nhk_b,
            rng,
        )?;
        let pq = Spqr::init(suite, &hs.sk_scka, true)?;
        let mut w = Writer::new();
        header.encode(&mut w);
        Ok(Session {
            suite,
            initiator: true,
            local: local.public().clone(),
            local_device,
            remote: bundle.identity.clone(),
            remote_device: bundle.device,
            generation: 0,
            base: header.base(),
            initial: Some(w.into_vec()),
            ec,
            pq,
        })
    }

    /// Accept the first message of a session another device started, under
    /// the default policy ([`SuitePolicy::CnsaFirst`]).
    ///
    /// Looks up the prekeys it names (an already-used one-time prekey is gone,
    /// so is refused), refuses a replayed initial message, runs PQXDH and
    /// decrypts. Nothing changes unless the returned value is committed; then
    /// the store loses the one-time prekeys used and remembers the message.
    /// An envelope of a suite other than the identity's and the store's is
    /// refused with [`crate::SUITE_MISMATCH`].
    pub fn accept<'s>(
        local: &Identity<'_>,
        store: &'s mut PrekeyStore,
        envelope: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<PendingAccept<'s>> {
        Self::accept_with_policy(SuitePolicy::default(), local, store, envelope, rng)
    }

    /// [`Session::accept`] under `policy`. Under
    /// [`SuitePolicy::Cnsa2Exclusive`] an X25519-suite initial message is
    /// refused with [`crate::SUITE_REFUSED`] before anything else is checked.
    pub fn accept_with_policy<'s>(
        policy: SuitePolicy,
        local: &Identity<'_>,
        store: &'s mut PrekeyStore,
        envelope: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<PendingAccept<'s>> {
        let mut r = Reader::new(envelope);
        let suite = read_envelope_head(&mut r)?;
        policy.check(suite)?;
        policy.check(local.suite())?;
        same_suite(local.suite(), suite)?;
        same_suite(store.suite(), suite)?;
        let parsed = parse(envelope)?;
        let header = parsed.initial.clone().ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: not an initial message"
        ))?;
        let (hs, spk_secret, spk_public) = pqxdh::respond(local, store, &header)?;
        let session = Session {
            suite,
            initiator: false,
            local: local.public().clone(),
            local_device: store.device,
            remote: header.sender.clone(),
            remote_device: header.sender_device,
            generation: 0,
            base: header.base(),
            initial: None,
            ec: EcRatchet::init_bob(
                suite,
                &hs.sk_ec,
                &spk_secret,
                &spk_public,
                &hs.hk_a,
                &hs.nhk_b,
            ),
            pq: Spqr::init(suite, &hs.sk_scka, false)?,
        };
        let (mut next, plaintext) = session.open(&parsed, rng)?;
        next.generation = 1;
        let next_store = store.consume(
            header.one_time_prekey_id,
            (header.kem_prekey_id, header.kem_kind),
            &header.base(),
        );
        let mut salts = [[0u8; SALT_LEN]; 2];
        rng.fill(&mut salts[0])?;
        rng.fill(&mut salts[1])?;
        Ok(PendingAccept {
            store,
            next_session: next,
            next_store,
            plaintext,
            salts,
        })
    }

    /// Encrypt one message. Returns the envelope inside a [`Pending`], whose
    /// only exit is `commit`.
    pub fn encrypt<'s>(
        &'s mut self,
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<Pending<'s, Vec<u8>>> {
        let mut next = self.fork();
        let suite = self.suite;
        let labels = suite.labels();
        // Double Ratchet section 6.5's TripleRatchetEncrypt.
        let (ec_header, hk, ec_mk) = next.ec.send_key()?;
        let (scka, pq_n, pq_mk) = next.pq.send_key(rng)?;
        let mk = kdf_hybrid(suite, &ec_mk, &pq_mk)?;
        let mut msg_salt = [0u8; SALT_LEN];
        rng.fill(&mut msg_salt)?;
        let header = Header {
            salt: msg_salt,
            ec: ec_header,
            pq_n,
            scka,
        };

        let mut w = Writer::new();
        w.u8(ENVELOPE_MAGIC).u8(suite.code());
        match &next.initial {
            Some(h) => {
                w.u8(KIND_INITIAL).raw(h);
            }
            None => {
                w.u8(KIND_RATCHET);
            }
        }
        let mut envelope = w.into_vec();
        let prefix_len = envelope.len();
        let mut header_salt = [0u8; SALT_LEN];
        rng.fill(&mut header_salt)?;
        let enc_header = seal_once(
            suite,
            &hk,
            &header_salt,
            labels.header,
            &envelope[..prefix_len],
            &header.encode(),
        )?;
        ensure!(
            enc_header.len() <= u16::MAX as usize,
            Internal,
            "ic-ratchet: header length"
        );
        envelope.extend_from_slice(&header_salt);
        envelope.extend_from_slice(&(enc_header.len() as u16).to_be_bytes());
        envelope.extend_from_slice(&enc_header);
        let aad = body_aad(&next.ad(), &envelope);
        let body = seal_once(suite, &mk, &msg_salt, labels.message, &aad, &pad(plaintext))?;
        envelope.extend_from_slice(&body);

        next.generation = next.generation.wrapping_add(1);
        let mut salt = [0u8; SALT_LEN];
        rng.fill(&mut salt)?;
        Ok(Pending {
            session: self,
            next,
            output: envelope,
            salt,
        })
    }

    /// Decrypt one message. Returns the plaintext inside a [`Pending`].
    ///
    /// Refuses, with the session unchanged: a message whose key was already
    /// used (a replay), one more than [`crate::MAX_SKIP`] ahead in its chain,
    /// one whose skipped key has expired, any altered byte, an initial
    /// message for another session, and an envelope of another suite
    /// ([`crate::SUITE_MISMATCH`]).
    pub fn decrypt<'s>(
        &'s mut self,
        envelope: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<Pending<'s, Plaintext>> {
        let mut r = Reader::new(envelope);
        same_suite(self.suite, read_envelope_head(&mut r)?)?;
        let parsed = parse(envelope)?;
        if let Some(h) = &parsed.initial {
            ensure!(
                !self.initiator && h.base() == self.base,
                InvalidParameter,
                "ic-ratchet: initial message for another session"
            );
        }
        let (mut next, plaintext) = self.open(&parsed, rng)?;
        next.generation = next.generation.wrapping_add(1);
        let mut salt = [0u8; SALT_LEN];
        rng.fill(&mut salt)?;
        Ok(Pending {
            session: self,
            next,
            output: plaintext,
            salt,
        })
    }

    /// Double Ratchet section 6.6's TripleRatchetDecrypt with section 4.6's
    /// header decryption, on a copy of the state.
    fn open(
        &self,
        parsed: &Parsed<'_>,
        rng: &mut dyn RandomSource,
    ) -> Result<(Session, Plaintext)> {
        let suite = self.suite;
        let labels = suite.labels();
        same_suite(suite, parsed.suite)?;
        let mut next = self.fork();
        let mut opened = None;
        for (hk, role) in next.ec.header_keys() {
            if let Ok(h) = open_once(
                suite,
                &hk,
                &parsed.header_salt,
                labels.header,
                parsed.prefix,
                parsed.enc_header,
            ) {
                opened = Some((h, hk, role));
                break;
            }
        }
        let (plain_header, hk, role): (SecretBytes, Key32, HeaderKeyRole) =
            opened.ok_or(ic_core::err!(
                AuthenticationFailed,
                "ic-ratchet: no header key opens the header"
            ))?;
        let header = Header::decode(&plain_header, suite)?;
        let ec_mk = next.ec.receive_key(&header.ec, &hk, role, rng)?;
        let pq_mk = next.pq.receive_key(&header.scka, header.pq_n)?;
        let mk = kdf_hybrid(suite, &ec_mk, &pq_mk)?;
        let aad = body_aad(&next.ad(), parsed.authenticated);
        let padded = open_once(suite, &mk, &header.salt, labels.message, &aad, parsed.body)?;
        let plaintext = unpad(padded)?;
        // The initiator stops prefixing the prekey header once a reply opens.
        if next.initiator {
            next.initial = None;
        }
        Ok((next, Plaintext(plaintext)))
    }

    /// The session's suite. Put [`Suite::id`] in the conversation's details
    /// so a person can see which suite protects it.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The session's suite as a machine-readable report: a diagnostic, with
    /// its reason and a recommendation, when the suite is the X25519
    /// fallback. [`SuiteReport::to_json`] gives it as JSON.
    pub fn suite_report(&self) -> SuiteReport {
        SuiteReport::for_suite(self.suite)
    }

    /// The remote identity this session is bound to.
    pub fn remote_identity(&self) -> &IdentityPublic {
        &self.remote
    }

    /// The remote device.
    pub fn remote_device(&self) -> DeviceId {
        self.remote_device
    }

    /// The local identity.
    pub fn local_identity(&self) -> &IdentityPublic {
        &self.local
    }

    /// The local device.
    pub fn local_device(&self) -> DeviceId {
        self.local_device
    }

    /// The session's base: equal to [`EnvelopeKind::Initial`]'s `base` for
    /// the initial messages that start it.
    pub fn base(&self) -> [u8; 32] {
        self.base
    }

    /// Committed changes so far. A blob with a lower generation than the
    /// app last stored is a rollback.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this side started the session.
    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    /// Whether the initiator is still waiting for the first reply.
    pub fn awaiting_reply(&self) -> bool {
        self.initial.is_some()
    }

    /// The SPQR epoch reached: how many ML-KEM Braid keys have been mixed in.
    pub fn post_quantum_epoch(&self) -> u64 {
        self.pq.epoch()
    }

    /// Double Ratchet steps taken on this side.
    pub fn ratchet_steps(&self) -> u32 {
        self.ec.step()
    }

    /// Stored skipped message keys, `(EC, SPQR)`.
    pub fn skipped_keys(&self) -> (usize, usize) {
        (self.ec.skipped_len(), self.pq.skipped_len())
    }

    fn encode(&self) -> SecretBytes {
        let mut w = Writer::new();
        w.u8(self.initiator as u8)
            .raw(&self.local.to_bytes())
            .u32(self.local_device.get())
            .raw(&self.remote.to_bytes())
            .u32(self.remote_device.get())
            .u64(self.generation)
            .raw(&self.base);
        match &self.initial {
            Some(h) => w.u8(1).var(h),
            None => w.u8(0),
        };
        self.ec.encode(&mut w);
        self.pq.encode(&mut w);
        w.into_secret()
    }

    /// The session's body; its suite travels in the blob's header, and both
    /// identities must be of it.
    fn decode(bytes: &[u8], suite: Suite) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let initiator = r.bool()?;
        let local = IdentityPublic::read(&mut r)?;
        same_suite(suite, local.suite())?;
        let local_device = DeviceId::read(&mut r)?;
        let remote = IdentityPublic::read(&mut r)?;
        same_suite(suite, remote.suite())?;
        let remote_device = DeviceId::read(&mut r)?;
        let generation = r.u64()?;
        let base = r.array()?;
        let initial = if r.bool()? {
            Some(r.var()?.to_vec())
        } else {
            None
        };
        let ec = EcRatchet::decode(&mut r, suite)?;
        let pq = Spqr::decode(&mut r, suite)?;
        r.finish()?;
        Ok(Self {
            suite,
            initiator,
            local,
            local_device,
            remote,
            remote_device,
            generation,
            base,
            initial,
            ec,
            pq,
        })
    }

    /// The session as a sealed blob, for an app that stores sessions outside
    /// a commit (an export). `commit` already hands the app this.
    pub fn to_blob(&self, key: &StateKey, rng: &mut dyn RandomSource) -> Result<Vec<u8>> {
        let mut salt = [0u8; SALT_LEN];
        rng.fill(&mut salt)?;
        seal_blob(key, BLOB_SESSION, self.suite, &salt, &self.encode())
    }

    /// A session from a blob made by `commit` or [`Session::to_blob`]. Refuses
    /// a blob under another key, of another kind, from another version, or
    /// altered at all.
    pub fn from_blob(key: &StateKey, blob: &[u8]) -> Result<Session> {
        Self::from_blob_with_policy(SuitePolicy::default(), key, blob)
    }

    /// [`Session::from_blob`] under `policy`: under
    /// [`SuitePolicy::Cnsa2Exclusive`] an X25519-suite session is refused with
    /// [`crate::SUITE_REFUSED`], so a stored fallback session cannot be
    /// resumed by a caller that has since gone exclusive.
    pub fn from_blob_with_policy(
        policy: SuitePolicy,
        key: &StateKey,
        blob: &[u8],
    ) -> Result<Session> {
        let suite = blob_suite(blob)?;
        policy.check(suite)?;
        let (suite, body) = open_blob(key, BLOB_SESSION, blob)?;
        Session::decode(&body, suite)
    }
}

impl PrekeyStore {
    /// The store as a sealed blob.
    pub fn to_blob(&self, key: &StateKey, rng: &mut dyn RandomSource) -> Result<Vec<u8>> {
        let mut salt = [0u8; SALT_LEN];
        rng.fill(&mut salt)?;
        let mut w = Writer::new();
        self.encode(&mut w);
        seal_blob(key, BLOB_PREKEYS, self.suite, &salt, &w.into_secret())
    }

    /// A store from its blob.
    pub fn from_blob(key: &StateKey, blob: &[u8]) -> Result<Self> {
        let (suite, body) = open_blob(key, BLOB_PREKEYS, blob)?;
        let mut r = Reader::new(&body);
        let s = PrekeyStore::decode(&mut r, suite)?;
        r.finish()?;
        Ok(s)
    }
}

fn blob_info(suite: Suite, kind: u8) -> &'static [u8] {
    if kind == BLOB_SESSION {
        suite.labels().state_session
    } else {
        suite.labels().state_prekeys
    }
}

fn seal_blob(
    key: &StateKey,
    kind: u8,
    suite: Suite,
    salt: &[u8; SALT_LEN],
    body: &[u8],
) -> Result<Vec<u8>> {
    let mut head = Vec::with_capacity(BLOB_HEAD_LEN + SALT_LEN);
    head.extend_from_slice(BLOB_MAGIC);
    head.extend_from_slice(&BLOB_VERSION.to_be_bytes());
    head.push(kind);
    head.push(suite.code());
    let sealed = seal_once(suite, &key.0, salt, blob_info(suite, kind), &head, body)?;
    head.extend_from_slice(salt);
    head.extend_from_slice(&sealed);
    Ok(head)
}

/// The suite a blob names, read without the key; for the policy check before
/// opening it.
fn blob_suite(blob: &[u8]) -> Result<Suite> {
    ensure!(
        blob.len() >= BLOB_HEAD_LEN,
        MalformedEncoding,
        "ic-ratchet: not a state blob"
    );
    Suite::from_code(blob[BLOB_HEAD_LEN - 1])
}

fn open_blob(key: &StateKey, kind: u8, blob: &[u8]) -> Result<(Suite, SecretBytes)> {
    let mut r = Reader::new(blob);
    ensure!(
        &r.array::<4>()? == BLOB_MAGIC,
        MalformedEncoding,
        "ic-ratchet: not a state blob"
    );
    let version = r.u16()?;
    ensure!(
        version == BLOB_VERSION,
        Unsupported,
        "ic-ratchet: state blob version"
    );
    ensure!(
        r.u8()? == kind,
        InvalidParameter,
        "ic-ratchet: state blob of another kind"
    );
    let suite = Suite::from_code(r.u8()?)?;
    let salt: [u8; SALT_LEN] = r.array()?;
    let body = open_once(
        suite,
        &key.0,
        &salt,
        blob_info(suite, kind),
        &blob[..BLOB_HEAD_LEN],
        r.rest(),
    )?;
    Ok((suite, body))
}

/// A computed next state and the output that must not escape before that
/// state is stored. Dropping it changes nothing.
pub struct Pending<'s, T> {
    session: &'s mut Session,
    next: Session,
    output: T,
    salt: [u8; SALT_LEN],
}

impl<T> core::fmt::Debug for Pending<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pending")
            .field("generation", &self.next.generation)
            .finish_non_exhaustive()
    }
}

impl<'s, T> Pending<'s, T> {
    /// Seal the next state, hand it to `persist`, and only if that succeeds
    /// install it in the session and release the output.
    pub fn commit<E>(
        self,
        key: &StateKey,
        persist: impl FnOnce(&[u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<T, CommitError<E>> {
        let blob = seal_blob(
            key,
            BLOB_SESSION,
            self.next.suite,
            &self.salt,
            &self.next.encode(),
        )
        .map_err(CommitError::Seal)?;
        persist(&blob).map_err(CommitError::Persist)?;
        *self.session = self.next;
        Ok(self.output)
    }
}

/// An accepted initial message: the new session, the store without the
/// one-time prekeys used, and the plaintext, released together by `commit`.
pub struct PendingAccept<'s> {
    store: &'s mut PrekeyStore,
    next_session: Session,
    next_store: PrekeyStore,
    plaintext: Plaintext,
    salts: [[u8; SALT_LEN]; 2],
}

impl core::fmt::Debug for PendingAccept<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingAccept").finish_non_exhaustive()
    }
}

impl<'s> PendingAccept<'s> {
    /// The identity that started the session, to check against the contact
    /// (and the sealed sender) before committing.
    pub fn remote_identity(&self) -> &IdentityPublic {
        &self.next_session.remote
    }

    /// The device that started the session.
    pub fn remote_device(&self) -> DeviceId {
        self.next_session.remote_device
    }

    /// The new session's suite.
    pub fn suite(&self) -> Suite {
        self.next_session.suite
    }

    /// The new session's suite report; see [`Session::suite_report`].
    pub fn suite_report(&self) -> SuiteReport {
        SuiteReport::for_suite(self.next_session.suite)
    }

    /// Seal the session and the store, hand both to `persist` (store them in
    /// one transaction), and only if that succeeds install the store and
    /// release the session and plaintext.
    pub fn commit<E>(
        self,
        key: &StateKey,
        persist: impl FnOnce(&[u8], &[u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<(Session, Plaintext), CommitError<E>> {
        let session_blob = seal_blob(
            key,
            BLOB_SESSION,
            self.next_session.suite,
            &self.salts[0],
            &self.next_session.encode(),
        )
        .map_err(CommitError::Seal)?;
        let mut w = Writer::new();
        self.next_store.encode(&mut w);
        let store_blob = seal_blob(
            key,
            BLOB_PREKEYS,
            self.next_store.suite,
            &self.salts[1],
            &w.into_secret(),
        )
        .map_err(CommitError::Seal)?;
        persist(&session_blob, &store_blob).map_err(CommitError::Persist)?;
        *self.store = self.next_store;
        Ok((self.next_session, self.plaintext))
    }
}
