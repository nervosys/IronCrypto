//! Prekeys, the bundles a server hands out, and the store a device keeps.
//!
//! Every prekey is signed by the identity's signing key (ECDSA P-384 for the
//! CNSA suite, Ed25519 for the X25519 suite) over a label, the device id, the
//! key id and the key (and, for KEM keys, whether it is one-time or
//! last-resort). PQXDH signs only the signed curve prekey and the KEM
//! prekeys; signing the one-time curve prekeys too keeps a server from
//! substituting them (PQXDH section 4.5's "weak forward secrecy" attack).
//!
//! A store, its prekeys and its identity are all of one [`Suite`].

use crate::identity::TYPE_MLKEM1024;
use crate::identity::{generate_dh, require_suite, verify_signature, Identity, IdentityPublic};
use crate::suite::{same_suite, Suite};
use crate::wire::{key32, Key32, Reader, SecretBytes, Writer};
use alloc::vec::Vec;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hpke::{mlkem1024_p384, xwing};
use ic_mlkem::kem1024 as kem;
use ic_mlkem::MlKem1024;

/// The most devices one identity may have (owner decision, 2026-12-03: one
/// primary and five linked). Policy for the app; recorded here so provisioning
/// and the app agree.
pub const MAX_DEVICES_PER_IDENTITY: usize = 6;

/// How many recent initial-message bases a store remembers, to refuse a
/// replayed initial message (PQXDH section 4.2).
pub const SEEN_INITIAL_CAPACITY: usize = 4096;

/// A device, numbered within its identity. Never zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DeviceId(u32);

impl DeviceId {
    /// A device id; zero is refused.
    pub fn new(id: u32) -> Result<Self> {
        ensure!(id != 0, InvalidParameter, "ic-ratchet: device id zero");
        Ok(Self(id))
    }

    /// The number.
    pub fn get(self) -> u32 {
        self.0
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        let v = r.u32()?;
        ensure!(v != 0, MalformedEncoding, "ic-ratchet: device id zero");
        Ok(Self(v))
    }
}

/// Whether a KEM prekey is one-time or the last-resort key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KemPrekeyKind {
    /// Used for one session, then deleted.
    OneTime = 1,
    /// Used when no one-time KEM prekey is left; rotated with the signed
    /// prekey.
    LastResort = 2,
}

impl KemPrekeyKind {
    pub(crate) fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::OneTime),
            2 => Ok(Self::LastResort),
            _ => Err(ic_core::err!(
                MalformedEncoding,
                "ic-ratchet: KEM prekey kind"
            )),
        }
    }
}

fn ec_message(suite: Suite, one_time: bool, device: DeviceId, id: u32, public: &[u8]) -> Vec<u8> {
    let labels = suite.labels();
    let label = if one_time {
        labels.prekey_one_time
    } else {
        labels.prekey_signed
    };
    let mut w = Writer::new();
    w.raw(label)
        .u32(device.0)
        .u32(id)
        .u8(suite.type_agree())
        .raw(public);
    w.into_vec()
}

fn kem_message(suite: Suite, device: DeviceId, id: u32, kind: KemPrekeyKind, ek: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(suite.labels().prekey_kem)
        .u32(device.0)
        .u32(id)
        .u8(kind as u8)
        .u8(TYPE_MLKEM1024)
        .raw(ek);
    w.into_vec()
}

fn mailbox_message(suite: Suite, device: DeviceId, id: u32, pk: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(suite.labels().mailbox).u32(device.0).u32(id).raw(pk);
    w.into_vec()
}

/// A signed curve prekey's public half, as published: a P-384 key (SEC1
/// uncompressed) or an X25519 key, and the identity's signature.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EcPrekeyPublic {
    /// The key's id on its device.
    pub id: u32,
    /// The public key: 97 bytes (P-384) or 32 (X25519).
    pub public: Vec<u8>,
    /// The identity's signature: 96 bytes (ECDSA P-384 `r || s`) or 64
    /// (Ed25519).
    pub signature: Vec<u8>,
}

impl EcPrekeyPublic {
    pub(crate) const fn encoded_len(suite: Suite) -> usize {
        4 + suite.ec_public_len() + suite.signature_len()
    }

    fn encode(&self, w: &mut Writer) {
        w.u32(self.id).raw(&self.public).raw(&self.signature);
    }

    fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        Ok(Self {
            id: r.u32()?,
            public: r.vec(suite.ec_public_len())?,
            signature: r.vec(suite.signature_len())?,
        })
    }

    pub(crate) fn verify(
        &self,
        identity: &IdentityPublic,
        device: DeviceId,
        one_time: bool,
    ) -> Result<()> {
        let suite = identity.suite();
        ensure!(
            self.public.len() == suite.ec_public_len(),
            AuthenticationFailed,
            "ic-ratchet: prekey length"
        );
        verify_signature(
            suite,
            identity.signing_key(),
            &ec_message(suite, one_time, device, self.id, &self.public),
            &self.signature,
        )
    }
}

/// A signed ML-KEM-1024 prekey's public half, as published.
#[derive(Clone, PartialEq, Eq)]
pub struct KemPrekeyPublic {
    /// The key's id on its device.
    pub id: u32,
    /// One-time or last-resort.
    pub kind: KemPrekeyKind,
    /// The encapsulation key, FIPS 203 encoding.
    pub public: Vec<u8>,
    /// The identity's signature.
    pub signature: Vec<u8>,
}

impl core::fmt::Debug for KemPrekeyPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KemPrekeyPublic")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl KemPrekeyPublic {
    const fn encoded_len(suite: Suite) -> usize {
        4 + 1 + kem::ENCAPS_KEY_LEN + suite.signature_len()
    }

    fn encode(&self, w: &mut Writer) {
        w.u32(self.id)
            .u8(self.kind as u8)
            .raw(&self.public)
            .raw(&self.signature);
    }

    fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        Ok(Self {
            id: r.u32()?,
            kind: KemPrekeyKind::from_u8(r.u8()?)?,
            public: r.vec(kem::ENCAPS_KEY_LEN)?,
            signature: r.vec(suite.signature_len())?,
        })
    }

    pub(crate) fn verify(&self, identity: &IdentityPublic, device: DeviceId) -> Result<()> {
        let suite = identity.suite();
        verify_signature(
            suite,
            identity.signing_key(),
            &kem_message(suite, device, self.id, self.kind, &self.public),
            &self.signature,
        )
    }
}

/// A device's sealed-sender mailbox key, signed by its identity:
/// MLKEM1024-P384 for the CNSA suite, X-Wing for the X25519 suite.
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxPublic {
    /// The suite, which fixes the KEM.
    pub suite: Suite,
    /// The device it belongs to.
    pub device: DeviceId,
    /// The key's id on its device.
    pub id: u32,
    /// The encapsulation key.
    pub public: Vec<u8>,
    /// The identity's signature.
    pub signature: Vec<u8>,
}

impl core::fmt::Debug for MailboxPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MailboxPublic")
            .field("suite", &self.suite)
            .field("device", &self.device)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl MailboxPublic {
    /// Encoded length for `suite`.
    pub const fn encoded_len(suite: Suite) -> usize {
        1 + 4 + 4 + suite.mailbox_ek_len() + suite.signature_len()
    }

    /// Parse: `u8 suite code || u32 device || u32 id || key || signature`.
    /// The signature is checked by [`MailboxPublic::verify`], which
    /// `sealed::seal` calls.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let suite = Suite::from_code(r.u8()?)?;
        let m = Self {
            suite,
            device: DeviceId::read(&mut r)?,
            id: r.u32()?,
            public: r.vec(suite.mailbox_ek_len())?,
            signature: r.vec(suite.signature_len())?,
        };
        r.finish()?;
        Ok(m)
    }

    /// The encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.suite.code())
            .u32(self.device.0)
            .u32(self.id)
            .raw(&self.public)
            .raw(&self.signature);
        w.into_vec()
    }

    /// Check the signature by `identity`, whose suite must be the key's.
    pub fn verify(&self, identity: &IdentityPublic) -> Result<()> {
        same_suite(identity.suite(), self.suite)?;
        verify_signature(
            self.suite,
            identity.signing_key(),
            &mailbox_message(self.suite, self.device, self.id, &self.public),
            &self.signature,
        )
    }
}

/// What a server hands a sender: one device's prekeys, at most one of each.
///
/// The byte layout is fixed so that a server can assemble a bundle from the
/// parts of a [`PrekeyPublication`] without this library. With `S` the
/// suite's signature (96 bytes ECDSA P-384, 64 Ed25519) and `K` its curve key
/// (97 bytes P-384, 32 X25519):
///
/// ```text
/// u8 version = 1
/// identity        IdentityPublic, starting with its u8 suite code
/// device          u32
/// signed prekey   u32 id, K-byte key, S-byte signature
/// u8 0 | u8 1 then one-time prekey: u32 id, K-byte key, S-byte signature
/// KEM prekey      u32 id, u8 kind (1 one-time, 2 last-resort), 1568-byte key,
///                 S-byte signature
/// ```
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrekeyBundle {
    pub(crate) identity: IdentityPublic,
    pub(crate) device: DeviceId,
    pub(crate) signed_prekey: EcPrekeyPublic,
    pub(crate) one_time_prekey: Option<EcPrekeyPublic>,
    pub(crate) kem_prekey: KemPrekeyPublic,
}

impl PrekeyBundle {
    /// Assemble a bundle from published parts. Nothing is verified here;
    /// `Session::initiate` verifies everything before using any of it.
    pub fn new(
        identity: IdentityPublic,
        device: DeviceId,
        signed_prekey: EcPrekeyPublic,
        one_time_prekey: Option<EcPrekeyPublic>,
        kem_prekey: KemPrekeyPublic,
    ) -> Self {
        Self {
            identity,
            device,
            signed_prekey,
            one_time_prekey,
            kem_prekey,
        }
    }

    /// Parse (the identity's binding signature is verified here; the prekey
    /// signatures in `Session::initiate`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        ensure!(r.u8()? == 1, Unsupported, "ic-ratchet: bundle version");
        let identity = IdentityPublic::read(&mut r)?;
        let suite = identity.suite();
        let device = DeviceId::read(&mut r)?;
        let signed_prekey = EcPrekeyPublic::decode(&mut r, suite)?;
        let one_time_prekey = if r.bool()? {
            Some(EcPrekeyPublic::decode(&mut r, suite)?)
        } else {
            None
        };
        let kem_prekey = KemPrekeyPublic::decode(&mut r, suite)?;
        r.finish()?;
        Ok(Self {
            identity,
            device,
            signed_prekey,
            one_time_prekey,
            kem_prekey,
        })
    }

    /// The encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(1).raw(&self.identity.to_bytes()).u32(self.device.0);
        self.signed_prekey.encode(&mut w);
        match &self.one_time_prekey {
            Some(p) => {
                w.u8(1);
                p.encode(&mut w);
            }
            None => {
                w.u8(0);
            }
        }
        self.kem_prekey.encode(&mut w);
        w.into_vec()
    }

    /// The identity the bundle claims. Compare it with the contact's known
    /// identity before trusting a session built on it.
    pub fn identity(&self) -> &IdentityPublic {
        &self.identity
    }

    /// The bundle's suite: its identity's.
    pub fn suite(&self) -> Suite {
        self.identity.suite()
    }

    /// The device the bundle is for.
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Verify the identity binding and every prekey signature.
    pub(crate) fn verify(&self) -> Result<()> {
        // Re-verify the binding even though from_bytes did: a bundle built
        // with `new` has not been through it.
        IdentityPublic::from_bytes(&self.identity.to_bytes())?;
        self.signed_prekey
            .verify(&self.identity, self.device, false)?;
        if let Some(opk) = &self.one_time_prekey {
            opk.verify(&self.identity, self.device, true)?;
        }
        self.kem_prekey.verify(&self.identity, self.device)
    }
}

/// Everything a device uploads: its identity and every public prekey.
#[derive(Clone, Debug)]
pub struct PrekeyPublication {
    /// The identity.
    pub identity: IdentityPublic,
    /// The device.
    pub device: DeviceId,
    /// The current signed curve prekey.
    pub signed_prekey: Option<EcPrekeyPublic>,
    /// The one-time curve prekeys.
    pub one_time_prekeys: Vec<EcPrekeyPublic>,
    /// The one-time ML-KEM-1024 prekeys.
    pub kem_one_time_prekeys: Vec<KemPrekeyPublic>,
    /// The current last-resort ML-KEM-1024 prekey.
    pub kem_last_resort_prekey: Option<KemPrekeyPublic>,
    /// The current mailbox key.
    pub mailbox: Option<MailboxPublic>,
}

#[derive(Clone)]
pub(crate) struct EcPrekey {
    pub(crate) public: EcPrekeyPublic,
    pub(crate) secret: SecretBytes,
}

#[derive(Clone)]
pub(crate) struct KemPrekey {
    pub(crate) public: KemPrekeyPublic,
    pub(crate) dk: SecretBytes,
}

#[derive(Clone)]
pub(crate) struct MailboxKey {
    pub(crate) public: MailboxPublic,
    pub(crate) seed: Key32,
}

/// A device's private prekeys, and the bases of initial messages it has
/// accepted.
///
/// Generation methods change the store in place; store it (with
/// [`PrekeyStore::to_blob`]) before uploading what they made. Accepting an
/// initial message does not change it: `Session::accept` returns the next
/// store, with the one-time prekeys deleted, inside a `PendingAccept`.
#[derive(Clone)]
pub struct PrekeyStore {
    pub(crate) suite: Suite,
    pub(crate) device: DeviceId,
    next_id: u32,
    pub(crate) signed: Vec<EcPrekey>,
    pub(crate) one_time: Vec<EcPrekey>,
    pub(crate) kem_one_time: Vec<KemPrekey>,
    pub(crate) kem_last_resort: Vec<KemPrekey>,
    pub(crate) mailbox: Vec<MailboxKey>,
    pub(crate) seen: Vec<[u8; 32]>,
}

impl core::fmt::Debug for PrekeyStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrekeyStore")
            .field("suite", &self.suite)
            .field("device", &self.device)
            .field("signed", &self.signed.len())
            .field("one_time", &self.one_time.len())
            .field("kem_one_time", &self.kem_one_time.len())
            .field("kem_last_resort", &self.kem_last_resort.len())
            .finish_non_exhaustive()
    }
}

impl PrekeyStore {
    /// An empty store for `device`, of the default suite (CNSA 2.0).
    pub fn new(device: DeviceId) -> Self {
        Self::with_suite(Suite::DEFAULT, device)
    }

    /// An empty store of `suite` for `device`. Only an identity of `suite`
    /// can fill it.
    pub fn with_suite(suite: Suite, device: DeviceId) -> Self {
        Self {
            suite,
            device,
            next_id: 1,
            signed: Vec::new(),
            one_time: Vec::new(),
            kem_one_time: Vec::new(),
            kem_last_resort: Vec::new(),
            mailbox: Vec::new(),
            seen: Vec::new(),
        }
    }

    /// The device this store belongs to.
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// The store's suite.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    fn take_id(&mut self) -> Result<u32> {
        let id = self.next_id;
        ensure!(
            id != u32::MAX,
            CounterExhausted,
            "ic-ratchet: prekey ids exhausted"
        );
        self.next_id += 1;
        Ok(id)
    }

    fn ec_prekey(
        &mut self,
        identity: &Identity<'_>,
        one_time: bool,
        rng: &mut dyn RandomSource,
    ) -> Result<EcPrekey> {
        require_suite(self.suite, identity.public())?;
        let id = self.take_id()?;
        let (secret, public) = generate_dh(self.suite, rng)?;
        let signature = identity.sign(
            &ec_message(self.suite, one_time, self.device, id, &public),
            rng,
        )?;
        Ok(EcPrekey {
            public: EcPrekeyPublic {
                id,
                public,
                signature,
            },
            secret,
        })
    }

    fn kem_prekey(
        &mut self,
        identity: &Identity<'_>,
        kind: KemPrekeyKind,
        rng: &mut dyn RandomSource,
    ) -> Result<KemPrekey> {
        require_suite(self.suite, identity.public())?;
        let id = self.take_id()?;
        let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
        let mut dk = Zeroizing::new([0u8; kem::DECAPS_KEY_LEN]);
        MlKem1024::keygen(rng, &mut ek, &mut dk)?;
        let signature = identity.sign(&kem_message(self.suite, self.device, id, kind, &ek), rng)?;
        Ok(KemPrekey {
            public: KemPrekeyPublic {
                id,
                kind,
                public: ek.to_vec(),
                signature,
            },
            dk: SecretBytes::from_slice(&dk[..]),
        })
    }

    /// Make a new signed curve prekey, the one bundles use from now on. The
    /// previous ones stay until [`Self::retire_signed_prekeys`], to accept
    /// initial messages already in flight. Returns its id. An identity of
    /// another suite is refused with [`crate::SUITE_MISMATCH`].
    pub fn generate_signed_prekey(
        &mut self,
        identity: &Identity<'_>,
        rng: &mut dyn RandomSource,
    ) -> Result<u32> {
        let k = self.ec_prekey(identity, false, rng)?;
        let id = k.public.id;
        self.signed.push(k);
        Ok(id)
    }

    /// Make `count` one-time curve prekeys.
    pub fn generate_one_time_prekeys(
        &mut self,
        identity: &Identity<'_>,
        count: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<()> {
        for _ in 0..count {
            let k = self.ec_prekey(identity, true, rng)?;
            self.one_time.push(k);
        }
        Ok(())
    }

    /// Make `count` one-time ML-KEM-1024 prekeys.
    pub fn generate_kem_prekeys(
        &mut self,
        identity: &Identity<'_>,
        count: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<()> {
        for _ in 0..count {
            let k = self.kem_prekey(identity, KemPrekeyKind::OneTime, rng)?;
            self.kem_one_time.push(k);
        }
        Ok(())
    }

    /// Make a new last-resort ML-KEM-1024 prekey, current from now on.
    pub fn generate_last_resort_kem_prekey(
        &mut self,
        identity: &Identity<'_>,
        rng: &mut dyn RandomSource,
    ) -> Result<u32> {
        let k = self.kem_prekey(identity, KemPrekeyKind::LastResort, rng)?;
        let id = k.public.id;
        self.kem_last_resort.push(k);
        Ok(id)
    }

    /// Make a new sealed-sender mailbox key, current from now on:
    /// MLKEM1024-P384 for the CNSA suite, X-Wing for the X25519 suite.
    pub fn generate_mailbox_key(
        &mut self,
        identity: &Identity<'_>,
        rng: &mut dyn RandomSource,
    ) -> Result<u32> {
        require_suite(self.suite, identity.public())?;
        let id = self.take_id()?;
        let mut seed = key32();
        let pk = match self.suite {
            Suite::Cnsa2 => {
                let mut pk = [0u8; mlkem1024_p384::ENCAPS_KEY_LEN];
                mlkem1024_p384::generate_key_pair(rng, &mut seed, &mut pk)?;
                pk.to_vec()
            }
            Suite::X25519 => {
                let mut pk = [0u8; xwing::ENCAPS_KEY_LEN];
                xwing::generate_key_pair(rng, &mut seed, &mut pk)?;
                pk.to_vec()
            }
        };
        let signature = identity.sign(&mailbox_message(self.suite, self.device, id, &pk), rng)?;
        self.mailbox.push(MailboxKey {
            public: MailboxPublic {
                suite: self.suite,
                device: self.device,
                id,
                public: pk,
                signature,
            },
            seed,
        });
        Ok(id)
    }

    /// Delete every signed curve prekey, last-resort KEM prekey and mailbox
    /// key except the newest `keep` of each, for forward secrecy once their
    /// grace period has passed. Remembered initial-message bases go too: a
    /// replay of one needs a signed prekey that no longer exists.
    pub fn retire_signed_prekeys(&mut self, keep: usize) {
        let keep = keep.max(1);
        fn trim<T>(v: &mut Vec<T>, keep: usize) {
            if v.len() > keep {
                let n = v.len() - keep;
                v.drain(..n);
            }
        }
        let before = self.signed.len();
        trim(&mut self.signed, keep);
        trim(&mut self.kem_last_resort, keep);
        trim(&mut self.mailbox, keep);
        if self.signed.len() != before {
            self.seen.clear();
        }
    }

    /// Everything to upload.
    pub fn publication(&self, identity: &IdentityPublic) -> PrekeyPublication {
        PrekeyPublication {
            identity: identity.clone(),
            device: self.device,
            signed_prekey: self.signed.last().map(|k| k.public.clone()),
            one_time_prekeys: self.one_time.iter().map(|k| k.public.clone()).collect(),
            kem_one_time_prekeys: self.kem_one_time.iter().map(|k| k.public.clone()).collect(),
            kem_last_resort_prekey: self.kem_last_resort.last().map(|k| k.public.clone()),
            mailbox: self.mailbox.last().map(|k| k.public.clone()),
        }
    }

    /// A bundle as a server would assemble it from [`Self::publication`],
    /// taking the first one-time keys; for tests and for peer-to-peer setup
    /// without a server. It does not delete what it hands out.
    pub fn bundle(&self, identity: &IdentityPublic, with_one_time: bool) -> Result<PrekeyBundle> {
        require_suite(self.suite, identity)?;
        let spk = self.signed.last().ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: no signed prekey"
        ))?;
        let kem = if with_one_time {
            self.kem_one_time.first()
        } else {
            None
        }
        .or(self.kem_last_resort.last())
        .ok_or(ic_core::err!(InvalidParameter, "ic-ratchet: no KEM prekey"))?;
        Ok(PrekeyBundle {
            identity: identity.clone(),
            device: self.device,
            signed_prekey: spk.public.clone(),
            one_time_prekey: if with_one_time {
                self.one_time.first().map(|k| k.public.clone())
            } else {
                None
            },
            kem_prekey: kem.public.clone(),
        })
    }

    /// The number of one-time curve and KEM prekeys left, so the app knows
    /// when to make more.
    pub fn one_time_remaining(&self) -> (usize, usize) {
        (self.one_time.len(), self.kem_one_time.len())
    }

    pub(crate) fn find_signed(&self, id: u32) -> Option<&EcPrekey> {
        self.signed.iter().find(|k| k.public.id == id)
    }

    pub(crate) fn find_one_time(&self, id: u32) -> Option<&EcPrekey> {
        self.one_time.iter().find(|k| k.public.id == id)
    }

    pub(crate) fn find_kem(&self, id: u32, kind: KemPrekeyKind) -> Option<&KemPrekey> {
        match kind {
            KemPrekeyKind::OneTime => self.kem_one_time.iter().find(|k| k.public.id == id),
            KemPrekeyKind::LastResort => self.kem_last_resort.iter().find(|k| k.public.id == id),
        }
    }

    pub(crate) fn find_mailbox(&self, id: u32) -> Option<&MailboxKey> {
        self.mailbox.iter().find(|k| k.public.id == id)
    }

    /// The store after an initial message using these keys was accepted:
    /// one-time keys deleted, the base remembered.
    pub(crate) fn consume(
        &self,
        one_time: Option<u32>,
        kem: (u32, KemPrekeyKind),
        base: &[u8; 32],
    ) -> Self {
        let mut next = self.clone();
        if let Some(id) = one_time {
            next.one_time.retain(|k| k.public.id != id);
        }
        if kem.1 == KemPrekeyKind::OneTime {
            next.kem_one_time.retain(|k| k.public.id != kem.0);
        }
        if next.seen.len() >= SEEN_INITIAL_CAPACITY {
            next.seen.remove(0);
        }
        next.seen.push(*base);
        next
    }

    pub(crate) fn has_seen(&self, base: &[u8; 32]) -> bool {
        self.seen.iter().any(|b| b == base)
    }

    /// The store's body; its suite travels in the blob's header.
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u32(self.device.0).u32(self.next_id);
        for list in [&self.signed, &self.one_time] {
            w.u32(list.len() as u32);
            for k in list.iter() {
                k.public.encode(w);
                w.raw(&k.secret);
            }
        }
        for list in [&self.kem_one_time, &self.kem_last_resort] {
            w.u32(list.len() as u32);
            for k in list.iter() {
                k.public.encode(w);
                w.raw(&k.dk);
            }
        }
        w.u32(self.mailbox.len() as u32);
        for k in &self.mailbox {
            w.u32(k.public.id)
                .raw(&k.public.public)
                .raw(&k.public.signature)
                .raw(&k.seed[..]);
        }
        w.u32(self.seen.len() as u32);
        for b in &self.seen {
            w.raw(b);
        }
    }

    pub(crate) fn decode(r: &mut Reader<'_>, suite: Suite) -> Result<Self> {
        let device = DeviceId::read(r)?;
        let next_id = r.u32()?;
        let ec = |r: &mut Reader<'_>| -> Result<Vec<EcPrekey>> {
            let n = r.count(EcPrekeyPublic::encoded_len(suite) + suite.ec_secret_len())?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(EcPrekey {
                    public: EcPrekeyPublic::decode(r, suite)?,
                    secret: r.secret(suite.ec_secret_len())?,
                });
            }
            Ok(v)
        };
        let signed = ec(r)?;
        let one_time = ec(r)?;
        let kemf = |r: &mut Reader<'_>| -> Result<Vec<KemPrekey>> {
            let n = r.count(KemPrekeyPublic::encoded_len(suite) + kem::DECAPS_KEY_LEN)?;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(KemPrekey {
                    public: KemPrekeyPublic::decode(r, suite)?,
                    dk: r.secret(kem::DECAPS_KEY_LEN)?,
                });
            }
            Ok(v)
        };
        let kem_one_time = kemf(r)?;
        let kem_last_resort = kemf(r)?;
        let n = r.count(4 + suite.mailbox_ek_len() + suite.signature_len() + 32)?;
        let mut mailbox = Vec::with_capacity(n);
        for _ in 0..n {
            mailbox.push(MailboxKey {
                public: MailboxPublic {
                    suite,
                    device,
                    id: r.u32()?,
                    public: r.vec(suite.mailbox_ek_len())?,
                    signature: r.vec(suite.signature_len())?,
                },
                seed: r.key()?,
            });
        }
        let n = r.count(32)?;
        ensure!(
            n <= SEEN_INITIAL_CAPACITY,
            MalformedEncoding,
            "ic-ratchet: seen count"
        );
        let mut seen = Vec::with_capacity(n);
        for _ in 0..n {
            seen.push(r.array()?);
        }
        Ok(Self {
            suite,
            device,
            next_id,
            signed,
            one_time,
            kem_one_time,
            kem_last_resort,
            mailbox,
            seen,
        })
    }
}
