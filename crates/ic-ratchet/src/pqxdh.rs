//! PQXDH: Signal's "The PQXDH Key Agreement Protocol", revision 3
//! (2023-05-24, last updated 2024-01-23; public domain), sections 3.3 and
//! 3.4, with the deviations listed in the crate documentation: separate
//! Ed25519 and X25519 identity keys, signed one-time prekeys, the transcript
//! hash in `KDF`'s info, and device ids alongside identities.

use crate::identity::{dh, generate_dh, Identity, IdentityPublic, TYPE_MLKEM1024, TYPE_X25519};
use crate::kdf::{pqxdh_kdf, split_sk, AD_LABEL};
use crate::prekey::{DeviceId, KemPrekeyKind, PrekeyBundle, PrekeyStore};
use crate::wire::{Key32, Reader, Writer};
use alloc::vec::Vec;
use ic_core::traits::internal::Digest;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroizing};
use ic_hash::Sha256;
use ic_mlkem::kem1024 as kem;
use ic_mlkem::MlKem1024;

/// The prekey part of an initial message: who is starting the session, with
/// which of the recipient's prekeys, and the KEM ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PrekeyHeader {
    pub(crate) sender: IdentityPublic,
    pub(crate) sender_device: DeviceId,
    pub(crate) recipient_device: DeviceId,
    pub(crate) ephemeral: [u8; 32],
    pub(crate) signed_prekey_id: u32,
    pub(crate) one_time_prekey_id: Option<u32>,
    pub(crate) kem_prekey_id: u32,
    pub(crate) kem_kind: KemPrekeyKind,
    pub(crate) ciphertext: Vec<u8>,
}

impl PrekeyHeader {
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.raw(&self.sender.to_bytes())
            .u32(self.sender_device.get())
            .u32(self.recipient_device.get())
            .raw(&self.ephemeral)
            .u32(self.signed_prekey_id);
        match self.one_time_prekey_id {
            Some(id) => w.u8(1).u32(id),
            None => w.u8(0),
        };
        w.u32(self.kem_prekey_id)
            .u8(self.kem_kind as u8)
            .raw(&self.ciphertext);
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let sender = IdentityPublic::from_bytes(r.take(IdentityPublic::LEN)?)?;
        let sender_device = DeviceId::read(r)?;
        let recipient_device = DeviceId::read(r)?;
        let ephemeral = r.array()?;
        let signed_prekey_id = r.u32()?;
        let one_time_prekey_id = if r.bool()? { Some(r.u32()?) } else { None };
        let kem_prekey_id = r.u32()?;
        let kem_kind = KemPrekeyKind::from_u8(r.u8()?)?;
        let ciphertext = r.take(kem::CIPHERTEXT_LEN)?.to_vec();
        Ok(Self {
            sender,
            sender_device,
            recipient_device,
            ephemeral,
            signed_prekey_id,
            one_time_prekey_id,
            kem_prekey_id,
            kem_kind,
            ciphertext,
        })
    }

    /// The initial message's base: `SHA-256(EK_A || CT)`. It names the
    /// session the message starts, for routing and for replay refusal.
    pub(crate) fn base(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"IronCrypto-ic-ratchet-v1 base");
        h.update(&self.ephemeral);
        h.update(&self.ciphertext);
        let mut out = [0u8; 32];
        out.copy_from_slice(h.finalize().as_ref());
        out
    }
}

/// What both sides hold after PQXDH: the Triple Ratchet's initial secrets.
/// (The associated data is recomputed from the session's identities by
/// [`associated_data`].)
pub(crate) struct Handshake {
    pub(crate) sk_ec: Key32,
    pub(crate) sk_scka: Key32,
    pub(crate) hk_a: Key32,
    pub(crate) nhk_b: Key32,
}

/// The public inputs the transcript hash covers.
pub(crate) struct Transcript<'a> {
    pub(crate) alice: &'a IdentityPublic,
    pub(crate) alice_device: DeviceId,
    pub(crate) bob: &'a IdentityPublic,
    pub(crate) bob_device: DeviceId,
    pub(crate) signed_prekey: (u32, &'a [u8; 32]),
    pub(crate) one_time_prekey: Option<(u32, &'a [u8; 32])>,
    pub(crate) kem_prekey: (u32, KemPrekeyKind, &'a [u8]),
    pub(crate) ciphertext: &'a [u8],
    pub(crate) ephemeral: &'a [u8; 32],
}

impl Transcript<'_> {
    /// `TH`: SHA-256 over every public value of the handshake, each field
    /// fixed-length or length-prefixed, so no two transcripts collide by
    /// shifting bytes between fields.
    pub(crate) fn hash(&self) -> [u8; 32] {
        let mut w = Writer::new();
        w.raw(b"IronCrypto-ic-ratchet-v1 transcript");
        self.alice.encode_keys(&mut w);
        w.u32(self.alice_device.get());
        self.bob.encode_keys(&mut w);
        w.u32(self.bob_device.get());
        w.u32(self.signed_prekey.0)
            .u8(TYPE_X25519)
            .raw(self.signed_prekey.1);
        match self.one_time_prekey {
            Some((id, k)) => w.u8(1).u32(id).u8(TYPE_X25519).raw(k),
            None => w.u8(0),
        };
        w.u32(self.kem_prekey.0)
            .u8(self.kem_prekey.1 as u8)
            .u8(TYPE_MLKEM1024)
            .var(self.kem_prekey.2)
            .var(self.ciphertext)
            .u8(TYPE_X25519)
            .raw(self.ephemeral);
        let mut h = Sha256::new();
        h.update(&w.into_vec());
        let mut out = [0u8; 32];
        out.copy_from_slice(h.finalize().as_ref());
        out
    }
}

/// `AD`: both identities, both keys each, and both devices, initiator first.
pub(crate) fn associated_data(
    alice: &IdentityPublic,
    alice_device: DeviceId,
    bob: &IdentityPublic,
    bob_device: DeviceId,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(AD_LABEL);
    alice.encode_keys(&mut w);
    w.u32(alice_device.get());
    bob.encode_keys(&mut w);
    w.u32(bob_device.get());
    w.into_vec()
}

fn finish(dhs: &[&Key32], ss: &Key32, transcript: &Transcript<'_>) -> Result<Handshake> {
    let mut km: Vec<&[u8]> = dhs.iter().map(|k| &k[..]).collect();
    km.push(&ss[..]);
    let sk = pqxdh_kdf(&km, &transcript.hash())?;
    let [sk_ec, sk_scka, hk_a, nhk_b] = split_sk(&sk)?;
    Ok(Handshake {
        sk_ec,
        sk_scka,
        hk_a,
        nhk_b,
    })
}

/// Section 3.3, Alice's side: verify the bundle, then compute.
pub(crate) fn initiate(
    alice: &Identity<'_>,
    alice_device: DeviceId,
    bundle: &PrekeyBundle,
    rng: &mut dyn RandomSource,
) -> Result<(Handshake, PrekeyHeader)> {
    // Every signature first, before any secret is computed from the bundle.
    bundle.verify()?;
    ensure!(
        !(alice.public().same_keys(&bundle.identity) && alice_device == bundle.device),
        InvalidParameter,
        "ic-ratchet: a device cannot start a session with itself"
    );
    let mut ek = [0u8; kem::ENCAPS_KEY_LEN];
    ensure!(
        bundle.kem_prekey.public.len() == kem::ENCAPS_KEY_LEN,
        MalformedEncoding,
        "ic-ratchet: KEM prekey length"
    );
    ek.copy_from_slice(&bundle.kem_prekey.public);
    let mut ct = [0u8; kem::CIPHERTEXT_LEN];
    let mut ss = Zeroizing::new([0u8; 32]);
    // Performs FIPS 203 section 7.2's modulus check on the key.
    MlKem1024::encapsulate(rng, &ek, &mut ct, &mut ss)?;

    let (ek_secret, ek_public) = generate_dh(rng)?;
    let spk = &bundle.signed_prekey.public;
    let dh1 = alice.agree(spk)?;
    let dh2 = dh(&ek_secret, bundle.identity.x25519())?;
    let dh3 = dh(&ek_secret, spk)?;
    let dh4 = match &bundle.one_time_prekey {
        Some(opk) => Some(dh(&ek_secret, &opk.public)?),
        None => None,
    };
    let transcript = Transcript {
        alice: alice.public(),
        alice_device,
        bob: &bundle.identity,
        bob_device: bundle.device,
        signed_prekey: (bundle.signed_prekey.id, spk),
        one_time_prekey: bundle.one_time_prekey.as_ref().map(|k| (k.id, &k.public)),
        kem_prekey: (
            bundle.kem_prekey.id,
            bundle.kem_prekey.kind,
            &bundle.kem_prekey.public,
        ),
        ciphertext: &ct,
        ephemeral: &ek_public,
    };
    let mut dhs: Vec<&Key32> = alloc::vec![&dh1, &dh2, &dh3];
    if let Some(d) = &dh4 {
        dhs.push(d);
    }
    let handshake = finish(&dhs, &ss, &transcript)?;
    let header = PrekeyHeader {
        sender: alice.public().clone(),
        sender_device: alice_device,
        recipient_device: bundle.device,
        ephemeral: ek_public,
        signed_prekey_id: bundle.signed_prekey.id,
        one_time_prekey_id: bundle.one_time_prekey.as_ref().map(|k| k.id),
        kem_prekey_id: bundle.kem_prekey.id,
        kem_kind: bundle.kem_prekey.kind,
        ciphertext: ct.to_vec(),
    };
    Ok((handshake, header))
}

/// Section 3.4, Bob's side: look the prekeys up and compute. Returns the
/// handshake and Bob's signed prekey pair, which becomes his first ratchet key
/// (Double Ratchet section 7.1).
pub(crate) fn respond(
    bob: &Identity<'_>,
    store: &PrekeyStore,
    header: &PrekeyHeader,
) -> Result<(Handshake, Key32, [u8; 32])> {
    ensure!(
        header.recipient_device == store.device,
        InvalidParameter,
        "ic-ratchet: initial message is for another device"
    );
    ensure!(
        !store.has_seen(&header.base()),
        AuthenticationFailed,
        "ic-ratchet: initial message replayed"
    );
    let spk = store
        .find_signed(header.signed_prekey_id)
        .ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: unknown signed prekey"
        ))?;
    let opk = match header.one_time_prekey_id {
        Some(id) => Some(store.find_one_time(id).ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: unknown or used one-time prekey"
        ))?),
        None => None,
    };
    let kemk = store
        .find_kem(header.kem_prekey_id, header.kem_kind)
        .ok_or(ic_core::err!(
            InvalidParameter,
            "ic-ratchet: unknown or used KEM prekey"
        ))?;

    let mut dk = Zeroizing::new([0u8; kem::DECAPS_KEY_LEN]);
    dk.copy_from_slice(&kemk.dk);
    let mut ct = [0u8; kem::CIPHERTEXT_LEN];
    ct.copy_from_slice(&header.ciphertext);
    let mut ss = Zeroizing::new([0u8; 32]);
    MlKem1024::decapsulate(&dk, &ct, &mut ss)?;

    let dh1 = dh(&spk.secret, header.sender.x25519())?;
    let dh2 = bob.agree(&header.ephemeral)?;
    let dh3 = dh(&spk.secret, &header.ephemeral)?;
    let dh4 = match opk {
        Some(k) => Some(dh(&k.secret, &header.ephemeral)?),
        None => None,
    };
    let transcript = Transcript {
        alice: &header.sender,
        alice_device: header.sender_device,
        bob: bob.public(),
        bob_device: store.device,
        signed_prekey: (spk.public.id, &spk.public.public),
        one_time_prekey: opk.map(|k| (k.public.id, &k.public.public)),
        kem_prekey: (kemk.public.id, kemk.public.kind, &kemk.public.public),
        ciphertext: &header.ciphertext,
        ephemeral: &header.ephemeral,
    };
    let mut dhs: Vec<&Key32> = alloc::vec![&dh1, &dh2, &dh3];
    if let Some(d) = &dh4 {
        dhs.push(d);
    }
    let handshake = finish(&dhs, &ss, &transcript)?;
    Ok((handshake, spk.secret.clone(), spk.public.public))
}
