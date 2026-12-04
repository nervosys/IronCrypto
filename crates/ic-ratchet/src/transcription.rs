//! Independent transcription of every key derivation.
//!
//! None of the specifications publishes test vectors, and this module invents
//! none. Instead each derivation is written out a second time, naively, from
//! the formulas in the crate documentation and the design document (which
//! follow the Signal specifications' section numbers), on top of nothing but
//! HMAC-SHA256 (`ic_mac`, checked against RFC 4231) and RFC 5869's two
//! equations, and compared with what the crate computes. The PQXDH check runs
//! the initiator's side through the crate and recomputes the responder's side
//! here from the responder's secrets, so the two sides, the transcript hash
//! layout, the key schedule and the split are all exercised against each
//! other.
//!
//! What this does not show: that the formulas are the right ones. A mistake
//! made identically in the specification transcription and the code passes.
//! It does catch a mistake made in only one of them, which is the class of
//! error a vector would catch for a fixed input.

use crate::identity::{
    IdentityPublic, SoftwareIdentity, TYPE_ED25519, TYPE_MLKEM1024, TYPE_X25519,
};
use crate::kdf;
use crate::pqxdh;
use crate::prekey::{DeviceId, KemPrekeyKind, PrekeyStore};
use crate::wire::Key32;
use alloc::vec::Vec;
use ic_core::traits::internal::{Digest, Mac};
use ic_core::traits::{Aead, KeyAgreement as _};
use ic_core::Zeroizing;
use ic_drbg::Rng;
use ic_hash::Sha256;
use ic_mac::HmacSha256;

fn mac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new(key).unwrap();
    for d in data {
        m.update(d);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(m.finalize().as_ref());
    out
}

/// RFC 5869, section 2.2 and 2.3, for any output length up to 255 blocks.
fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let zero = [0u8; 32];
    let prk = mac(if salt.is_empty() { &zero } else { salt }, &[ikm]);
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        t = mac(&prk, &[&t, info, &[i]]).to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(len);
    out
}

fn expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        t = mac(prk, &[&t, info, &[i]]).to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(len);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn random_key(rng: &mut Rng) -> Key32 {
    let mut k = Zeroizing::new([0u8; 32]);
    rng.fill(&mut k[..]).unwrap();
    k
}

#[test]
fn ratchet_kdfs_match_the_formulas() {
    let mut rng = Rng::from_os().unwrap();
    for _ in 0..16 {
        let a = random_key(&mut rng);
        let b = random_key(&mut rng);
        let p1 = random_key(&mut rng);
        let p2 = random_key(&mut rng);
        let mut ctr = [0u8; 4];
        rng.fill(&mut ctr).unwrap();
        let ctr = u32::from_be_bytes(ctr);
        let epoch = u64::from(ctr) << 7 | 3;

        // Double Ratchet 5.2 KDF_CK: HMAC(ck, 0x01) is the message key,
        // HMAC(ck, 0x02) the next chain key.
        let (next, mk) = kdf::kdf_ck(&a).unwrap();
        assert_eq!(next[..], mac(&a[..], &[&[2]]));
        assert_eq!(mk[..], mac(&a[..], &[&[1]]));

        // Double Ratchet 4 KDF_RK_HE: HKDF(salt rk, ikm dh_out, info DR_ROOT
        // || initiator ratchet pub || responder ratchet pub), 96 bytes, split
        // into root key, chain key, next header key.
        let got = kdf::kdf_rk_he(&a, &b, &p1, &p2).unwrap();
        let want = hkdf(
            &a[..],
            &b[..],
            &cat(&[b"IronCrypto-ic-ratchet-v1 DR root", &p1[..], &p2[..]]),
            96,
        );
        for (i, k) in got.iter().enumerate() {
            assert_eq!(k[..], want[32 * i..32 * i + 32]);
        }

        // Double Ratchet 7.2 KDF_SCKA_INIT, KDF_SCKA_RK.
        let spqr = b"IronCrypto-ic-ratchet-v1_SPQR_ML-KEM-1024_SHA-256";
        let got = kdf::kdf_scka_init(&a).unwrap();
        let want = hkdf(&[0u8; 32], &a[..], &cat(&[spqr, b"Chain Start"]), 96);
        for (i, k) in got.iter().enumerate() {
            assert_eq!(k[..], want[32 * i..32 * i + 32]);
        }
        let got = kdf::kdf_scka_rk(&a, &b).unwrap();
        let want = hkdf(&a[..], &b[..], &cat(&[spqr, b"Chain Add Epoch"]), 96);
        for (i, k) in got.iter().enumerate() {
            assert_eq!(k[..], want[32 * i..32 * i + 32]);
        }

        // KDF_SCKA_CK as closed here (the specification's text uses neither
        // input): HKDF(salt 0, ikm ck, info SPQR || "Chain Next" || u32be(ctr)).
        let (next, mk) = kdf::kdf_scka_ck(&a, ctr).unwrap();
        let want = hkdf(
            &[0u8; 32],
            &a[..],
            &cat(&[spqr, b"Chain Next", &ctr.to_be_bytes()]),
            64,
        );
        assert_eq!(next[..], want[..32]);
        assert_eq!(mk[..], want[32..]);

        // Double Ratchet 6 KDF_HYBRID: HKDF(salt pq_mk, ikm ec_mk, info TR).
        let got = kdf::kdf_hybrid(&a, &b).unwrap();
        let want = hkdf(
            &b[..],
            &a[..],
            b"IronCrypto-ic-ratchet-v1_TripleRatchet_SHA-256",
            32,
        );
        assert_eq!(got[..], want[..]);

        // Braid KDF_AUTH, KDF_OK and the header/ciphertext MAC.
        let braid = b"IronCrypto-ic-ratchet-v1_Braid_ML-KEM-1024_SHA-256";
        let (root, mkey) = kdf::kdf_auth(&a, &b, epoch).unwrap();
        let want = hkdf(
            &a[..],
            &b[..],
            &cat(&[braid, b":Authenticator Update", &epoch.to_be_bytes()]),
            64,
        );
        assert_eq!(root[..], want[..32]);
        assert_eq!(mkey[..], want[32..]);
        let got = kdf::kdf_ok(&a, epoch).unwrap();
        let want = hkdf(
            &[0u8; 32],
            &a[..],
            &cat(&[braid, b":SCKA Key", &epoch.to_be_bytes()]),
            32,
        );
        assert_eq!(got[..], want[..]);
        let got = kdf::braid_mac(&a, b":ekheader", epoch, &p1[..]).unwrap();
        assert_eq!(
            got,
            mac(
                &a[..],
                &[braid, b":ekheader", &epoch.to_be_bytes(), &p1[..]]
            )
        );

        // ENCRYPT: ChaCha20-Poly1305 under key || nonce = HKDF(salt, mk,
        // info, 44), tag appended.
        let salt = &p1[..16];
        let sealed = kdf::seal_once(
            &a,
            salt,
            b"IronCrypto-ic-ratchet-v1 message",
            b"aad",
            b"plaintext",
        )
        .unwrap();
        let kn = hkdf(salt, &a[..], b"IronCrypto-ic-ratchet-v1 message", 44);
        let cipher = ic_cipher::ChaCha20Poly1305::new(&kn[..32]).unwrap();
        let mut body = b"plaintext".to_vec();
        let mut tag = [0u8; 16];
        cipher
            .seal_detached(&kn[32..44], b"aad", &mut body, &mut tag)
            .unwrap();
        body.extend_from_slice(&tag);
        assert_eq!(sealed, body);
    }
}

/// The transcript hash as specified: SHA-256 over the label, both
/// identities' keys with type bytes and device ids, the prekeys with ids and
/// type bytes, the KEM key (kind, type, u32 length) and ciphertext (u32
/// length), and the ephemeral key with its type byte.
#[allow(clippy::too_many_arguments)]
fn transcript_hash(
    alice: &IdentityPublic,
    alice_device: u32,
    bob: &IdentityPublic,
    bob_device: u32,
    spk: (u32, &[u8; 32]),
    opk: Option<(u32, &[u8; 32])>,
    kem: (u32, u8, &[u8]),
    ct: &[u8],
    ek: &[u8; 32],
) -> [u8; 32] {
    let mut t = Vec::new();
    t.extend_from_slice(b"IronCrypto-ic-ratchet-v1 transcript");
    for (id, dev) in [(alice, alice_device), (bob, bob_device)] {
        t.push(0x22);
        t.extend_from_slice(id.ed25519());
        t.push(0x21);
        t.extend_from_slice(id.x25519());
        t.extend_from_slice(&dev.to_be_bytes());
    }
    t.extend_from_slice(&spk.0.to_be_bytes());
    t.push(0x21);
    t.extend_from_slice(spk.1);
    match opk {
        Some((id, k)) => {
            t.push(1);
            t.extend_from_slice(&id.to_be_bytes());
            t.push(0x21);
            t.extend_from_slice(k);
        }
        None => t.push(0),
    }
    t.extend_from_slice(&kem.0.to_be_bytes());
    t.push(kem.1);
    t.push(0x23);
    t.extend_from_slice(&(kem.2.len() as u32).to_be_bytes());
    t.extend_from_slice(kem.2);
    t.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    t.extend_from_slice(ct);
    t.push(0x21);
    t.extend_from_slice(ek);
    let mut h = Sha256::new();
    h.update(&t);
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

fn x25519(secret: &[u8], public: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    ic_ec::X25519::agree(secret, public, &mut out).unwrap();
    out
}

fn pqxdh_case(with_one_time: bool, kem_kind: KemPrekeyKind) {
    let mut rng = Rng::from_os().unwrap();
    let alice_keys = SoftwareIdentity::generate(&mut rng).unwrap();
    let bob_keys = SoftwareIdentity::generate(&mut rng).unwrap();
    let alice = alice_keys.identity(&mut rng).unwrap();
    let bob = bob_keys.identity(&mut rng).unwrap();
    let mut store = PrekeyStore::new(DeviceId::new(7).unwrap());
    store.generate_signed_prekey(&bob, &mut rng).unwrap();
    store.generate_one_time_prekeys(&bob, 1, &mut rng).unwrap();
    if kem_kind == KemPrekeyKind::OneTime {
        store.generate_kem_prekeys(&bob, 1, &mut rng).unwrap();
    }
    store
        .generate_last_resort_kem_prekey(&bob, &mut rng)
        .unwrap();
    // Built by hand, so that each one-time key can be present or absent
    // independently, as a server with one kind exhausted would hand out.
    let bundle = crate::PrekeyBundle::new(
        bob.public().clone(),
        store.device(),
        store.signed[0].public.clone(),
        if with_one_time {
            Some(store.one_time[0].public.clone())
        } else {
            None
        },
        match kem_kind {
            KemPrekeyKind::OneTime => store.kem_one_time[0].public.clone(),
            KemPrekeyKind::LastResort => store.kem_last_resort[0].public.clone(),
        },
    );
    let (hs, header) =
        pqxdh::initiate(&alice, DeviceId::new(3).unwrap(), &bundle, &mut rng).unwrap();

    // The responder's side, from the responder's secrets alone.
    let bob_secret = bob_keys.export_secret();
    let spk = &store.signed[0];
    let dh1 = x25519(&spk.secret[..], alice.public().x25519());
    let dh2 = x25519(&bob_secret[32..], &header.ephemeral);
    let dh3 = x25519(&spk.secret[..], &header.ephemeral);
    let mut km = cat(&[&[0xff; 32], &dh1, &dh2, &dh3]);
    let opk = if with_one_time {
        let k = &store.one_time[0];
        km.extend_from_slice(&x25519(&k.secret[..], &header.ephemeral));
        Some((k.public.id, &k.public.public))
    } else {
        None
    };
    let kemk = match kem_kind {
        KemPrekeyKind::OneTime => &store.kem_one_time[0],
        KemPrekeyKind::LastResort => &store.kem_last_resort[0],
    };
    let mut ss = [0u8; 32];
    let dk: &[u8; ic_mlkem::kem1024::DECAPS_KEY_LEN] = (&kemk.dk[..]).try_into().unwrap();
    let ct: &[u8; ic_mlkem::kem1024::CIPHERTEXT_LEN] = header.ciphertext[..].try_into().unwrap();
    ic_mlkem::MlKem1024::decapsulate(dk, ct, &mut ss).unwrap();
    km.extend_from_slice(&ss);
    let th = transcript_hash(
        alice.public(),
        3,
        bob.public(),
        7,
        (spk.public.id, &spk.public.public),
        opk,
        (kemk.public.id, kem_kind as u8, &kemk.public.public),
        &header.ciphertext,
        &header.ephemeral,
    );
    // PQXDH 2.2: HKDF(salt = 0^32, ikm = F || KM, info), F = 0xFF * 32 for
    // X25519; info extended with the transcript hash.
    let sk = hkdf(
        &[0u8; 32],
        &km,
        &cat(&[
            b"IronCrypto-ic-ratchet-v1_X25519+Ed25519_SHA-256_ML-KEM-1024",
            &th,
        ]),
        32,
    );
    let split = expand(&sk, b"IronCrypto-ic-ratchet-v1 split", 128);
    assert_eq!(hs.sk_ec[..], split[..32], "EC root");
    assert_eq!(hs.sk_scka[..], split[32..64], "SPQR root");
    assert_eq!(hs.hk_a[..], split[64..96], "initiator header key");
    assert_eq!(hs.nhk_b[..], split[96..], "responder next header key");

    // And the crate's responder agrees with both.
    let (hs_b, _, _) = pqxdh::respond(&bob, &store, &header).unwrap();
    assert_eq!(hs_b.sk_ec[..], split[..32]);
    assert_eq!(hs_b.nhk_b[..], split[96..]);
}

#[test]
fn pqxdh_matches_an_independent_responder() {
    pqxdh_case(true, KemPrekeyKind::OneTime);
    pqxdh_case(false, KemPrekeyKind::OneTime);
    pqxdh_case(false, KemPrekeyKind::LastResort);
    pqxdh_case(true, KemPrekeyKind::LastResort);
}

#[test]
fn associated_data_layout() {
    let mut rng = Rng::from_os().unwrap();
    let a = SoftwareIdentity::generate(&mut rng).unwrap();
    let b = SoftwareIdentity::generate(&mut rng).unwrap();
    let (a, b) = (a.identity(&mut rng).unwrap(), b.identity(&mut rng).unwrap());
    let got = pqxdh::associated_data(
        a.public(),
        DeviceId::new(1).unwrap(),
        b.public(),
        DeviceId::new(2).unwrap(),
    );
    let mut want = b"IronCrypto-ic-ratchet-v1 AD".to_vec();
    for (id, dev) in [(a.public(), 1u32), (b.public(), 2u32)] {
        want.push(TYPE_ED25519);
        want.extend_from_slice(id.ed25519());
        want.push(TYPE_X25519);
        want.extend_from_slice(id.x25519());
        want.extend_from_slice(&dev.to_be_bytes());
    }
    assert_eq!(got, want);
    assert_eq!(
        (TYPE_X25519, TYPE_ED25519, TYPE_MLKEM1024),
        (0x21, 0x22, 0x23)
    );
}
