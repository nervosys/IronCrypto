//! Independent transcription of every key derivation, for both suites.
//!
//! None of the specifications publishes test vectors, and this module invents
//! none. Instead each derivation is written out a second time, naively, from
//! the formulas in the crate documentation and the design document (which
//! follow the Signal specifications' section numbers), on top of nothing but
//! HMAC (`ic_mac`'s HMAC-SHA-256 and HMAC-SHA-512, checked against RFC 4231)
//! and RFC 5869's two equations, and compared with what the crate computes.
//! The PQXDH check runs the initiator's side through the crate and recomputes
//! the responder's side here from the responder's secrets, so the two sides,
//! the transcript hash layout, the key schedule and the split are all
//! exercised against each other.
//!
//! The CNSA 2.0 suite is the same pseudocode with the parameters substituted
//! (P-384 for X25519, SHA-512 for SHA-256, AES-256-GCM for
//! ChaCha20-Poly1305, its own strings), and every one of those is written out
//! here as a literal in [`Params`], not taken from the crate.
//!
//! What this does not show: that the formulas are the right ones. A mistake
//! made identically in the specification transcription and the code passes.
//! It does catch a mistake made in only one of them, which is the class of
//! error a vector would catch for a fixed input.

use crate::identity::{IdentityPublic, SoftwareIdentity};
use crate::kdf;
use crate::pqxdh;
use crate::prekey::{DeviceId, KemPrekeyKind, PrekeyStore};
use crate::suite::Suite;
use crate::wire::Key32;
use alloc::vec::Vec;
use ic_core::traits::internal::{Digest, Mac};
use ic_core::traits::{Aead, KeyAgreement as _};
use ic_core::Zeroizing;
use ic_drbg::Rng;
use ic_hash::{Sha256, Sha512};
use ic_mac::{HmacSha256, HmacSha512};

/// One suite's parameters, restated from the documentation.
struct Params {
    suite: Suite,
    /// The hash's output length: 32 (SHA-256) or 64 (SHA-512).
    hash_len: usize,
    /// PQXDH's `F` length.
    f_len: usize,
    /// `EncodeEC` type bytes.
    type_sign: u8,
    type_agree: u8,
    dr_root: &'static [u8],
    spqr: &'static [u8],
    tr: &'static [u8],
    braid: &'static [u8],
    message: &'static [u8],
    transcript: &'static [u8],
    pqxdh_info: &'static [u8],
    split: &'static [u8],
    ad: &'static [u8],
}

const X25519: Params = Params {
    suite: Suite::X25519,
    hash_len: 32,
    f_len: 32,
    type_sign: 0x22,
    type_agree: 0x21,
    dr_root: b"IronCrypto-ic-ratchet-v1 DR root",
    spqr: b"IronCrypto-ic-ratchet-v1_SPQR_ML-KEM-1024_SHA-256",
    tr: b"IronCrypto-ic-ratchet-v1_TripleRatchet_SHA-256",
    braid: b"IronCrypto-ic-ratchet-v1_Braid_ML-KEM-1024_SHA-256",
    message: b"IronCrypto-ic-ratchet-v1 message",
    transcript: b"IronCrypto-ic-ratchet-v1 transcript",
    pqxdh_info: b"IronCrypto-ic-ratchet-v1_X25519+Ed25519_SHA-256_ML-KEM-1024",
    split: b"IronCrypto-ic-ratchet-v1 split",
    ad: b"IronCrypto-ic-ratchet-v1 AD",
};

const CNSA2: Params = Params {
    suite: Suite::Cnsa2,
    hash_len: 64,
    // 48 0xFF bytes: 2^384 - 1, above P-384's p and n.
    f_len: 48,
    type_sign: 0x25,
    type_agree: 0x24,
    dr_root: b"IronCrypto-ic-ratchet-v1-cnsa2 DR root",
    spqr: b"IronCrypto-ic-ratchet-v1-cnsa2_SPQR_ML-KEM-1024_SHA-512",
    tr: b"IronCrypto-ic-ratchet-v1-cnsa2_TripleRatchet_SHA-512",
    braid: b"IronCrypto-ic-ratchet-v1-cnsa2_Braid_ML-KEM-1024_SHA-512",
    message: b"IronCrypto-ic-ratchet-v1-cnsa2 message",
    transcript: b"IronCrypto-ic-ratchet-v1-cnsa2 transcript",
    pqxdh_info: b"IronCrypto-ic-ratchet-v1_P-384+ECDSA-P-384_SHA-512_ML-KEM-1024",
    split: b"IronCrypto-ic-ratchet-v1-cnsa2 split",
    ad: b"IronCrypto-ic-ratchet-v1-cnsa2 AD",
};

const BOTH: [&Params; 2] = [&X25519, &CNSA2];

impl Params {
    fn mac(&self, key: &[u8], data: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac>(key: &[u8], data: &[&[u8]]) -> Vec<u8> {
            let mut m = M::new(key).unwrap();
            for d in data {
                m.update(d);
            }
            m.finalize().as_ref().to_vec()
        }
        let out = if self.hash_len == 32 {
            run::<HmacSha256>(key, data)
        } else {
            run::<HmacSha512>(key, data)
        };
        assert_eq!(out.len(), self.hash_len);
        out
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        let out = if self.hash_len == 32 {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize().as_ref().to_vec()
        } else {
            let mut h = Sha512::new();
            h.update(data);
            h.finalize().as_ref().to_vec()
        };
        assert_eq!(out.len(), self.hash_len);
        out
    }

    /// RFC 5869, sections 2.2 and 2.3, for any output length up to 255
    /// blocks. An empty salt is `hash_len` zero bytes.
    fn hkdf(&self, salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let zero = alloc::vec![0u8; self.hash_len];
        let prk = self.mac(if salt.is_empty() { &zero } else { salt }, &[ikm]);
        self.expand(&prk, info, len)
    }

    fn expand(&self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < len {
            t = self.mac(prk, &[&t, info, &[i]]);
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(len);
        out
    }

    /// The suite's DH, straight from `ic_ec`.
    fn dh(&self, secret: &[u8], public: &[u8]) -> Vec<u8> {
        if self.hash_len == 32 {
            let mut out = [0u8; 32];
            ic_ec::X25519::agree(secret, public, &mut out).unwrap();
            out.to_vec()
        } else {
            let mut out = [0u8; 48];
            ic_ec::p384::EcdhP384::agree(secret, public, &mut out).unwrap();
            out.to_vec()
        }
    }

    /// ENCRYPT's AEAD over `key || nonce = kn`, tag appended.
    fn seal(&self, kn: &[u8], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut body = plaintext.to_vec();
        let mut tag = [0u8; 16];
        if self.hash_len == 32 {
            ic_cipher::ChaCha20Poly1305::new(&kn[..32])
                .unwrap()
                .seal_detached(&kn[32..44], aad, &mut body, &mut tag)
                .unwrap();
        } else {
            ic_cipher::Aes256Gcm::new(&kn[..32])
                .unwrap()
                .seal_detached(&kn[32..44], aad, &mut body, &mut tag)
                .unwrap();
        }
        body.extend_from_slice(&tag);
        body
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn random_key(rng: &mut Rng) -> Key32 {
    let mut k = Zeroizing::new([0u8; 32]);
    rng.fill(&mut k[..]).unwrap();
    k
}

fn random_vec(rng: &mut Rng, n: usize) -> Vec<u8> {
    let mut v = alloc::vec![0u8; n];
    rng.fill(&mut v).unwrap();
    v
}

#[test]
fn ratchet_kdfs_match_the_formulas() {
    let mut rng = Rng::from_os().unwrap();
    for p in BOTH {
        let suite = p.suite;
        for _ in 0..16 {
            let a = random_key(&mut rng);
            let b = random_key(&mut rng);
            // Ratchet public keys and a DH output of the suite's sizes.
            let pub_len = if p.hash_len == 32 { 32 } else { 97 };
            let p1 = random_vec(&mut rng, pub_len);
            let p2 = random_vec(&mut rng, pub_len);
            let dh_out = random_vec(&mut rng, if p.hash_len == 32 { 32 } else { 48 });
            let mut ctr = [0u8; 4];
            rng.fill(&mut ctr).unwrap();
            let ctr = u32::from_be_bytes(ctr);
            let epoch = u64::from(ctr) << 7 | 3;

            // Double Ratchet 3.1 KDF_CK: HMAC(ck, 0x01) is the message key,
            // HMAC(ck, 0x02) the next chain key, each 32 bytes (HMAC-SHA-512
            // cut to its first 32).
            let (next, mk) = kdf::kdf_ck(suite, &a).unwrap();
            assert_eq!(next[..], p.mac(&a[..], &[&[2]])[..32]);
            assert_eq!(mk[..], p.mac(&a[..], &[&[1]])[..32]);

            // Double Ratchet 4 KDF_RK_HE: HKDF(salt rk, ikm dh_out, info
            // DR_ROOT || initiator ratchet pub || responder ratchet pub), 96
            // bytes, split into root key, chain key, next header key.
            let got = kdf::kdf_rk_he(suite, &a, &dh_out, &p1, &p2).unwrap();
            let want = p.hkdf(&a[..], &dh_out, &cat(&[p.dr_root, &p1, &p2]), 96);
            for (i, k) in got.iter().enumerate() {
                assert_eq!(k[..], want[32 * i..32 * i + 32]);
            }

            // Double Ratchet 7.2 KDF_SCKA_INIT, KDF_SCKA_RK; the salt is the
            // "zero-filled 32 bytes" the specification prints.
            let got = kdf::kdf_scka_init(suite, &a).unwrap();
            let want = p.hkdf(&[0u8; 32], &a[..], &cat(&[p.spqr, b"Chain Start"]), 96);
            for (i, k) in got.iter().enumerate() {
                assert_eq!(k[..], want[32 * i..32 * i + 32]);
            }
            let got = kdf::kdf_scka_rk(suite, &a, &b).unwrap();
            let want = p.hkdf(&a[..], &b[..], &cat(&[p.spqr, b"Chain Add Epoch"]), 96);
            for (i, k) in got.iter().enumerate() {
                assert_eq!(k[..], want[32 * i..32 * i + 32]);
            }

            // KDF_SCKA_CK as closed here (the specification's text uses
            // neither input): HKDF(salt 0, ikm ck, info SPQR || "Chain Next"
            // || u32be(ctr)).
            let (next, mk) = kdf::kdf_scka_ck(suite, &a, ctr).unwrap();
            let want = p.hkdf(
                &[0u8; 32],
                &a[..],
                &cat(&[p.spqr, b"Chain Next", &ctr.to_be_bytes()]),
                64,
            );
            assert_eq!(next[..], want[..32]);
            assert_eq!(mk[..], want[32..]);

            // Double Ratchet 6 KDF_HYBRID: HKDF(salt pq_mk, ikm ec_mk, info TR).
            let got = kdf::kdf_hybrid(suite, &a, &b).unwrap();
            let want = p.hkdf(&b[..], &a[..], p.tr, 32);
            assert_eq!(got[..], want[..]);

            // Braid KDF_AUTH, KDF_OK and the header/ciphertext MAC (the full
            // MAC_SIZE).
            let (root, mkey) = kdf::kdf_auth(suite, &a, &b, epoch).unwrap();
            let want = p.hkdf(
                &a[..],
                &b[..],
                &cat(&[p.braid, b":Authenticator Update", &epoch.to_be_bytes()]),
                64,
            );
            assert_eq!(root[..], want[..32]);
            assert_eq!(mkey[..], want[32..]);
            let got = kdf::kdf_ok(suite, &a, epoch).unwrap();
            let want = p.hkdf(
                &[],
                &a[..],
                &cat(&[p.braid, b":SCKA Key", &epoch.to_be_bytes()]),
                32,
            );
            assert_eq!(got[..], want[..]);
            let got = kdf::braid_mac(suite, &a, b":ekheader", epoch, &p1).unwrap();
            assert_eq!(
                got,
                p.mac(&a[..], &[p.braid, b":ekheader", &epoch.to_be_bytes(), &p1])
            );

            // ENCRYPT: the suite's AEAD under key || nonce = HKDF(salt, mk,
            // info, 44), tag appended.
            let salt = &p1[..16];
            let sealed = kdf::seal_once(suite, &a, salt, p.message, b"aad", b"plaintext").unwrap();
            let kn = p.hkdf(salt, &a[..], p.message, 44);
            assert_eq!(sealed, p.seal(&kn, b"aad", b"plaintext"));
        }
    }
}

/// The transcript hash as specified: the suite's hash over the label, both
/// identities' keys with type bytes and device ids, the prekeys with ids and
/// type bytes, the KEM key (kind, type, u32 length) and ciphertext (u32
/// length), and the ephemeral key with its type byte.
#[allow(clippy::too_many_arguments)]
fn transcript_hash(
    p: &Params,
    alice: &IdentityPublic,
    alice_device: u32,
    bob: &IdentityPublic,
    bob_device: u32,
    spk: (u32, &[u8]),
    opk: Option<(u32, &[u8])>,
    kem: (u32, u8, &[u8]),
    ct: &[u8],
    ek: &[u8],
) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(p.transcript);
    for (id, dev) in [(alice, alice_device), (bob, bob_device)] {
        t.push(p.type_sign);
        t.extend_from_slice(id.signing_key());
        t.push(p.type_agree);
        t.extend_from_slice(id.agreement_key());
        t.extend_from_slice(&dev.to_be_bytes());
    }
    t.extend_from_slice(&spk.0.to_be_bytes());
    t.push(p.type_agree);
    t.extend_from_slice(spk.1);
    match opk {
        Some((id, k)) => {
            t.push(1);
            t.extend_from_slice(&id.to_be_bytes());
            t.push(p.type_agree);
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
    t.push(p.type_agree);
    t.extend_from_slice(ek);
    p.hash(&t)
}

fn pqxdh_case(p: &Params, with_one_time: bool, kem_kind: KemPrekeyKind) {
    let suite = p.suite;
    let mut rng = Rng::from_os().unwrap();
    let alice_keys = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
    let bob_keys = SoftwareIdentity::generate_suite(suite, &mut rng).unwrap();
    let alice = alice_keys.identity(&mut rng).unwrap();
    let bob = bob_keys.identity(&mut rng).unwrap();
    let mut store = PrekeyStore::with_suite(suite, DeviceId::new(7).unwrap());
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

    // The responder's side, from the responder's secrets alone. The exported
    // secret is `suite code || signing key || agreement key`, the keys 32
    // bytes each (X25519 suite) or 48 (CNSA suite).
    let bob_secret = bob_keys.export_secret();
    assert_eq!(bob_secret[0], suite.code());
    let half = (bob_secret.len() - 1) / 2;
    let bob_agree = &bob_secret[1 + half..];
    let spk = &store.signed[0];
    let dh1 = p.dh(&spk.secret[..], alice.public().agreement_key());
    let dh2 = p.dh(bob_agree, &header.ephemeral);
    let dh3 = p.dh(&spk.secret[..], &header.ephemeral);
    let f = alloc::vec![0xffu8; p.f_len];
    let mut km = cat(&[&f, &dh1, &dh2, &dh3]);
    let opk = if with_one_time {
        let k = &store.one_time[0];
        km.extend_from_slice(&p.dh(&k.secret[..], &header.ephemeral));
        Some((k.public.id, k.public.public.as_slice()))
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
        p,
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
    // PQXDH 2.2: HKDF(salt = 0^hash_len, ikm = F || KM, info), info extended
    // with the transcript hash.
    let zero = alloc::vec![0u8; p.hash_len];
    let sk = p.hkdf(&zero, &km, &cat(&[p.pqxdh_info, &th]), 32);
    // The split: HKDF-Expand with SK as the PRK for SHA-256; for SHA-512,
    // whose Expand wants a 64-byte PRK, the full HKDF with a zero salt.
    let split = if p.hash_len == 32 {
        p.expand(&sk, p.split, 128)
    } else {
        p.hkdf(&[], &sk, p.split, 128)
    };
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
    for p in BOTH {
        pqxdh_case(p, true, KemPrekeyKind::OneTime);
        pqxdh_case(p, false, KemPrekeyKind::OneTime);
        pqxdh_case(p, false, KemPrekeyKind::LastResort);
        pqxdh_case(p, true, KemPrekeyKind::LastResort);
    }
}

#[test]
fn associated_data_layout() {
    let mut rng = Rng::from_os().unwrap();
    for p in BOTH {
        let a = SoftwareIdentity::generate_suite(p.suite, &mut rng).unwrap();
        let b = SoftwareIdentity::generate_suite(p.suite, &mut rng).unwrap();
        let (a, b) = (a.identity(&mut rng).unwrap(), b.identity(&mut rng).unwrap());
        let got = pqxdh::associated_data(
            a.public(),
            DeviceId::new(1).unwrap(),
            b.public(),
            DeviceId::new(2).unwrap(),
        );
        let mut want = p.ad.to_vec();
        for (id, dev) in [(a.public(), 1u32), (b.public(), 2u32)] {
            want.push(p.type_sign);
            want.extend_from_slice(id.signing_key());
            want.push(p.type_agree);
            want.extend_from_slice(id.agreement_key());
            want.extend_from_slice(&dev.to_be_bytes());
        }
        assert_eq!(got, want);
    }
    use crate::identity::{TYPE_ECDSA_P384, TYPE_ED25519, TYPE_MLKEM1024, TYPE_P384, TYPE_X25519};
    assert_eq!(
        (
            TYPE_X25519,
            TYPE_ED25519,
            TYPE_MLKEM1024,
            TYPE_P384,
            TYPE_ECDSA_P384
        ),
        (0x21, 0x22, 0x23, 0x24, 0x25)
    );
}
