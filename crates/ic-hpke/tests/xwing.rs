//! X-Wing against its draft's published test vectors.
//!
//! `data/xwing-test-vectors.json` is draft-connolly-cfrg-xwing-kem's
//! `spec/test-vectors.json`, unmodified, from
//! https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem at commit
//! 984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd, fetched 2026-11-30 for draft-11.
//! Its three vectors are the ones in the draft's Appendix C.
#![cfg(not(ic_approved_only))]

use ic_core::traits::SelfTest;
use ic_hpke::xwing::{self, XWing};

struct Vector {
    seed: [u8; 32],
    eseed: [u8; 64],
    ss: [u8; 32],
    sk: [u8; 32],
    pk: Vec<u8>,
    ct: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn vectors() -> Vec<Vector> {
    let text = include_str!("data/xwing-test-vectors.json");
    let json = ic_json::parse(text).expect("json");
    let field = |v: &ic_json::Json, k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    json.as_array()
        .expect("array")
        .iter()
        .map(|v| Vector {
            seed: field(v, "seed").try_into().expect("seed"),
            eseed: field(v, "eseed").try_into().expect("eseed"),
            ss: field(v, "ss").try_into().expect("ss"),
            sk: field(v, "sk").try_into().expect("sk"),
            pk: field(v, "pk"),
            ct: field(v, "ct"),
        })
        .collect()
}

#[test]
fn there_are_three_vectors_of_the_draft_sizes() {
    let v = vectors();
    assert_eq!(v.len(), 3);
    for t in &v {
        assert_eq!(t.pk.len(), xwing::ENCAPS_KEY_LEN);
        assert_eq!(t.ct.len(), xwing::CIPHERTEXT_LEN);
        assert_eq!(xwing::ENCAPS_KEY_LEN, 1216);
        assert_eq!(xwing::CIPHERTEXT_LEN, 1120);
    }
}

/// Every byte of the encapsulation key, the ciphertext and both parties'
/// shared secrets, for each vector.
#[test]
fn the_draft_vectors_hold() {
    for (i, t) in vectors().iter().enumerate() {
        // The decapsulation key is the seed.
        assert_eq!(t.sk, t.seed, "vector {i}: sk");

        let mut pk = [0u8; xwing::ENCAPS_KEY_LEN];
        xwing::generate_key_pair_derand(&t.sk, &mut pk).unwrap();
        assert_eq!(pk.as_slice(), t.pk.as_slice(), "vector {i}: pk");

        let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
        let mut sent = [0u8; 32];
        xwing::encapsulate_derand(&pk, &t.eseed, &mut ct, &mut sent).unwrap();
        assert_eq!(ct.as_slice(), t.ct.as_slice(), "vector {i}: ct");
        assert_eq!(sent, t.ss, "vector {i}: encapsulated ss");

        let mut got = [0u8; 32];
        xwing::decapsulate(&t.sk, &ct, &mut got).unwrap();
        assert_eq!(got, t.ss, "vector {i}: decapsulated ss");
    }
}

#[test]
fn self_test_passes() {
    XWing::self_test().unwrap();
}

/// A changed ML-KEM half is implicitly rejected: decapsulation succeeds with a
/// different secret, as ML-KEM's does, rather than failing.
#[test]
fn a_tampered_mlkem_half_yields_a_different_secret() {
    let t = &vectors()[0];
    let mut ct: [u8; xwing::CIPHERTEXT_LEN] = t.ct.clone().try_into().unwrap();
    ct[0] ^= 1;
    let mut got = [0u8; 32];
    xwing::decapsulate(&t.sk, &ct, &mut got).unwrap();
    assert_ne!(got, t.ss);
}

/// A changed X25519 half changes the secret: the combiner hashes `ct_X`.
#[test]
fn a_tampered_x25519_half_yields_a_different_secret() {
    let t = &vectors()[0];
    let mut ct: [u8; xwing::CIPHERTEXT_LEN] = t.ct.clone().try_into().unwrap();
    ct[xwing::CIPHERTEXT_LEN - 1] ^= 1;
    let mut got = [0u8; 32];
    xwing::decapsulate(&t.sk, &ct, &mut got).unwrap();
    assert_ne!(got, t.ss);
}

/// The documented difference from the draft: an all-zero X25519 half, a
/// point of small order, is refused rather than hashed.
#[test]
fn a_small_order_x25519_half_is_refused() {
    let t = &vectors()[0];
    let mut ct: [u8; xwing::CIPHERTEXT_LEN] = t.ct.clone().try_into().unwrap();
    for b in &mut ct[xwing::CIPHERTEXT_LEN - 32..] {
        *b = 0;
    }
    let mut got = [0u8; 32];
    assert!(xwing::decapsulate(&t.sk, &ct, &mut got).is_err());
}

/// The ML-KEM encapsulation-key check (FIPS 203 §7.2), which the draft
/// requires: a coefficient at or above q is refused.
#[test]
fn encapsulation_checks_the_mlkem_key() {
    let t = &vectors()[0];
    let mut pk: [u8; xwing::ENCAPS_KEY_LEN] = t.pk.clone().try_into().unwrap();
    // The first 12-bit coefficient set to 0xfff, which is above q = 3329.
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
    let mut ss = [0u8; 32];
    assert!(xwing::encapsulate_derand(&pk, &t.eseed, &mut ct, &mut ss).is_err());
}

#[test]
fn random_keys_round_trip() {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    let mut sk = [0u8; 32];
    let mut pk = [0u8; xwing::ENCAPS_KEY_LEN];
    xwing::generate_key_pair(&mut rng, &mut sk, &mut pk).unwrap();
    let mut ct = [0u8; xwing::CIPHERTEXT_LEN];
    let mut a = [0u8; 32];
    xwing::encapsulate(&mut rng, &pk, &mut ct, &mut a).unwrap();
    let mut b = [0u8; 32];
    xwing::decapsulate(&sk, &ct, &mut b).unwrap();
    assert_eq!(a, b);
}
