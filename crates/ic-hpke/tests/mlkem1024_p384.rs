//! MLKEM1024-P384 against its draft's published test vectors.
//!
//! `data/mlkem1024-p384-vectors.json` holds the ten vectors of
//! draft-irtf-cfrg-concrete-hybrid-kems-04, Appendix B.3, extracted from the
//! draft's text (SHA-256 of the .txt `b47aa429c2db5b53f74a6e68cdaf4f30bb754e84d72b0dca0849e92a0916353c`)
//! and length-checked. In the vectors `decapsulation_key_pq` is the 64-byte
//! `d || z` of ML-KEM's seed form, though the appendix prose calls it
//! expanded, and `decapsulation_key_t` is the 48-byte big-endian scalar.
#![cfg(not(ic_approved_only))]

use ic_core::traits::SelfTest;
use ic_hpke::mlkem1024_p384::{self as hk, MlKem1024P384};

struct Vector {
    seed: [u8; 32],
    randomness: [u8; 80],
    ek: Vec<u8>,
    dk_pq: Vec<u8>,
    dk_t: Vec<u8>,
    ct: Vec<u8>,
    ss: [u8; 32],
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn vectors() -> Vec<Vector> {
    let text = include_str!("data/mlkem1024-p384-vectors.json");
    let json = ic_json::parse(text).expect("json");
    let field = |v: &ic_json::Json, k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    json.get("vectors")
        .and_then(|v| v.as_array())
        .expect("vectors")
        .iter()
        .map(|v| Vector {
            seed: field(v, "seed").try_into().expect("seed"),
            randomness: field(v, "randomness").try_into().expect("randomness"),
            ek: field(v, "encapsulation_key"),
            dk_pq: field(v, "decapsulation_key_pq"),
            dk_t: field(v, "decapsulation_key_t"),
            ct: field(v, "ciphertext"),
            ss: field(v, "shared_secret").try_into().expect("ss"),
        })
        .collect()
}

#[test]
fn there_are_ten_vectors_of_the_draft_sizes() {
    let v = vectors();
    assert_eq!(v.len(), 10);
    assert_eq!(hk::ENCAPS_KEY_LEN, 1665);
    assert_eq!(hk::CIPHERTEXT_LEN, 1665);
    for t in &v {
        assert_eq!(t.ek.len(), hk::ENCAPS_KEY_LEN);
        assert_eq!(t.ct.len(), hk::CIPHERTEXT_LEN);
        assert_eq!(t.dk_pq.len(), 64);
        assert_eq!(t.dk_t.len(), 48);
    }
}

/// Every byte of the encapsulation key, the ciphertext and both parties'
/// shared secrets, and both halves of the expanded seed, for each vector.
#[test]
fn the_draft_vectors_hold() {
    for (i, t) in vectors().iter().enumerate() {
        let wide = hk::expand_seed(&t.seed);
        assert_eq!(&wide[..64], t.dk_pq.as_slice(), "vector {i}: dk_pq");
        assert_eq!(&wide[64..], t.dk_t.as_slice(), "vector {i}: dk_t");

        let mut ek = [0u8; hk::ENCAPS_KEY_LEN];
        hk::generate_key_pair_derand(&t.seed, &mut ek).unwrap();
        assert_eq!(ek.as_slice(), t.ek.as_slice(), "vector {i}: ek");

        let mut ct = [0u8; hk::CIPHERTEXT_LEN];
        let mut sent = [0u8; 32];
        hk::encapsulate_derand(&ek, &t.randomness, &mut ct, &mut sent).unwrap();
        assert_eq!(ct.as_slice(), t.ct.as_slice(), "vector {i}: ct");
        assert_eq!(sent, t.ss, "vector {i}: encapsulated ss");

        let mut got = [0u8; 32];
        hk::decapsulate(&t.seed, &ct, &mut got).unwrap();
        assert_eq!(got, t.ss, "vector {i}: decapsulated ss");
    }
}

#[test]
fn self_test_passes() {
    MlKem1024P384::self_test().unwrap();
}

fn first() -> (Vector, [u8; hk::ENCAPS_KEY_LEN], [u8; hk::CIPHERTEXT_LEN]) {
    let t = vectors().remove(0);
    let ek = t.ek.clone().try_into().unwrap();
    let ct = t.ct.clone().try_into().unwrap();
    (t, ek, ct)
}

/// A changed ML-KEM half is implicitly rejected: decapsulation succeeds with a
/// different secret rather than failing.
#[test]
fn a_tampered_mlkem_half_yields_a_different_secret() {
    let (t, _, mut ct) = first();
    ct[0] ^= 1;
    let mut got = [0u8; 32];
    hk::decapsulate(&t.seed, &ct, &mut got).unwrap();
    assert_ne!(got, t.ss);
}

/// An off-curve P-384 half is refused: it depends only on public bytes.
#[test]
fn an_off_curve_p384_half_is_refused() {
    let (t, _, mut ct) = first();
    ct[hk::CIPHERTEXT_LEN - 1] ^= 1;
    let mut got = [0u8; 32];
    assert!(hk::decapsulate(&t.seed, &ct, &mut got).is_err());
}

/// The ML-KEM encapsulation-key check (FIPS 203 section 7.2): a coefficient
/// at or above q is refused.
#[test]
fn encapsulation_checks_the_mlkem_key() {
    let (t, mut ek, _) = first();
    // The first 12-bit coefficient set to 0xfff, which is above q = 3329.
    ek[0] = 0xff;
    ek[1] |= 0x0f;
    let mut ct = [0u8; hk::CIPHERTEXT_LEN];
    let mut ss = [0u8; 32];
    assert!(hk::encapsulate_derand(&ek, &t.randomness, &mut ct, &mut ss).is_err());
}

/// An invalid P-384 encapsulation key is refused: off the curve, and the
/// encoding of the point at infinity.
#[test]
fn an_invalid_p384_encapsulation_key_is_refused() {
    let (t, ek, _) = first();
    let mut ct = [0u8; hk::CIPHERTEXT_LEN];
    let mut ss = [0u8; 32];

    let mut bad = ek;
    bad[hk::ENCAPS_KEY_LEN - 1] ^= 1;
    assert!(hk::encapsulate_derand(&bad, &t.randomness, &mut ct, &mut ss).is_err());

    let mut bad = ek;
    for b in &mut bad[hk::ENCAPS_KEY_LEN - 97..] {
        *b = 0;
    }
    assert!(hk::encapsulate_derand(&bad, &t.randomness, &mut ct, &mut ss).is_err());
}

#[test]
fn random_keys_round_trip() {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    let mut seed = [0u8; 32];
    let mut ek = [0u8; hk::ENCAPS_KEY_LEN];
    hk::generate_key_pair(&mut rng, &mut seed, &mut ek).unwrap();
    let mut ct = [0u8; hk::CIPHERTEXT_LEN];
    let mut a = [0u8; 32];
    hk::encapsulate(&mut rng, &ek, &mut ct, &mut a).unwrap();
    let mut b = [0u8; 32];
    hk::decapsulate(&seed, &ct, &mut b).unwrap();
    assert_eq!(a, b);
}

/// The order of the encapsulation randomness, against the rule rather than a
/// value.
///
/// Every `randomness` field in the draft's vectors is one byte repeated (0x64,
/// 0x65, ...), so the vectors pass whichever half of it goes to ML-KEM and
/// whichever to the P-384 scalar: they cannot tell the two splits apart.
/// Appendix A of draft-irtf-cfrg-hybrid-kems-12 says the post-quantum
/// component takes the first `Nrandom` bytes and the traditional one the
/// rest. Here the randomness is not uniform, and each half of the ciphertext
/// is rebuilt from the half the draft assigns it.
#[test]
fn the_randomness_splits_post_quantum_first() {
    use ic_core::traits::KeyAgreement;
    let (t, ek, _) = first();
    let mut eseed = [0u8; hk::ENCAPS_RANDOMNESS_LEN];
    for (i, b) in eseed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    let mut ct = [0u8; hk::CIPHERTEXT_LEN];
    let mut ss = [0u8; 32];
    hk::encapsulate_derand(&ek, &eseed, &mut ct, &mut ss).unwrap();

    let mut ek_pq = [0u8; ic_mlkem::kem1024::ENCAPS_KEY_LEN];
    ek_pq.copy_from_slice(&ek[..ic_mlkem::kem1024::ENCAPS_KEY_LEN]);
    let m: [u8; 32] = eseed[..32].try_into().unwrap();
    let mut want_pq = [0u8; ic_mlkem::kem1024::CIPHERTEXT_LEN];
    let mut ss_pq = [0u8; 32];
    ic_mlkem::MlKem1024::encapsulate_deterministic(&m, &ek_pq, &mut want_pq, &mut ss_pq).unwrap();
    assert_eq!(
        &ct[..want_pq.len()],
        &want_pq[..],
        "ML-KEM takes the first 32"
    );

    let mut want_t = [0u8; 97];
    ic_ec::p384::EcdhP384::public_key(&eseed[32..], &mut want_t).unwrap();
    assert_eq!(&ct[want_pq.len()..], &want_t[..], "P-384 takes the last 48");

    // and the secret decapsulates, so the ciphertext is one the seed opens
    let mut got = [0u8; 32];
    hk::decapsulate(&t.seed, &ct, &mut got).unwrap();
    assert_eq!(got, ss);
}
