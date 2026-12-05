//! ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 against an independent
//! transcription of its combiner, and on the rules its vectors cannot reach.
//!
//! `testvectors/mlkem1024-frodokem1344-ecdh-p384.json` is written by
//! `scripts/gen_hybrid_kem_vectors.py`, which computes the combiner from the
//! text of SP 800-227 and SP 800-56C over component values from published
//! vectors: ACVP's ML-KEM-1024 encapsulation cases
//! (`testvectors/ml-kem-1024-encap.json`), the FrodoKEM designers' KAT file
//! for FrodoKEM-1344-SHAKE (whose cases `testvectors/frodokem-1344-shake.json`
//! reduces to seeds and digests) and Wycheproof's P-384 ECDH cases
//! (`testvectors/wycheproof-ecdh.json`). This test takes the same inputs from
//! those files, runs the Rust encapsulation on them, and compares what comes
//! out: each component's ciphertext and the combined key.
#![cfg(not(ic_approved_only))]

use ic_core::traits::internal::Digest;
use ic_core::traits::{Drbg, KeyAgreement, SelfTest};
use ic_core::ErrorKind;
use ic_drbg::CtrDrbg;
use ic_ec::p384::EcdhP384;
use ic_hpke::mlkem1024_frodokem1344_p384::{self as kem, MlKem1024FrodoKem1344P384};
use ic_vectors::VectorFile;
use std::collections::BTreeMap;

const MLKEM_EK: usize = 1568;
const MLKEM_CT: usize = 1568;
const FRODO_PK: usize = ic_frodokem::PUBLIC_KEY_LEN;
const FRODO_CT: usize = ic_frodokem::CIPHERTEXT_LEN;
const FRODO_SK: usize = ic_frodokem::SECRET_KEY_LEN;

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256(data: &[u8]) -> String {
    let mut h = ic_hash::Sha256::new();
    h.update(data);
    to_hex(h.finalize().as_ref())
}

fn boxed<const N: usize>() -> Box<[u8; N]> {
    vec![0u8; N].into_boxed_slice().try_into().unwrap()
}

fn field<'a>(case: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    case.get(name).unwrap_or_else(|| panic!("field {name}"))
}

fn load(name: &str) -> VectorFile {
    VectorFile::load(name).unwrap_or_else(|| panic!("testvectors/{name}.json is bundled"))
}

/// The two draws the FrodoKEM KAT generator makes from NIST's CTR_DRBG
/// seeded with the case's seed: 112 bytes for key generation, then 96 for
/// encapsulation (as `crates/ic-frodokem/tests/kat.rs` does).
fn frodo_draws(
    seed: &[u8],
) -> (
    [u8; ic_frodokem::KEYGEN_RANDOMNESS_LEN],
    [u8; ic_frodokem::ENCAPS_RANDOMNESS_LEN],
) {
    let mut drbg = CtrDrbg::instantiate(seed, &[], &[]).unwrap();
    let mut keygen = [0u8; ic_frodokem::KEYGEN_RANDOMNESS_LEN];
    let mut encaps = [0u8; ic_frodokem::ENCAPS_RANDOMNESS_LEN];
    drbg.generate(&[], &mut keygen).unwrap();
    drbg.generate(&[], &mut encaps).unwrap();
    (keygen, encaps)
}

#[test]
fn the_sizes_are_the_components_sizes() {
    assert_eq!(kem::ENCAPS_KEY_LEN, MLKEM_EK + FRODO_PK + 97);
    assert_eq!(kem::CIPHERTEXT_LEN, MLKEM_CT + FRODO_CT + 97);
    assert_eq!(kem::DECAPS_KEY_LEN, 64 + FRODO_SK + 48);
    assert_eq!(kem::KEYGEN_RANDOMNESS_LEN, 64 + 112 + 48);
    assert_eq!(kem::ENCAPS_RANDOMNESS_LEN, 32 + 96 + 48);
    assert_eq!(
        kem::LABEL,
        b"IronCrypto ML-KEM-1024+FrodoKEM-1344-SHAKE+ECDH-P-384 v1"
    );
}

/// The whole encapsulation, through [`kem::encapsulate_derand`], on each of
/// the transcription's three cases. The recipient's key is ACVP's ML-KEM
/// key, the KAT's FrodoKEM key and Wycheproof's P-384 public key; the
/// randomness is ACVP's `m`, the KAT's encapsulation draw and Wycheproof's
/// private key as the ephemeral scalar. Every part of the ciphertext, and the
/// key, must be the transcription's. The same key must also come out of
/// [`kem::combine`] fed the component secrets the published vectors give,
/// so the vectors pin the combiner on its own as well as the whole path.
/// The second and third cases make `Z_ecdh` begin with zero bytes and be
/// `p - 1`, so its fixed-length encoding is exercised.
#[test]
fn encapsulation_matches_the_transcription() {
    let file = load("mlkem1024-frodokem1344-ecdh-p384");
    let mlkem = load("ml-kem-1024-encap");
    let frodo = load("frodokem-1344-shake");
    assert_eq!(file.cases.len(), 3);
    for case in &file.cases {
        let m = &mlkem.cases[field(case, "mlkem_case").parse::<usize>().unwrap()];
        assert_eq!(sha256(&hex(field(m, "ek"))), field(case, "mlkem_ek_sha256"));
        assert_eq!(sha256(&hex(field(m, "c"))), field(case, "mlkem_ct_sha256"));
        assert_eq!(field(m, "k").to_ascii_lowercase(), field(case, "ss_mlkem"));
        let f = frodo
            .cases
            .iter()
            .find(|c| c.get("count").map(String::as_str) == Some(field(case, "frodo_count")))
            .expect("frodo count");
        assert_eq!(field(f, "pk_sha256"), field(case, "frodo_pk_sha256"));
        assert_eq!(field(f, "ct_sha256"), field(case, "frodo_ct_sha256"));
        assert_eq!(field(f, "ss"), field(case, "ss_frodo"));

        let (kg, enc) = frodo_draws(&hex(field(f, "seed")));
        let mut pk = boxed::<FRODO_PK>();
        let mut sk = boxed::<FRODO_SK>();
        ic_frodokem::FrodoKem1344Shake::keygen_deterministic(&kg, &mut pk, &mut sk).unwrap();
        assert_eq!(sha256(&pk[..]), field(case, "frodo_pk_sha256"));

        let ek_p384 = hex(field(case, "ek_p384"));
        let ek: Vec<u8> = [&hex(field(m, "ek"))[..], &pk[..], &ek_p384].concat();
        let eseed: Vec<u8> = [
            &hex(field(m, "m"))[..],
            &enc[..],
            &hex(field(case, "p384_ephemeral")),
        ]
        .concat();
        let ek: &[u8; kem::ENCAPS_KEY_LEN] = ek.as_slice().try_into().unwrap();
        let mut ct = boxed::<{ kem::CIPHERTEXT_LEN }>();
        let mut key = [0u8; 32];
        kem::encapsulate_derand(ek, eseed.as_slice().try_into().unwrap(), &mut ct, &mut key)
            .unwrap();

        let which = field(case, "p384_comment");
        assert_eq!(
            to_hex(&ct[..MLKEM_CT]),
            field(m, "c").to_ascii_lowercase(),
            "{which}"
        );
        assert_eq!(
            sha256(&ct[MLKEM_CT..MLKEM_CT + FRODO_CT]),
            field(case, "frodo_ct_sha256"),
            "{which}"
        );
        assert_eq!(
            to_hex(&ct[MLKEM_CT + FRODO_CT..]),
            field(case, "ct_p384"),
            "{which}"
        );
        assert_eq!(to_hex(&key), field(case, "key"), "{which}");

        // The P-384 secret, from ic-ec, is Wycheproof's.
        let mut z = [0u8; 48];
        EcdhP384::agree(&hex(field(case, "p384_ephemeral")), &ek_p384, &mut z).unwrap();
        assert_eq!(to_hex(&z), field(case, "z"), "{which}");

        // The combiner alone, from the published secrets.
        let mut again = [0u8; 32];
        kem::combine(
            &hex(field(case, "z")).try_into().unwrap(),
            &hex(field(case, "ss_mlkem")).try_into().unwrap(),
            &hex(field(case, "ss_frodo")).try_into().unwrap(),
            ek,
            &ct,
            &mut again,
        )
        .unwrap();
        assert_eq!(to_hex(&again), field(case, "key"), "{which}");
    }
}

/// The self-test passes, and its patterned inputs give the transcription's
/// `selftest` key through [`kem::combine`], so the constant it holds is the
/// transcription's and not one copied from the Rust code.
#[test]
fn the_self_test_is_the_transcriptions() {
    MlKem1024FrodoKem1344P384::self_test().unwrap();
    let path = ic_vectors::vectors_dir().join("mlkem1024-frodokem1344-ecdh-p384.json");
    let json = ic_json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let want = json
        .get("selftest")
        .and_then(|s| s.get("key"))
        .and_then(|k| k.as_str())
        .unwrap()
        .to_string();
    let pat = |n: usize, m: usize, a: usize| -> Vec<u8> {
        (0..n).map(|i| ((i * m + a) & 0xff) as u8).collect()
    };
    let ek: Vec<u8> = [pat(MLKEM_EK, 23, 8), pat(FRODO_PK, 29, 9), pat(97, 19, 7)].concat();
    let ct: Vec<u8> = [pat(MLKEM_CT, 13, 5), pat(FRODO_CT, 17, 6), pat(97, 11, 4)].concat();
    let mut key = [0u8; 32];
    kem::combine(
        &pat(48, 3, 1).try_into().unwrap(),
        &pat(32, 5, 2).try_into().unwrap(),
        &pat(32, 7, 3).try_into().unwrap(),
        ek.as_slice().try_into().unwrap(),
        ct.as_slice().try_into().unwrap(),
        &mut key,
    )
    .unwrap();
    assert_eq!(to_hex(&key), want);
}

struct Pair {
    dk: Box<[u8; kem::DECAPS_KEY_LEN]>,
    ek: Box<[u8; kem::ENCAPS_KEY_LEN]>,
}

/// Key-generation randomness with no two fields alike, so a field stored in
/// another's place shows. Byte `i` is `7i + byte`; the P-384 scalar's first
/// byte is then small, so the scalar is below n.
fn keygen_randomness(byte: u8) -> [u8; kem::KEYGEN_RANDOMNESS_LEN] {
    core::array::from_fn(|i| (i * 7 + byte as usize) as u8)
}

fn pair(byte: u8) -> Pair {
    let mut p = Pair {
        dk: boxed(),
        ek: boxed(),
    };
    kem::generate_key_pair_derand(&keygen_randomness(byte), &mut p.dk, &mut p.ek).unwrap();
    p
}

fn encaps(p: &Pair, byte: u8) -> (Box<[u8; kem::CIPHERTEXT_LEN]>, [u8; 32]) {
    let mut ct = boxed();
    let mut key = [0u8; 32];
    kem::encapsulate_derand(
        &p.ek,
        &[byte; kem::ENCAPS_RANDOMNESS_LEN],
        &mut ct,
        &mut key,
    )
    .unwrap();
    (ct, key)
}

fn decaps(p: &Pair, ct: &[u8; kem::CIPHERTEXT_LEN]) -> ic_core::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    kem::decapsulate(&p.dk, ct, &mut key).map(|()| key)
}

/// Decapsulation gives encapsulation's key, and the decapsulation key holds
/// what the module documentation says: ML-KEM's seed, FrodoKEM's secret
/// key, then the P-384 scalar, from which the encapsulation key's parts are
/// rebuilt.
#[test]
fn decapsulation_agrees_with_encapsulation() {
    let p = pair(0x42);
    let (ct, key) = encaps(&p, 0x17);
    assert_eq!(decaps(&p, &ct).unwrap(), key);
    assert_ne!(key, [0u8; 32]);

    let randomness = keygen_randomness(0x42);
    assert_eq!(&p.dk[..64], &randomness[..64]);
    assert_eq!(&p.dk[64 + FRODO_SK..], &randomness[64 + 112..]);
    let mut pub384 = [0u8; 97];
    EcdhP384::public_key(&randomness[64 + 112..], &mut pub384).unwrap();
    assert_eq!(&p.ek[MLKEM_EK + FRODO_PK..], &pub384[..]);
    assert_eq!(
        ic_frodokem::FrodoKem1344Shake::public_key(p.dk[64..64 + FRODO_SK].try_into().unwrap())
            .unwrap()[..],
        p.ek[MLKEM_EK..MLKEM_EK + FRODO_PK]
    );
}

/// A change to any of the three parts of the ciphertext changes the key or
/// is refused, never yields the same key:
///
/// - ML-KEM's part: decapsulates, to a different key (implicit rejection).
/// - FrodoKEM's part: decapsulates, to a different key (implicit rejection).
/// - P-384's part, made an invalid point: refused, `InvalidParameter`.
/// - P-384's part, replaced by another valid point: decapsulates, to a
///   different key, because `Z_ecdh` and the ciphertext both change.
#[test]
fn tampering_with_any_part_changes_the_key_or_is_refused() {
    let p = pair(0x42);
    let (ct, key) = encaps(&p, 0x17);

    for at in [0, MLKEM_CT - 1] {
        let mut bad = ct.clone();
        bad[at] ^= 0x01;
        let got = decaps(&p, &bad).expect("an ML-KEM part is implicitly rejected");
        assert_ne!(got, key, "ML-KEM byte {at}");
    }
    for at in [MLKEM_CT, MLKEM_CT + FRODO_CT - 1] {
        let mut bad = ct.clone();
        bad[at] ^= 0x01;
        let got = decaps(&p, &bad).expect("a FrodoKEM part is implicitly rejected");
        assert_ne!(got, key, "FrodoKEM byte {at}");
    }

    let p384 = MLKEM_CT + FRODO_CT;
    for at in [p384, p384 + 1, p384 + 96] {
        let mut bad = ct.clone();
        bad[at] ^= 0x01;
        let err = decaps(&p, &bad).expect_err("an invalid point is refused");
        assert_eq!(err.kind(), ErrorKind::InvalidParameter, "P-384 byte {at}");
    }

    let mut other = [0u8; 97];
    EcdhP384::public_key(&[0x18; 48], &mut other).unwrap();
    let mut bad = ct.clone();
    bad[p384..].copy_from_slice(&other);
    let got = decaps(&p, &bad).expect("a valid point decapsulates");
    assert_ne!(got, key);
}

/// Encapsulation refuses a recipient key whose ML-KEM part fails FIPS 203's
/// modulus check or whose P-384 part is not a valid point; any FrodoKEM key
/// of the right length is accepted, as FrodoKEM defines.
#[test]
fn encapsulation_refuses_invalid_keys() {
    let p = pair(0x42);
    let eseed = [0x17; kem::ENCAPS_RANDOMNESS_LEN];
    let mut ct = boxed::<{ kem::CIPHERTEXT_LEN }>();
    let mut key = [0u8; 32];

    // An ML-KEM coefficient of 0xfff, above q = 3329: ic-mlkem refuses it
    // as a malformed encoding.
    let mut bad = p.ek.clone();
    bad[0] = 0xff;
    bad[1] |= 0x0f;
    let err = kem::encapsulate_derand(&bad, &eseed, &mut ct, &mut key).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::MalformedEncoding);

    let at = MLKEM_EK + FRODO_PK;
    for (i, v) in [(at, 0x02u8), (at + 1, 0x01), (at + 96, 0x01)] {
        let mut bad = p.ek.clone();
        bad[i] ^= v;
        let err = kem::encapsulate_derand(&bad, &eseed, &mut ct, &mut key).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidParameter, "P-384 byte {i}");
    }

    // FrodoKEM's part is not validated: a changed byte still encapsulates.
    let mut odd = p.ek.clone();
    odd[MLKEM_EK + 100] ^= 0x01;
    kem::encapsulate_derand(&odd, &eseed, &mut ct, &mut key).unwrap();
}

/// A P-384 scalar out of range is refused by key generation, before
/// anything is written.
#[test]
fn key_generation_refuses_an_out_of_range_scalar() {
    let mut randomness = [0x42; kem::KEYGEN_RANDOMNESS_LEN];
    randomness[kem::KEYGEN_RANDOMNESS_LEN - 48..].fill(0xff);
    let mut dk = boxed::<{ kem::DECAPS_KEY_LEN }>();
    let mut ek = boxed::<{ kem::ENCAPS_KEY_LEN }>();
    assert!(kem::generate_key_pair_derand(&randomness, &mut dk, &mut ek).is_err());
    assert!(dk.iter().all(|&b| b == 0) && ek.iter().all(|&b| b == 0));
    randomness[kem::KEYGEN_RANDOMNESS_LEN - 48..].fill(0);
    assert!(kem::generate_key_pair_derand(&randomness, &mut dk, &mut ek).is_err());
}

/// The slice entry points refuse every buffer one byte too short or too
/// long, with `InvalidLength`, and work at the exact lengths.
#[test]
fn wrong_lengths_are_refused() {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    let mut dk = vec![0u8; kem::DECAPS_KEY_LEN];
    let mut ek = vec![0u8; kem::ENCAPS_KEY_LEN];
    kem::generate_key_pair_slices(&mut rng, &mut dk, &mut ek).unwrap();
    let mut ct = vec![0u8; kem::CIPHERTEXT_LEN];
    let mut sent = [0u8; 32];
    kem::encapsulate_slices(&mut rng, &ek, &mut ct, &mut sent).unwrap();
    let mut got = [0u8; 32];
    kem::decapsulate_slices(&dk, &ct, &mut got).unwrap();
    assert_eq!(got, sent);

    let invalid = |r: ic_core::Result<()>| {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::InvalidLength);
    };
    for delta in [-1isize, 1] {
        let resize = |v: &[u8]| -> Vec<u8> {
            let n = (v.len() as isize + delta) as usize;
            let mut out = v.to_vec();
            out.resize(n, 0);
            out
        };
        invalid(kem::decapsulate_slices(&resize(&dk), &ct, &mut got));
        invalid(kem::decapsulate_slices(&dk, &resize(&ct), &mut got));
        invalid(kem::decapsulate_slices(&dk, &ct, &mut resize(&got)));
        invalid(kem::encapsulate_slices(
            &mut rng,
            &resize(&ek),
            &mut ct,
            &mut sent,
        ));
        invalid(kem::encapsulate_slices(
            &mut rng,
            &ek,
            &mut resize(&ct),
            &mut sent,
        ));
        invalid(kem::encapsulate_slices(
            &mut rng,
            &ek,
            &mut ct,
            &mut resize(&sent),
        ));
        invalid(kem::generate_key_pair_slices(
            &mut rng,
            &mut resize(&dk),
            &mut ek,
        ));
        invalid(kem::generate_key_pair_slices(
            &mut rng,
            &mut dk,
            &mut resize(&ek),
        ));
    }
}
