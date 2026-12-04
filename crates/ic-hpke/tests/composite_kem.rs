//! Composite ML-KEM against draft-ietf-lamps-pq-composite-kem-23.
//!
//! `data/composite-mlkem-draft23.json` holds the four ECDH-on-a-NIST-curve
//! cases of the draft's Appendix G, extracted from the draft's text (SHA-256
//! `aaaffdf5eca9cf8e2757e2fd4257a30536f2c6ead7c6eb24f542fcc8b28e26b8`) by
//! `scripts/gen_composite_kem_vectors.py`; the values were not typed. The
//! same cases are in the authors' repository at tag
//! draft-ietf-lamps-pq-composite-kem-23 (commit efdc41b2136f), byte for byte.
//! The file also carries the example of draft-ietf-lamps-cms-composite-kem-04,
//! Appendix B (text SHA-256
//! `d719cbbe400bf95936afe17fd2da5ef46b39cf75906b258e90f71c569a1b806d`), a
//! second source for id-MLKEM768-ECDH-P256-SHA3-256.
//!
//! The vectors fix key derivation and decapsulation. Encapsulation is
//! randomized, so it is rebuilt here from ML-KEM, ECDH and SHA3-256 called
//! directly, in the order and with the labels the draft gives; and the rules
//! the vectors do not vary -- validation, lengths, the private key's framing
//! -- are tested against the rule.
#![cfg(not(ic_approved_only))]

use ic_core::traits::internal::Digest;
use ic_core::traits::KeyAgreement;
use ic_core::ErrorKind;
use ic_hpke::composite_kem::{self as ck, CompositeKem};

struct Case {
    alg: CompositeKem,
    ek: Vec<u8>,
    dk: Vec<u8>,
    dk_pkcs8: Vec<u8>,
    c: Vec<u8>,
    k: [u8; 32],
}

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn cases() -> Vec<Case> {
    let text = include_str!("data/composite-mlkem-draft23.json");
    let json = ic_json::parse(text).expect("json");
    let field = |v: &ic_json::Json, k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    json.get("cases")
        .and_then(|v| v.as_array())
        .expect("cases")
        .iter()
        .map(|v| {
            let name = v.get("tcId").and_then(|x| x.as_str()).expect("tcId");
            let alg = CompositeKem::from_oid(&field(v, "oid")).expect("an oid this library knows");
            assert_eq!(
                alg.name(),
                name,
                "the certificate's OID is the case's algorithm"
            );
            Case {
                alg,
                ek: field(v, "ek"),
                dk: field(v, "dk"),
                dk_pkcs8: field(v, "dk_pkcs8"),
                c: field(v, "c"),
                k: field(v, "k").try_into().expect("k"),
            }
        })
        .collect()
}

/// The label each composite's section 6 entry gives, written here from the
/// draft rather than read from the library.
fn draft_label(alg: CompositeKem) -> &'static [u8] {
    match alg {
        CompositeKem::MlKem768EcdhP256 => b"MLKEM768-P256",
        CompositeKem::MlKem768EcdhP384 => b"MLKEM768-P384",
        CompositeKem::MlKem1024EcdhP384 => b"MLKEM1024-P384",
        CompositeKem::MlKem1024EcdhP521 => b"MLKEM1024-P521",
        _ => unreachable!("a composite this test does not know"),
    }
}

/// (ML-KEM encapsulation key, ML-KEM ciphertext, scalar, point) lengths.
fn parts(alg: CompositeKem) -> (usize, usize, usize, usize) {
    match alg {
        CompositeKem::MlKem768EcdhP256 => (1184, 1088, 32, 65),
        CompositeKem::MlKem768EcdhP384 => (1184, 1088, 48, 97),
        CompositeKem::MlKem1024EcdhP384 => (1568, 1568, 48, 97),
        CompositeKem::MlKem1024EcdhP521 => (1568, 1568, 66, 133),
        _ => unreachable!("a composite this test does not know"),
    }
}

/// The RFC 5915 `ECPrivateKey` inside `dk`: its scalar, after checking each
/// field with a DER reading written here.
fn scalar_of(alg: CompositeKem, dk: &[u8]) -> Vec<u8> {
    let (_, _, n, _) = parts(alg);
    let ec = &dk[64..];
    // SEQUENCE { INTEGER 1, OCTET STRING (n), [0] { OID } }, nothing more.
    assert_eq!(ec[0], 0x30);
    assert_eq!(ec[1] as usize, ec.len() - 2);
    assert_eq!(&ec[2..5], &[0x02, 0x01, 0x01]);
    assert_eq!((ec[5], ec[6] as usize), (0x04, n));
    let d = ec[7..7 + n].to_vec();
    let params = &ec[7 + n..];
    assert_eq!(params[0], 0xa0);
    assert_eq!(
        params[1] as usize,
        params.len() - 2,
        "no publicKey after it"
    );
    let curve: &[u8] = match n {
        32 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        48 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
        _ => &[0x2b, 0x81, 0x04, 0x00, 0x23],
    };
    assert_eq!(params[2], 0x06);
    assert_eq!(&params[4..], curve);
    d
}

fn point_of(alg: CompositeKem, scalar: &[u8]) -> Vec<u8> {
    let (_, _, _, pt) = parts(alg);
    let mut out = vec![0u8; pt];
    match pt {
        65 => <ic_ec::EcdhP256 as KeyAgreement>::public_key(scalar, &mut out),
        97 => <ic_ec::EcdhP384 as KeyAgreement>::public_key(scalar, &mut out),
        _ => <ic_ec::p521::EcdhP521 as KeyAgreement>::public_key(scalar, &mut out),
    }
    .unwrap();
    out
}

fn agree(alg: CompositeKem, scalar: &[u8], point: &[u8]) -> Vec<u8> {
    let (_, _, n, pt) = parts(alg);
    let mut out = vec![0u8; n];
    match pt {
        65 => <ic_ec::EcdhP256 as KeyAgreement>::agree(scalar, point, &mut out),
        97 => <ic_ec::EcdhP384 as KeyAgreement>::agree(scalar, point, &mut out),
        _ => <ic_ec::p521::EcdhP521 as KeyAgreement>::agree(scalar, point, &mut out),
    }
    .unwrap();
    out
}

/// ML-KEM's encapsulation from a message, called directly.
fn mlkem_encapsulate(alg: CompositeKem, m: &[u8; 32], ek: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut ss = [0u8; 32];
    let ct = match parts(alg).0 {
        1184 => {
            let mut ct = [0u8; 1088];
            ic_mlkem::MlKem768::encapsulate_deterministic(
                m,
                ek.try_into().unwrap(),
                &mut ct,
                &mut ss,
            )
            .unwrap();
            ct.to_vec()
        }
        _ => {
            let mut ct = [0u8; 1568];
            ic_mlkem::MlKem1024::encapsulate_deterministic(
                m,
                ek.try_into().unwrap(),
                &mut ct,
                &mut ss,
            )
            .unwrap();
            ct.to_vec()
        }
    };
    (ct, ss)
}

#[test]
fn there_are_four_cases_one_per_composite() {
    let got: Vec<_> = cases().iter().map(|c| c.alg).collect();
    assert_eq!(got, CompositeKem::ALL);
    for c in cases() {
        assert_eq!(c.ek.len(), c.alg.public_key_len(), "{}", c.alg.name());
        assert_eq!(c.dk.len(), c.alg.private_key_len(), "{}", c.alg.name());
        assert_eq!(c.c.len(), c.alg.ciphertext_len(), "{}", c.alg.name());
    }
}

/// Each private key derives the vector's public key and decapsulates the
/// vector's ciphertext to its shared secret, every byte compared.
#[test]
fn the_draft_vectors_derive_and_decapsulate() {
    for c in cases() {
        let mut ek = vec![0u8; c.alg.public_key_len()];
        ck::public_key(c.alg, &c.dk, &mut ek).unwrap();
        assert_eq!(ek, c.ek, "{}: public key", c.alg.name());
        ck::validate_public_key(c.alg, &c.ek).unwrap();
        let mut k = [0u8; 32];
        ck::decapsulate(c.alg, &c.dk, &c.c, &mut k).unwrap();
        assert_eq!(k, c.k, "{}: shared secret", c.alg.name());
    }
}

/// The vector's private key is the 64-byte seed and the `ECPrivateKey`, and
/// `private_key_from_parts` rebuilds it from those parts; its PKCS#8 form is
/// a OneAsymmetricKey (RFC 5958) carrying exactly that key under the
/// composite's OID with no parameters, built here independently.
#[test]
fn the_private_key_encoding_is_the_drafts() {
    for c in cases() {
        let seed: [u8; 64] = c.dk[..64].try_into().unwrap();
        let d = scalar_of(c.alg, &c.dk);
        let mut sk = vec![0u8; c.alg.private_key_len()];
        ck::private_key_from_parts(c.alg, &seed, &d, &mut sk).unwrap();
        assert_eq!(sk, c.dk, "{}", c.alg.name());

        let oid = c.alg.oid();
        let alg_id = tlv(0x30, &tlv(0x06, oid));
        let body = [&[0x02, 0x01, 0x00][..], &alg_id, &tlv(0x04, &c.dk)].concat();
        let want = tlv(0x30, &body);
        assert_eq!(want, c.dk_pkcs8, "{}", c.alg.name());
    }
}

/// A DER element: X.690's short length form below 128, else one length
/// byte after 0x81 (nothing here reaches 256).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    assert!(len < 256);
    let head: Vec<u8> = if len < 128 {
        vec![tag, len as u8]
    } else {
        vec![tag, 0x81, len as u8]
    };
    [head, content.to_vec()].concat()
}

/// The public key is the ML-KEM key and then the point of the private
/// scalar, uncompressed.
#[test]
fn the_public_key_encoding_is_the_drafts() {
    for c in cases() {
        let (ek_len, _, _, _) = parts(c.alg);
        let d = scalar_of(c.alg, &c.dk);
        assert_eq!(c.ek[ek_len..], point_of(c.alg, &d)[..], "{}", c.alg.name());
        assert_eq!(c.ek[ek_len], 0x04);
    }
}

/// Encapsulation rebuilt by transcription: ML-KEM's own encapsulation of
/// `m`, the ephemeral point and SP 800-56A `Z` from `ic_ec`, and
///
/// ```text
/// ss = SHA3-256(mlkemSS || tradSS || tradCT || tradPK || Label)
/// ```
///
/// with the label written from the draft. The ciphertext and the secret must
/// equal `encapsulate_derand`'s, and the draft's private key must
/// decapsulate the ciphertext to the same secret.
#[test]
fn encapsulation_matches_a_transcription_of_the_draft() {
    for c in cases() {
        let alg = c.alg;
        let (ek_len, ct_len, n, _) = parts(alg);
        let m = [0x3cu8; 32];
        let mut scalar = vec![0u8; n];
        for (i, b) in scalar.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        scalar[0] = 0x01;

        let (ct_pq, ss_pq) = mlkem_encapsulate(alg, &m, &c.ek[..ek_len]);
        let trad_pk = &c.ek[ek_len..];
        let trad_ct = point_of(alg, &scalar);
        let trad_ss = agree(alg, &scalar, trad_pk);
        let mut h = ic_hash::Sha3_256::new();
        for part in [&ss_pq[..], &trad_ss, &trad_ct, trad_pk, draft_label(alg)] {
            h.update(part);
        }
        let want_ss: [u8; 32] = h.finalize().as_ref().try_into().unwrap();
        let want_ct = [ct_pq, trad_ct].concat();
        assert_eq!(want_ct.len(), ct_len + parts(alg).3);

        let mut ct = vec![0u8; alg.ciphertext_len()];
        let mut ss = [0u8; 32];
        ck::encapsulate_derand(alg, &c.ek, &m, &scalar, &mut ct, &mut ss).unwrap();
        assert_eq!(ct, want_ct, "{}: ciphertext", alg.name());
        assert_eq!(ss, want_ss, "{}: shared secret", alg.name());

        let mut back = [0u8; 32];
        ck::decapsulate(alg, &c.dk, &ct, &mut back).unwrap();
        assert_eq!(back, want_ss, "{}: decapsulated", alg.name());
    }
}

/// Fresh keys round-trip, and two keys or two encapsulations differ.
#[test]
fn generated_keys_round_trip() {
    let mut rng = ic_drbg::Rng::from_entropy(&[0x77; 48], b"composite kem round trip").unwrap();
    for alg in CompositeKem::ALL {
        let mut sk = vec![0u8; alg.private_key_len()];
        let mut pk = vec![0u8; alg.public_key_len()];
        ck::generate(alg, &mut rng, &mut sk, &mut pk).unwrap();
        let mut sk2 = vec![0u8; alg.private_key_len()];
        let mut pk2 = vec![0u8; alg.public_key_len()];
        ck::generate(alg, &mut rng, &mut sk2, &mut pk2).unwrap();
        assert_ne!(sk, sk2);
        assert_ne!(pk, pk2);
        let mut derived = vec![0u8; alg.public_key_len()];
        ck::public_key(alg, &sk, &mut derived).unwrap();
        assert_eq!(derived, pk);

        let mut ct = vec![0u8; alg.ciphertext_len()];
        let mut ct2 = vec![0u8; alg.ciphertext_len()];
        let (mut sent, mut sent2, mut got) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        ck::encapsulate(alg, &mut rng, &pk, &mut ct, &mut sent).unwrap();
        ck::encapsulate(alg, &mut rng, &pk, &mut ct2, &mut sent2).unwrap();
        assert_ne!(ct, ct2);
        assert_ne!(sent, sent2);
        ck::decapsulate(alg, &sk, &ct, &mut got).unwrap();
        assert_eq!(got, sent);
        ck::decapsulate(alg, &sk2, &ct, &mut got).unwrap();
        assert_ne!(got, sent, "another key decapsulates to another secret");
    }
}

/// Against the rule: a public key is refused at every length but its own,
/// with its point compressed, off the curve, or the identity, and with an
/// ML-KEM coefficient of `q` or more -- by `validate_public_key` and by
/// encapsulation alike, which then leave no ciphertext and no secret.
#[test]
fn public_keys_are_fully_validated() {
    let mut rng = ic_drbg::Rng::from_entropy(&[0x78; 48], b"composite kem validation").unwrap();
    for c in cases() {
        let alg = c.alg;
        let (ek_len, _, n, pt) = parts(alg);
        let refused = |pk: &[u8], why: &str, kind: ErrorKind| {
            let mut rng2 = ic_drbg::Rng::from_entropy(&[0x79; 48], b"x").unwrap();
            let e = ck::validate_public_key(alg, pk).expect_err(why);
            assert_eq!(e.kind(), kind, "{}: {why}", alg.name());
            let mut ct = vec![0xeeu8; alg.ciphertext_len()];
            let mut ss = [0xeeu8; 32];
            let e = ck::encapsulate(alg, &mut rng2, pk, &mut ct, &mut ss).expect_err(why);
            assert_eq!(e.kind(), kind, "{}: {why}", alg.name());
            assert!(
                ct.iter().all(|b| *b == 0) && ss == [0u8; 32],
                "{why}: cleared"
            );
        };

        let mut long = c.ek.clone();
        long.push(0);
        refused(&long, "a byte long", ErrorKind::InvalidLength);
        refused(
            &c.ek[..c.ek.len() - 1],
            "a byte short",
            ErrorKind::InvalidLength,
        );

        // The point compressed, padded back to the uncompressed length so
        // that only the form is wrong.
        let mut compressed = c.ek.clone();
        compressed[ek_len] = 0x02 | (c.ek[ek_len + pt - 1] & 1);
        refused(&compressed, "compressed point", ErrorKind::InvalidParameter);

        let mut off = c.ek.clone();
        off[ek_len + pt - 1] ^= 1;
        refused(&off, "point off the curve", ErrorKind::InvalidParameter);

        let mut identity = c.ek.clone();
        identity[ek_len..].fill(0);
        refused(&identity, "the identity", ErrorKind::InvalidParameter);

        // A coordinate of p or more: all ones is above every NIST prime.
        let mut big = c.ek.clone();
        big[ek_len + 1..ek_len + 1 + n].fill(0xff);
        refused(&big, "x not below p", ErrorKind::InvalidParameter);

        // The first ML-KEM coefficient set to 4095, above q = 3329.
        let mut coeff = c.ek.clone();
        coeff[0] = 0xff;
        coeff[1] |= 0x0f;
        refused(
            &coeff,
            "ML-KEM coefficient at or above q",
            ErrorKind::MalformedEncoding,
        );

        // And the genuine key still works.
        let mut ct = vec![0u8; alg.ciphertext_len()];
        let mut ss = [0u8; 32];
        ck::encapsulate(alg, &mut rng, &c.ek, &mut ct, &mut ss).unwrap();
    }
}

/// Against the rule: a ciphertext of the wrong length, or whose ECDH half is
/// not an uncompressed point on the curve, is refused and the secret zeroed;
/// one whose ML-KEM half was altered decapsulates, by implicit rejection, to
/// another secret.
#[test]
fn ciphertexts_are_checked_and_ml_kem_rejects_implicitly() {
    for c in cases() {
        let alg = c.alg;
        let (_, ct_len, _, pt) = parts(alg);
        let refused = |ct: &[u8], why: &str, kind: ErrorKind| {
            let mut ss = [0xeeu8; 32];
            let e = ck::decapsulate(alg, &c.dk, ct, &mut ss).expect_err(why);
            assert_eq!(e.kind(), kind, "{}: {why}", alg.name());
            assert_eq!(ss, [0u8; 32], "{why}: cleared");
        };
        let mut long = c.c.clone();
        long.push(0);
        refused(&long, "a byte long", ErrorKind::InvalidLength);
        refused(
            &c.c[..c.c.len() - 1],
            "a byte short",
            ErrorKind::InvalidLength,
        );
        let mut off = c.c.clone();
        off[ct_len + pt - 1] ^= 1;
        refused(&off, "point off the curve", ErrorKind::InvalidParameter);
        let mut compressed = c.c.clone();
        compressed[ct_len] = 0x03;
        refused(&compressed, "compressed point", ErrorKind::InvalidParameter);

        let mut tampered = c.c.clone();
        tampered[5] ^= 0x40;
        let mut ss = [0u8; 32];
        ck::decapsulate(alg, &c.dk, &tampered, &mut ss).unwrap();
        assert_ne!(ss, c.k, "{}", alg.name());
    }
}

/// Against the rule: a private key of the wrong length, with any framing
/// byte of its `ECPrivateKey` changed, naming another curve, or with a scalar
/// of zero or at least the order, is refused everywhere it is read.
#[test]
fn private_keys_are_the_drafts_form_or_refused() {
    for c in cases() {
        let alg = c.alg;
        let (_, _, n, _) = parts(alg);
        let refused = |sk: &[u8], why: &str, kind: ErrorKind| {
            let mut pk = vec![0u8; alg.public_key_len()];
            let e = ck::public_key(alg, sk, &mut pk).expect_err(why);
            assert_eq!(e.kind(), kind, "{}: {why}", alg.name());
            let mut ss = [0xeeu8; 32];
            let e = ck::decapsulate(alg, sk, &c.c, &mut ss).expect_err(why);
            assert_eq!(e.kind(), kind, "{}: {why}", alg.name());
            assert_eq!(ss, [0u8; 32]);
        };
        let mut long = c.dk.clone();
        long.push(0);
        refused(&long, "a byte long", ErrorKind::InvalidLength);
        refused(
            &c.dk[..c.dk.len() - 1],
            "a byte short",
            ErrorKind::InvalidLength,
        );

        // Every framing byte, before and after the scalar.
        let framing = (64..71).chain(71 + n..c.dk.len());
        for at in framing {
            let mut bad = c.dk.clone();
            bad[at] ^= 0x01;
            refused(&bad, "framing byte changed", ErrorKind::MalformedEncoding);
        }

        let mut zero = c.dk.clone();
        zero[71..71 + n].fill(0);
        refused(&zero, "zero scalar", ErrorKind::InvalidParameter);
        // At least the order: all ones is, for P-256 and P-384; P-521's
        // scalar has 521 significant bits in 66 bytes, so all ones is too.
        let mut big = c.dk.clone();
        big[71..71 + n].fill(0xff);
        refused(&big, "scalar not below n", ErrorKind::InvalidParameter);

        let seed: [u8; 64] = c.dk[..64].try_into().unwrap();
        let mut out = vec![0u8; alg.private_key_len()];
        let e = ck::private_key_from_parts(alg, &seed, &vec![0u8; n], &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidParameter);
        let e = ck::private_key_from_parts(alg, &seed, &vec![1u8; n + 1], &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidLength);
    }
}

/// A key of one composite is not a key of another of the same curve: the
/// lengths of the two P-384 composites' private keys are equal, and their
/// public keys and labels differ, so ML-KEM-768's key under ML-KEM-1024
/// derives a different public key and nothing decapsulates across them.
#[test]
fn the_two_p384_composites_do_not_mix() {
    let all = cases();
    let k768 = all
        .iter()
        .find(|c| c.alg == CompositeKem::MlKem768EcdhP384)
        .unwrap();
    let k1024 = all
        .iter()
        .find(|c| c.alg == CompositeKem::MlKem1024EcdhP384)
        .unwrap();
    assert_eq!(k768.dk.len(), k1024.dk.len());
    let mut pk = vec![0u8; k1024.alg.public_key_len()];
    ck::public_key(k1024.alg, &k768.dk, &mut pk).unwrap();
    assert_ne!(pk, k1024.ek);
    let mut ss = [0u8; 32];
    ck::decapsulate(k1024.alg, &k768.dk, &k1024.c, &mut ss).unwrap();
    assert_ne!(ss, k1024.k);
}

/// A second source: the example in draft-ietf-lamps-cms-composite-kem-04,
/// Appendix B, made by that draft's authors for CMS `KEMRecipientInfo`. Bob's
/// id-MLKEM768-ECDH-P256-SHA3-256 private key (B.2) derives his public key
/// (B.1) and decapsulates the ciphertext Alice made for him to the shared
/// secret B.1 gives.
#[test]
fn the_cms_drafts_example_decapsulates() {
    let text = include_str!("data/composite-mlkem-draft23.json");
    let json = ic_json::parse(text).expect("json");
    let v = json.get("cms_example").expect("cms_example");
    let field = |k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    let alg = CompositeKem::MlKem768EcdhP256;
    assert_eq!(v.get("tcId").and_then(|x| x.as_str()), Some(alg.name()));
    let mut ek = vec![0u8; alg.public_key_len()];
    ck::public_key(alg, &field("dk"), &mut ek).unwrap();
    assert_eq!(ek, field("ek"));
    let mut k = [0u8; 32];
    ck::decapsulate(alg, &field("dk"), &field("c"), &mut k).unwrap();
    assert_eq!(k.to_vec(), field("k"));
}
