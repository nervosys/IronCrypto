//! `ic_sig::cose` against COSE_Sign1 messages a second implementation made.
//!
//! `testvectors/cose-sign1.json`, from `scripts/gen_cose_vectors.py`, writes
//! its CBOR and COSE structures from RFC 8949, RFC 9052, RFC 9053, RFC 8230,
//! RFC 9360 and RFC 9864 independently of the Rust, and signs with pyca
//! `cryptography`. For each case:
//!
//! - the message verifies, under the key the case names, with its detached
//!   payload and external data, and its `x5chain` reads back as the
//!   certificates it carries;
//! - the `Sig_structure` built from the message is the script's ToBeSigned,
//!   byte for byte;
//! - the message fails as a signature under other external data, and under
//!   another payload where the payload is detached;
//! - where signing is deterministic (Ed25519, under EdDSA and under RFC
//!   9864's Ed25519), signing the same inputs here gives the script's
//!   message byte for byte, headers and all.
//!
//! RFC 9052 appendix C.2.1, the published vector, is checked in
//! `crates/ic-sig/src/cose/tests.rs` and by the self-test.

use ic_core::ErrorKind;
use ic_vectors::{hex_field, VectorFile};
use ironcrypto::sig::cose::{self, cbor, Algorithm, Label, Sign1Builder, Value};
use ironcrypto::sig::PublicKey;

fn unhex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).unwrap();
    out
}

fn chain_of(field: &str) -> Vec<Vec<u8>> {
    if field.is_empty() {
        return Vec::new();
    }
    field.split(',').map(unhex).collect()
}

/// A map's entries, each label with its value's encoding.
fn entries(map: &[u8]) -> Vec<(Label<'_>, &[u8])> {
    let cbor::Item::Map(mut seq) = cbor::read_one(map).unwrap() else {
        panic!("not a map");
    };
    let mut out = Vec::new();
    while let Some((key, _)) = seq.next_item().unwrap() {
        let label = match key {
            cbor::Item::Text(t) => Label::Text(t),
            other => Label::Int(other.as_i64().unwrap()),
        };
        let (_, value) = seq.next_item().unwrap().unwrap();
        out.push((label, value));
    }
    out
}

#[test]
fn messages_from_a_second_implementation_verify_and_ed25519_matches_byte_for_byte() {
    let Some(file) = VectorFile::load_or_report("cose-sign1") else {
        return;
    };
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x19; 48], b"cose test").unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let mut deterministic = 0;
    for case in &file.cases {
        let name = case["alg"].as_str();
        let alg = Algorithm::ALL
            .iter()
            .copied()
            .find(|a| a.name() == name)
            .unwrap_or_else(|| panic!("{name}"));
        let spki = hex_field(case, "spki");
        let cose_bytes = hex_field(case, "cose");
        let payload = hex_field(case, "payload");
        let aad = hex_field(case, "external_aad");
        let detached = case["detached"] == "01";
        let chain = chain_of(&case["x5chain"]);
        let chain_refs: Vec<&[u8]> = chain.iter().map(|c| &c[..]).collect();
        let given = detached.then_some(&payload[..]);

        let eddsa = matches!(alg, Algorithm::EdDsa | Algorithm::Ed25519);
        if cfg!(ic_approved_only) && eddsa {
            let key = PublicKey::from_spki(&spki).unwrap();
            assert_eq!(
                cose::verify1(&cose_bytes, given, &aad, &key)
                    .unwrap_err()
                    .kind(),
                ErrorKind::NotApprovedInFipsMode
            );
            continue;
        }

        let key = PublicKey::from_spki(&spki).unwrap();
        let v = cose::verify1(&cose_bytes, given, &aad, &key)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(v.alg(), alg);
        assert_eq!(v.x5chain(), &chain_refs[..], "{name}");
        assert_eq!(
            v.payload(),
            if detached { None } else { Some(&payload[..]) }
        );
        assert_eq!(
            cose::sig_structure(v.message().protected_bytes(), &aad, &payload),
            hex_field(case, "tbs"),
            "{name}: ToBeSigned"
        );

        let mut other = aad.clone();
        other.push(0);
        assert_eq!(
            cose::verify1(&cose_bytes, given, &other, &key)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );
        if detached {
            let mut wrong = payload.clone();
            wrong[0] ^= 1;
            assert_eq!(
                cose::verify1(&cose_bytes, Some(&wrong), &aad, &key)
                    .unwrap_err()
                    .kind(),
                ErrorKind::AuthenticationFailed
            );
        }

        if case["kind"] == "deterministic" {
            // The same inputs, through the builder, give the same message.
            let seed = hex_field(case, "seed");
            let mut pkcs8 = [0u8; 64];
            let n = ironcrypto::pkix::PrivateKeyInfo::Ed25519(&seed)
                .to_der(&mut pkcs8)
                .unwrap();
            let signer = ironcrypto::sig::SoftwareSigner::from_pkcs8(&pkcs8[..n]).unwrap();
            let kid = hex_field(case, "kid");
            let protected_extra = hex_field(case, "protected_extra");
            let unprotected_extra = hex_field(case, "unprotected_extra");
            let mut b = Sign1Builder::new(alg)
                .x5chain(&chain_refs)
                .external_aad(&aad);
            if !kid.is_empty() {
                b = b.kid(&kid);
            }
            for (label, value) in entries(&protected_extra) {
                b = b.protected(label, Value::Cbor(value));
            }
            for (label, value) in entries(&unprotected_extra) {
                b = b.unprotected(label, Value::Cbor(value));
            }
            let ours = if detached {
                b.sign_detached(&payload, &signer, &mut rng)
            } else {
                b.sign(&payload, &signer, &mut rng)
            }
            .unwrap();
            assert_eq!(
                ours, cose_bytes,
                "{name}: not the second implementation's bytes"
            );
            deterministic += 1;
        }
        seen.insert(name.to_string());
    }
    let want = if cfg!(ic_approved_only) { 6 } else { 8 };
    assert_eq!(seen.len(), want, "{seen:?}");
    assert_eq!(deterministic, if cfg!(ic_approved_only) { 0 } else { 3 });
}
