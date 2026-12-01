//! secp256k1 and the Brainpool r1 curves against C2SP Wycheproof and RFC 7027.
//!
//! The vector files are the unmodified C2SP files, in `tests/data/`, from
//! <https://github.com/C2SP/wycheproof/tree/main/testvectors_v1> (commit
//! c0cfeee0654850a5f407628a00381e6e685227cd of `main`, fetched 2026-12-01):
//!
//! * `ecdh_{secp256k1,brainpoolP256r1,brainpoolP384r1,brainpoolP512r1}_test.json`
//!   -- ECDH with the peer's key as an X.509 SubjectPublicKeyInfo;
//! * `ecdsa_{secp256k1,brainpoolP256r1}_sha256_test.json`,
//!   `ecdsa_brainpoolP384r1_sha384_test.json` and
//!   `ecdsa_brainpoolP512r1_sha512_test.json` -- ASN.1 DER signatures;
//! * the same four with `_p1363` -- fixed-width `r || s`.
//!
//! `rfc7027_brainpool_ecdh.json` holds RFC 7027 Appendix A, transcribed by
//! script from the RFC text (<https://www.rfc-editor.org/rfc/rfc7027>).
//!
//! Every case runs. The rule for each: `valid` is accepted and matches, `invalid`
//! is refused, `acceptable` is either and is counted. What a raw-point and
//! raw-signature API cannot judge is counted and printed, not dropped:
//!
//! * ECDH SubjectPublicKeyInfo cases whose ASN.1 is malformed (`InvalidAsn`),
//!   which this test's strict DER reader refuses before the library sees a
//!   point -- the library takes a SEC1 point, not an SPKI;
//! * ECDH cases that name another curve or give explicit parameters
//!   (`WrongCurve`, `UnnamedCurve`): the point is still given to the library,
//!   and it is counted whether it was refused, but the SEC1 point carries no
//!   curve identity, so acceptance is not an error where the point happens to
//!   be valid on this curve;
//! * ECDSA signatures whose DER is not strictly DER, refused by this test's
//!   reader (the library takes `r || s`).

#![cfg(not(ic_approved_only))]

use ic_core::traits::{KeyAgreement, SignatureScheme};
use ic_ec::brainpool::{p256r1, p384r1, p512r1};
use ic_ec::secp256k1;
use ic_json::Json;
use std::collections::BTreeMap;

type AgreeFn = fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>;
type VerifyFn = fn(&[u8], &[u8], &[u8]) -> ic_core::Result<()>;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn text<'a>(v: &'a Json, key: &str) -> &'a str {
    v.get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("no string {key}"))
}

fn array<'a>(v: &'a Json, key: &str) -> &'a [Json] {
    v.get(key)
        .and_then(Json::as_array)
        .unwrap_or_else(|| panic!("no array {key}"))
}

fn count(tally: &mut BTreeMap<String, usize>, key: String) {
    *tally.entry(key).or_insert(0) += 1;
}

/// One DER element: tag, content, and what follows. Strict: definite length,
/// minimal length octets.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&l0, rest) = rest.split_first()?;
    let (len, rest) = if l0 < 0x80 {
        (l0 as usize, rest)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
        if len < 0x80 {
            return None;
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// A SubjectPublicKeyInfo's algorithm parameters' OID (the curve, if named)
/// and its public-key bytes. `None` when the structure is not strict DER.
fn spki(der: &[u8]) -> Option<(Option<Vec<u8>>, Vec<u8>)> {
    let (tag, body, rest) = tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, alg, after) = tlv(body)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, key, tail) = tlv(after)?;
    if tag != 0x03 || !tail.is_empty() || key.is_empty() || key[0] != 0 {
        return None;
    }
    // id-ecPublicKey, then either a curve OID or something else (explicit
    // parameters).
    let (tag, alg_oid, params) = tlv(alg)?;
    if tag != 0x06 || alg_oid != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01] {
        return None;
    }
    let curve = match tlv(params) {
        Some((0x06, oid, [])) => Some(oid.to_vec()),
        _ => None,
    };
    Some((curve, key[1..].to_vec()))
}

/// A strict DER ECDSA signature to fixed-width `r || s` of `width` bytes each.
/// `Err` says why it is not one.
fn der_signature(der: &[u8], width: usize) -> Result<Vec<u8>, &'static str> {
    let (tag, body, rest) = tlv(der).ok_or("not DER")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("not a SEQUENCE");
    }
    let mut out = vec![0u8; 2 * width];
    let mut rest = body;
    for half in 0..2 {
        let (tag, int, tail) = tlv(rest).ok_or("not DER")?;
        if tag != 0x02 || int.is_empty() {
            return Err("not an INTEGER");
        }
        if int[0] & 0x80 != 0 {
            return Err("negative INTEGER");
        }
        if int.len() > 1 && int[0] == 0 && int[1] & 0x80 == 0 {
            return Err("INTEGER not minimal");
        }
        let int = if int[0] == 0 { &int[1..] } else { int };
        if int.len() > width {
            return Err("INTEGER wider than the order");
        }
        out[half * width + width - int.len()..(half + 1) * width].copy_from_slice(int);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("trailing bytes");
    }
    Ok(out)
}

struct Ecdh {
    name: &'static str,
    file: &'static str,
    curve_oid: &'static [u8],
    width: usize,
    agree: AgreeFn,
}

#[allow(clippy::type_complexity)]
fn ecdh_curves() -> [Ecdh; 4] {
    [
        Ecdh {
            name: "secp256k1",
            file: include_str!("data/ecdh_secp256k1_test.json"),
            curve_oid: &[0x2b, 0x81, 0x04, 0x00, 0x0a],
            width: 32,
            agree: secp256k1::EcdhSecp256k1::agree,
        },
        Ecdh {
            name: "brainpoolP256r1",
            file: include_str!("data/ecdh_brainpoolP256r1_test.json"),
            curve_oid: &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            width: 32,
            agree: p256r1::EcdhBrainpoolP256r1::agree,
        },
        Ecdh {
            name: "brainpoolP384r1",
            file: include_str!("data/ecdh_brainpoolP384r1_test.json"),
            curve_oid: &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b],
            width: 48,
            agree: p384r1::EcdhBrainpoolP384r1::agree,
        },
        Ecdh {
            name: "brainpoolP512r1",
            file: include_str!("data/ecdh_brainpoolP512r1_test.json"),
            curve_oid: &[0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0d],
            width: 64,
            agree: p512r1::EcdhBrainpoolP512r1::agree,
        },
    ]
}

/// The prepared-key path for the same curve, to hold it to `agree`.
fn prepared(name: &str, peer: &[u8], d: &[u8], out: &mut [u8]) -> ic_core::Result<()> {
    match name {
        "secp256k1" => secp256k1::PreparedPublicKey::new(peer).and_then(|k| k.agree(d, out)),
        "brainpoolP256r1" => p256r1::PreparedPublicKey::new(peer).and_then(|k| k.agree(d, out)),
        "brainpoolP384r1" => p384r1::PreparedPublicKey::new(peer).and_then(|k| k.agree(d, out)),
        _ => p512r1::PreparedPublicKey::new(peer).and_then(|k| k.agree(d, out)),
    }
}

#[test]
fn ecdh_matches_wycheproof() {
    for c in ecdh_curves() {
        let file = ic_json::parse(c.file).unwrap();
        let mut tally = BTreeMap::new();
        for group in array(&file, "testGroups") {
            for t in array(group, "tests") {
                let (id, result) = (t.get("tcId").unwrap().as_i64().unwrap(), text(t, "result"));
                let what = format!("{} tcId {id} [{}]", c.name, text(t, "comment"));
                let der = hex(text(t, "public"));
                let Some((oid, point)) = spki(&der) else {
                    // Malformed ASN.1: not something a raw-point API sees.
                    assert_ne!(result, "valid", "{what}: valid but not strict DER");
                    count(&mut tally, format!("{result} skipped: malformed SPKI"));
                    continue;
                };
                let named_ours = oid.as_deref() == Some(c.curve_oid);

                // The private key is an integer: strip a sign byte, pad.
                let private = hex(text(t, "private"));
                let sig: Vec<u8> = private.iter().copied().skip_while(|b| *b == 0).collect();
                assert!(sig.len() <= c.width, "{what}: private key too wide");
                let mut d = vec![0u8; c.width - sig.len()];
                d.extend_from_slice(&sig);

                let mut out = vec![0u8; c.width];
                let got = (c.agree)(&d, &point, &mut out);
                let mut out2 = vec![0u8; c.width];
                let got2 = prepared(c.name, &point, &d, &mut out2);
                assert_eq!(got.is_ok(), got2.is_ok(), "{what}: prepared disagrees");
                if got.is_ok() {
                    assert_eq!(out, out2, "{what}: prepared secret differs");
                }
                let accepted = got.is_ok();
                if !named_ours {
                    // Another curve's OID or explicit parameters: not
                    // judgeable from the point alone, counted.
                    count(
                        &mut tally,
                        format!(
                            "{result} other-curve SPKI, point {}",
                            if accepted { "accepted" } else { "refused" }
                        ),
                    );
                    assert_ne!(result, "valid", "{what}: valid but names another curve");
                    continue;
                }
                match result {
                    "valid" => {
                        assert!(accepted, "{what}: valid and refused: {got:?}");
                        assert_eq!(out, hex(text(t, "shared")), "{what}: wrong secret");
                    }
                    "invalid" => assert!(!accepted, "{what}: invalid and accepted"),
                    "acceptable" => {
                        if accepted {
                            assert_eq!(out, hex(text(t, "shared")), "{what}: wrong secret");
                        }
                    }
                    other => panic!("verdict {other}"),
                }
                count(
                    &mut tally,
                    format!("{result} {}", if accepted { "accepted" } else { "refused" }),
                );
            }
        }
        println!("{} ECDH: {tally:#?}", c.name);
        let total: usize = tally.values().sum();
        assert_eq!(
            total as i64,
            file.get("numberOfTests").unwrap().as_i64().unwrap(),
            "{}: some case was not run",
            c.name
        );
        // Every valid case ran and was accepted: none were skipped.
        let valid = tally.get("valid accepted").copied().unwrap_or(0);
        assert!(valid > 400, "{}: only {valid} valid cases", c.name);
        assert!(
            !tally
                .keys()
                .any(|k| k.starts_with("valid ") && !k.ends_with("accepted")),
            "{tally:?}"
        );
        // The invalid-point cases that must be caught by the on-curve check.
        assert!(tally.get("invalid refused").copied().unwrap_or(0) >= 20);
    }
}

struct Ecdsa {
    name: &'static str,
    der_file: &'static str,
    p1363_file: &'static str,
    width: usize,
    verify: VerifyFn,
}

fn ecdsa_curves() -> [Ecdsa; 4] {
    [
        Ecdsa {
            name: "secp256k1/SHA-256",
            der_file: include_str!("data/ecdsa_secp256k1_sha256_test.json"),
            p1363_file: include_str!("data/ecdsa_secp256k1_sha256_p1363_test.json"),
            width: 32,
            verify: secp256k1::EcdsaSecp256k1Sha256::verify,
        },
        Ecdsa {
            name: "brainpoolP256r1/SHA-256",
            der_file: include_str!("data/ecdsa_brainpoolP256r1_sha256_test.json"),
            p1363_file: include_str!("data/ecdsa_brainpoolP256r1_sha256_p1363_test.json"),
            width: 32,
            verify: p256r1::EcdsaBrainpoolP256r1Sha256::verify,
        },
        Ecdsa {
            name: "brainpoolP384r1/SHA-384",
            der_file: include_str!("data/ecdsa_brainpoolP384r1_sha384_test.json"),
            p1363_file: include_str!("data/ecdsa_brainpoolP384r1_sha384_p1363_test.json"),
            width: 48,
            verify: p384r1::EcdsaBrainpoolP384r1Sha384::verify,
        },
        Ecdsa {
            name: "brainpoolP512r1/SHA-512",
            der_file: include_str!("data/ecdsa_brainpoolP512r1_sha512_test.json"),
            p1363_file: include_str!("data/ecdsa_brainpoolP512r1_sha512_p1363_test.json"),
            width: 64,
            verify: p512r1::EcdsaBrainpoolP512r1Sha512::verify,
        },
    ]
}

fn run_ecdsa(c: &Ecdsa, file: &str, der: bool) {
    let file = ic_json::parse(file).unwrap();
    let mut tally = BTreeMap::new();
    for group in array(&file, "testGroups") {
        let key = hex(text(group.get("publicKey").unwrap(), "uncompressed"));
        for t in array(group, "tests") {
            let (id, result) = (t.get("tcId").unwrap().as_i64().unwrap(), text(t, "result"));
            let what = format!(
                "{} {} tcId {id} [{}]",
                c.name,
                if der { "DER" } else { "P1363" },
                text(t, "comment")
            );
            let (msg, sig) = (hex(text(t, "msg")), hex(text(t, "sig")));
            let sig = if der {
                match der_signature(&sig, c.width) {
                    Ok(s) => s,
                    Err(why) => {
                        assert_ne!(result, "valid", "{what}: valid but {why}");
                        count(&mut tally, format!("{result} refused by DER reader"));
                        continue;
                    }
                }
            } else {
                sig
            };
            let accepted = (c.verify)(&key, &msg, &sig).is_ok();
            match result {
                "valid" => assert!(accepted, "{what}: valid and refused"),
                "invalid" => assert!(!accepted, "{what}: invalid and accepted"),
                "acceptable" => {}
                other => panic!("verdict {other}"),
            }
            count(
                &mut tally,
                format!("{result} {}", if accepted { "accepted" } else { "refused" }),
            );
        }
    }
    println!(
        "{} {}: {tally:#?}",
        c.name,
        if der { "DER" } else { "P1363" }
    );
    let total: usize = tally.values().sum();
    assert_eq!(
        total as i64,
        file.get("numberOfTests").unwrap().as_i64().unwrap(),
        "{}: some case was not run",
        c.name
    );
    assert!(
        tally.get("valid accepted").copied().unwrap_or(0) >= 100,
        "{tally:?}"
    );
    assert!(
        !tally
            .keys()
            .any(|k| k.starts_with("valid ") && !k.ends_with("accepted")),
        "{tally:?}"
    );
}

#[test]
fn ecdsa_der_matches_wycheproof() {
    for c in ecdsa_curves() {
        run_ecdsa(&c, c.der_file, true);
    }
}

#[test]
fn ecdsa_p1363_matches_wycheproof() {
    for c in ecdsa_curves() {
        run_ecdsa(&c, c.p1363_file, false);
    }
}

/// RFC 7027 Appendix A: both sides of each exchange, public keys from the
/// private ones, and the shared x-coordinate.
#[test]
fn rfc7027_brainpool_ecdh() {
    let file = ic_json::parse(include_str!("data/rfc7027_brainpool_ecdh.json")).unwrap();
    let cases: [(&str, ECDHFns); 3] = [
        (
            "brainpoolP256r1",
            (
                p256r1::EcdhBrainpoolP256r1::public_key,
                p256r1::EcdhBrainpoolP256r1::agree,
            ),
        ),
        (
            "brainpoolP384r1",
            (
                p384r1::EcdhBrainpoolP384r1::public_key,
                p384r1::EcdhBrainpoolP384r1::agree,
            ),
        ),
        (
            "brainpoolP512r1",
            (
                p512r1::EcdhBrainpoolP512r1::public_key,
                p512r1::EcdhBrainpoolP512r1::agree,
            ),
        ),
    ];
    for (name, (public_key, agree)) in cases {
        let v = file.get(name).unwrap();
        let f = |k: &str| hex(text(v, k));
        let w = f("dA").len();
        let sec1 = |x: Vec<u8>, y: Vec<u8>| [vec![4u8], x, y].concat();
        let (qa, qb) = (sec1(f("x_qA"), f("y_qA")), sec1(f("x_qB"), f("y_qB")));
        let mut got = vec![0u8; 1 + 2 * w];
        public_key(&f("dA"), &mut got).unwrap();
        assert_eq!(got, qa, "{name}: Q_A");
        public_key(&f("dB"), &mut got).unwrap();
        assert_eq!(got, qb, "{name}: Q_B");
        let mut z = vec![0u8; w];
        agree(&f("dA"), &qb, &mut z).unwrap();
        assert_eq!(z, f("x_Z"), "{name}: A's secret");
        agree(&f("dB"), &qa, &mut z).unwrap();
        assert_eq!(z, f("x_Z"), "{name}: B's secret");
    }
}

type ECDHFns = (
    fn(&[u8], &mut [u8]) -> ic_core::Result<()>,
    fn(&[u8], &[u8], &mut [u8]) -> ic_core::Result<()>,
);
