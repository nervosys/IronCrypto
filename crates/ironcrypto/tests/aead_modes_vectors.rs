//! AES-CCM, AES-SIV, AES-OCB3 and AES-XTS against published vectors.
//!
//! The files are `testvectors/aes-ccm.json`, `aes-siv.json`, `aes-ocb3.json`
//! and `aes-xts.json`, built from the documents they name by
//! `scripts/gen_aead_modes_vectors.py`; each case says which document and
//! where. Every case in each source is here, not a selection.
//!
//! Wycheproof marks some of its cases `invalid`. For those the verdict is the
//! test: they must be refused, and a case that is refused by a rule of this
//! library, such as a nonce length SP 800-38C does not define, is counted
//! separately from one refused by authentication so that neither can stand in
//! for the other.

use std::collections::BTreeMap;

use ic_vectors::{hex, hex_field, VectorFile};
use ironcrypto::cipher;
use ironcrypto::core_types::traits::Aead;
use ironcrypto::core_types::ErrorKind;

type Tally = BTreeMap<String, usize>;
type Sealed = ironcrypto::core_types::Result<(Vec<u8>, Vec<u8>)>;
type Opened = ironcrypto::core_types::Result<Vec<u8>>;

fn count(t: &mut Tally, key: impl Into<String>) {
    *t.entry(key.into()).or_insert(0) += 1;
}

fn source(case: &BTreeMap<String, String>) -> &str {
    case.get("source").map(String::as_str).unwrap_or("?")
}

/// Seal and open one case with whichever AEAD type `$seal` and `$open` name.
/// Returns the pair of results, so each test can judge them its own way.
fn run_aead<A: Aead>(
    aead: &A,
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    ct: &[u8],
    tag: &[u8],
) -> (Sealed, Opened) {
    let mut sealed = pt.to_vec();
    let mut made = vec![0u8; tag.len()];
    let seal = aead
        .seal_detached(nonce, aad, &mut sealed, &mut made)
        .map(|()| (sealed, made));
    let mut opened = ct.to_vec();
    let open = aead
        .open_detached(nonce, aad, &mut opened, tag)
        .map(|()| opened);
    (seal, open)
}

#[test]
fn aes_ccm_matches_sp800_38c_rfc3610_and_wycheproof() {
    let Some(file) = VectorFile::load_or_report("aes-ccm") else {
        panic!("testvectors/aes-ccm.json is bundled and must be present");
    };
    let mut tally = Tally::new();
    for case in &file.cases {
        let (key, nonce, aad, pt, ct, tag) = (
            hex_field(case, "key"),
            hex_field(case, "nonce"),
            hex_field(case, "aad"),
            hex_field(case, "pt"),
            hex_field(case, "ct"),
            hex_field(case, "tag"),
        );
        let (seal, open) = match key.len() {
            16 => run_aead(
                &cipher::Aes128Ccm::new(&key).unwrap(),
                &nonce,
                &aad,
                &pt,
                &ct,
                &tag,
            ),
            32 => run_aead(
                &cipher::Aes256Ccm::new(&key).unwrap(),
                &nonce,
                &aad,
                &pt,
                &ct,
                &tag,
            ),
            24 => run_aead(
                &cipher::Aes192Ccm::new(&key).unwrap(),
                &nonce,
                &aad,
                &pt,
                &ct,
                &tag,
            ),
            n => panic!("{}: a {n}-byte key", source(case)),
        };
        let defined = (7..=13).contains(&nonce.len())
            && (4..=16).contains(&tag.len())
            && tag.len().is_multiple_of(2);
        if !defined {
            // Not a shape SP 800-38C defines: refused in both directions,
            // whatever Wycheproof's verdict.
            assert!(open.is_err(), "{}", source(case));
            assert!(seal.is_err(), "{}", source(case));
            count(&mut tally, "refused by rule");
            continue;
        }
        match case["result"].as_str() {
            "valid" => {
                let (sealed, made) = seal.unwrap_or_else(|e| panic!("{}: {e:?}", source(case)));
                assert_eq!(hex(&sealed), hex(&ct), "{}", source(case));
                assert_eq!(hex(&made), hex(&tag), "{}", source(case));
                assert_eq!(hex(&open.unwrap()), hex(&pt), "{}", source(case));
                count(&mut tally, "valid accepted");
            }
            "invalid" => {
                let e = open.expect_err(source(case));
                assert_eq!(
                    e.kind(),
                    ErrorKind::AuthenticationFailed,
                    "{}",
                    source(case)
                );
                count(&mut tally, "invalid refused");
            }
            other => panic!("verdict {other}"),
        }
    }
    println!("{tally:#?}");
    // RFC 3610 (24) and SP 800-38C C.1 to C.3 (3), plus Wycheproof's.
    assert_eq!(file.cases.len(), 24 + 3 + 552);
    // Every valid case matches in both directions; AES-192's 184 Wycheproof
    // cases are 135 valid, 27 invalid and 22 of a shape SP 800-38C does not
    // define, counted from the file.
    assert_eq!(tally["valid accepted"], 297 + 135);
    assert_eq!(tally["invalid refused"], 54 + 27);
    assert_eq!(tally["refused by rule"], 44 + 22);
}

#[cfg(not(ic_approved_only))]
#[test]
fn aes_siv_matches_rfc5297_and_wycheproof() {
    let Some(file) = VectorFile::load_or_report("aes-siv") else {
        panic!("testvectors/aes-siv.json is bundled and must be present");
    };
    let mut tally = Tally::new();
    for case in &file.cases {
        let (key, ad, pt, out) = (
            hex_field(case, "key"),
            hex_field(case, "ad"),
            hex_field(case, "pt"),
            hex_field(case, "ct"),
        );
        // RFC 5297 writes V || C; this API returns V apart from C.
        let (siv, ct) = out.split_at(out.len().min(16));
        macro_rules! run {
            ($ty:ty) => {{
                let c = <$ty>::new(&key).unwrap();
                let mut sealed = pt.clone();
                let mut tag = [0u8; 16];
                let seal = c
                    .seal_ads(&[&ad], &mut sealed, &mut tag)
                    .map(|()| (sealed, tag));
                let mut opened = ct.to_vec();
                let open = if siv.len() == 16 {
                    c.open_ads(&[&ad], &mut opened, siv).map(|()| opened)
                } else {
                    Err(ironcrypto::core_types::Error::new(
                        ErrorKind::InvalidLength,
                        "short",
                    ))
                };
                (seal, open)
            }};
        }
        let (seal, open) = match key.len() {
            32 => run!(cipher::AesSiv256),
            48 => run!(cipher::AesSiv384),
            64 => run!(cipher::AesSiv512),
            n => panic!("{}: a {n}-byte key", source(case)),
        };
        match case["result"].as_str() {
            "valid" => {
                let (sealed, tag) = seal.unwrap();
                assert_eq!(hex(&tag), hex(siv), "{}", source(case));
                assert_eq!(hex(&sealed), hex(ct), "{}", source(case));
                assert_eq!(hex(&open.unwrap()), hex(&pt), "{}", source(case));
                count(&mut tally, "valid accepted");
            }
            "invalid" => {
                open.expect_err(source(case));
                count(&mut tally, "invalid refused");
            }
            other => panic!("verdict {other}"),
        }
    }
    println!("{tally:#?}");
    // RFC 5297 A.1 is the first case; Wycheproof's 442 follow.
    assert_eq!(file.cases.len(), 1 + 442);
    // 1 + 39 valid under a 256-bit key, 39 under 384 and 40 under 512;
    // 108 invalid under each.
    assert_eq!(tally["valid accepted"], 1 + 40 + 39 + 39);
    assert_eq!(tally["invalid refused"], 108 * 3);
}

#[cfg(not(ic_approved_only))]
#[test]
fn aes_ocb3_matches_rfc7253_appendix_a() {
    let Some(file) = VectorFile::load_or_report("aes-ocb3") else {
        panic!("testvectors/aes-ocb3.json is bundled and must be present");
    };
    for case in &file.cases {
        let (key, nonce, aad, pt, ct, tag) = (
            hex_field(case, "key"),
            hex_field(case, "nonce"),
            hex_field(case, "aad"),
            hex_field(case, "pt"),
            hex_field(case, "ct"),
            hex_field(case, "tag"),
        );
        let (seal, open) = run_aead(
            &cipher::Aes128Ocb3::new(&key).unwrap(),
            &nonce,
            &aad,
            &pt,
            &ct,
            &tag,
        );
        let (sealed, made) = seal.unwrap();
        assert_eq!(hex(&sealed), hex(&ct), "{}", source(case));
        assert_eq!(hex(&made), hex(&tag), "{}", source(case));
        assert_eq!(hex(&open.unwrap()), hex(&pt), "{}", source(case));
    }
    // Sixteen samples and the 96-bit-tag tuple.
    assert_eq!(file.cases.len(), 17);
}

#[test]
fn aes_xts_matches_ieee_1619_cavp_and_wycheproof() {
    let Some(file) = VectorFile::load_or_report("aes-xts") else {
        panic!("testvectors/aes-xts.json is bundled and must be present");
    };
    let mut tally = Tally::new();
    for case in &file.cases {
        let (key, tweak, pt, ct) = (
            hex_field(case, "key"),
            hex_field(case, "tweak"),
            hex_field(case, "pt"),
            hex_field(case, "ct"),
        );
        let bits: Option<usize> = case.get("bits").map(|b| b.parse().unwrap());
        if let Some(bits) = bits {
            if bits % 8 != 0 {
                count(&mut tally, "CAVP skipped: DataUnitLen not whole bytes");
                continue;
            }
            assert_eq!(bits / 8, pt.len(), "{}", source(case));
        }
        let direction = case.get("direction").map(String::as_str);
        // IEEE 1619's first vector has two equal key halves, which SP 800-38E
        // forbids. It must be refused, and is counted as that.
        let half = key.len() / 2;
        let equal = key[..half] == key[half..];
        macro_rules! run {
            ($ty:ty) => {{
                match <$ty>::new(&key) {
                    Err(e) => {
                        assert!(equal, "{}: refused a good key: {e:?}", source(case));
                        assert_eq!(e.kind(), ErrorKind::InvalidParameter);
                        count(&mut tally, "equal key halves: refused");
                        continue;
                    }
                    Ok(c) => {
                        assert!(!equal, "{}: accepted equal halves", source(case));
                        // A CAVP record is checked in the direction it states.
                        if direction != Some("decrypt") {
                            let mut buf = pt.clone();
                            c.encrypt(&tweak, &mut buf).unwrap();
                            assert_eq!(hex(&buf), hex(&ct), "{}", source(case));
                        }
                        if direction != Some("encrypt") {
                            let mut buf = ct.clone();
                            c.decrypt(&tweak, &mut buf).unwrap();
                            assert_eq!(hex(&buf), hex(&pt), "{}", source(case));
                        }
                    }
                }
            }};
        }
        match key.len() {
            32 => run!(cipher::Aes128Xts),
            64 => run!(cipher::Aes256Xts),
            n => {
                count(&mut tally, format!("{}-bit key: no such type", n * 8));
                continue;
            }
        }
        let kind = if pt.len() % 16 == 0 {
            "whole blocks"
        } else {
            "ciphertext stealing"
        };
        let who = if direction.is_some() { "CAVP" } else { "other" };
        count(&mut tally, format!("{who}, {kind} matched"));
    }
    println!("{tally:#?}");
    // 5 IEEE annex B, 5 more IEEE (ciphertext stealing, via Botan) and
    // Wycheproof's 123, of which 41 are AES-192-XTS; then every record of
    // NIST's two .rsp files: 2 x 1000.
    assert_eq!(file.cases.len(), 5 + 5 + 123 + 2000);
    assert_eq!(tally["equal key halves: refused"], 1);
    assert_eq!(tally["384-bit key: no such type"], 41);
    // DataUnitLen 130, 140 and 250 bits: 200 records each.
    assert_eq!(tally["CAVP skipped: DataUnitLen not whole bytes"], 600);
    // 1400 used: 128, 256 and 384 bits are whole blocks (1200); 200 bits is 25
    // bytes, so ciphertext stealing (200).
    assert_eq!(tally["CAVP, ciphertext stealing matched"], 200);
    assert_eq!(tally["CAVP, whole blocks matched"], 1200);
    assert!(tally["other, ciphertext stealing matched"] > 20);
}
