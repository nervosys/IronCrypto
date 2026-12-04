//! RSA at 8192 bits and at the sizes between the standard ones, against
//! Project Wycheproof.
//!
//! The three files are C2SP/wycheproof `testvectors_v1/` at commit
//! 12fd3aaf33eb5fa1f52e026912ee00c054f9d984, unmodified, in
//! `testvectors/sources/wycheproof/` (each file's SHA-256 is in
//! `testvectors/sources/SHA256SUMS`, which `cavp.rs` checks):
//!
//! - `rsa_signature_8192_sha256_test.json` and
//!   `rsa_signature_8192_sha512_test.json`: PKCS#1 v1.5 verification under an
//!   8192-bit key, every case. The SHA-384 file repeats the same
//!   malformations and is left out for size, as the 3072 and 4096-bit files
//!   other than SHA-256 are from `wycheproof-rsa.json`.
//! - `rsa_oaep_misc_test.json`: OAEP decryption. The groups this library
//!   can take -- SHA-256, SHA-384 or SHA-512 with MGF1 over the same hash, and
//!   a modulus of at least 2048 bits -- are run, every case in them: 2048,
//!   3072, 4096 and 8192 bits, and 2688, 3104 and 4032, which are not whole
//!   multiples of 128 bits; 3104 and 4032 are not a whole number of words for
//!   their primes either. The rest (SHA-1 and SHA-224, MGF1 over a different
//!   hash, 1024 and 1536-bit keys) are counted, not run.
//!
//! Wycheproof is a collection of cases built to catch implementation
//! mistakes, not a standard. No source publishes RSA-PSS cases, or signing
//! cases of either scheme, at these sizes; `ic_rsa`'s own tests hold those to
//! the rules instead (docs/FIPS.md).

use std::collections::BTreeMap;

use ic_core::ErrorKind;
use ic_vectors::read_source;
use ironcrypto::rsa::{
    OaepSha256, OaepSha384, OaepSha512, Pkcs1Sha256, Pkcs1Sha512, RsaPrivateKey, RsaPublicKey,
};

type Tally = BTreeMap<String, usize>;

fn count(t: &mut Tally, key: impl Into<String>) {
    *t.entry(key.into()).or_insert(0) += 1;
}

fn unhex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

/// Big-endian, without the sign byte DER and Wycheproof's hex may carry.
fn unsigned(s: &str) -> Vec<u8> {
    unhex(s).into_iter().skip_while(|b| *b == 0).collect()
}

fn small_integer(s: &str) -> u64 {
    let bytes = unsigned(s);
    assert!(bytes.len() <= 8, "exponent too wide");
    bytes.iter().fold(0, |acc, b| (acc << 8) | *b as u64)
}

fn file(name: &str) -> ic_json::Json {
    let path = format!("wycheproof/{name}");
    let bytes = read_source(&path)
        .unwrap_or_else(|| panic!("testvectors/sources/{path} is bundled and must be present"));
    ic_json::parse(std::str::from_utf8(&bytes).unwrap()).expect("json")
}

fn text<'a>(v: &'a ic_json::Json, k: &str) -> &'a str {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or_else(|| panic!("no {k}"))
}

fn number(v: &ic_json::Json, k: &str) -> i64 {
    v.get(k)
        .and_then(|x| x.as_i64())
        .unwrap_or_else(|| panic!("no {k}"))
}

fn array<'a>(v: &'a ic_json::Json, k: &str) -> &'a [ic_json::Json] {
    v.get(k)
        .and_then(|x| x.as_array())
        .unwrap_or_else(|| panic!("no {k}"))
}

/// A verdict held to Wycheproof's: `valid` accepted, `invalid` refused,
/// `acceptable` either, all counted.
fn judge(t: &mut Tally, label: &str, verdict: &str, accepted: bool, what: &str) {
    match verdict {
        "valid" => assert!(accepted, "{label}: valid and refused: {what}"),
        "invalid" => assert!(!accepted, "{label}: invalid and accepted: {what}"),
        "acceptable" => {}
        other => panic!("unknown verdict {other}"),
    }
    let outcome = if accepted { "accepted" } else { "refused" };
    count(t, format!("{label} {verdict} {outcome}"));
}

#[test]
fn pkcs1_verification_at_8192_bits_matches_wycheproof() {
    let mut t = Tally::new();
    for (name, sha) in [
        ("rsa_signature_8192_sha256_test.json", "SHA-256"),
        ("rsa_signature_8192_sha512_test.json", "SHA-512"),
    ] {
        let doc = file(name);
        for group in array(&doc, "testGroups") {
            assert_eq!(text(group, "sha"), sha);
            assert_eq!(number(group, "keySize"), 8192);
            let public = group.get("publicKey").expect("publicKey");
            let key = RsaPublicKey::from_components(
                &unsigned(text(public, "modulus")),
                small_integer(text(public, "publicExponent")),
            )
            .unwrap_or_else(|e| panic!("{name}: key refused: {e:?}"));
            assert_eq!((key.bits(), key.size()), (8192, 1024));
            for case in array(group, "tests") {
                let (msg, sig) = (unhex(text(case, "msg")), unhex(text(case, "sig")));
                let result = match sha {
                    "SHA-256" => Pkcs1Sha256::verify(&key, &msg, &sig),
                    _ => Pkcs1Sha512::verify(&key, &msg, &sig),
                };
                if let Err(e) = &result {
                    assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{name}");
                }
                let what = format!("tc {} {}", number(case, "tcId"), text(case, "comment"));
                judge(&mut t, sha, text(case, "result"), result.is_ok(), &what);
            }
        }
    }
    println!("{t:#?}");
    let total: usize = t.values().sum();
    assert_eq!(total, 258 + 259);
    assert_eq!(t["SHA-256 valid accepted"], 7);
    assert_eq!(t["SHA-512 valid accepted"], 7);
    assert_eq!(t["SHA-256 invalid refused"], 250);
    assert_eq!(t["SHA-512 invalid refused"], 251);
}

#[test]
fn oaep_decryption_at_the_wider_and_odd_sizes_matches_wycheproof() {
    let doc = file("rsa_oaep_misc_test.json");
    let mut t = Tally::new();
    for group in array(&doc, "testGroups") {
        let (sha, mgf_sha, bits) = (
            text(group, "sha"),
            text(group, "mgfSha"),
            number(group, "keySize") as usize,
        );
        assert_eq!(text(group, "mgf"), "MGF1");
        let cases = array(group, "tests");
        if sha != mgf_sha || !matches!(sha, "SHA-256" | "SHA-384" | "SHA-512") || bits < 2048 {
            for _ in cases {
                count(&mut t, "not run: hash, MGF1 hash or size not offered");
            }
            continue;
        }

        let private = group.get("privateKey").expect("privateKey");
        let (n, e, d) = (
            unsigned(text(private, "modulus")),
            small_integer(text(private, "publicExponent")),
            unsigned(text(private, "privateExponent")),
        );
        let (p, q) = (
            unsigned(text(private, "prime1")),
            unsigned(text(private, "prime2")),
        );
        // Both constructors where both apply: from the primes, which takes the
        // CRT path, needs them a whole number of words; from n, e and d the
        // plain exponentiation takes any length.
        let plain = RsaPrivateKey::from_components(&n, e, &d).expect("key from n, e, d");
        assert_eq!(plain.public_key().bits(), bits);
        assert!(!plain.uses_crt());
        let mut keys = vec![("plain", plain)];
        if bits % 128 == 0 {
            let crt = RsaPrivateKey::from_primes(&p, &q, e).expect("key from primes");
            assert!(crt.uses_crt());
            let mut n2 = vec![0u8; crt.size()];
            crt.public_key().modulus_bytes(&mut n2).unwrap();
            assert_eq!(n2, n, "{bits}: n from the primes");
            keys.push(("crt", crt));
        } else {
            assert!(
                RsaPrivateKey::from_primes(&p, &q, e).is_err(),
                "{bits} bits"
            );
        }

        for case in cases {
            let (msg, ct, label) = (
                unhex(text(case, "msg")),
                unhex(text(case, "ct")),
                unhex(text(case, "label")),
            );
            let what = format!("tc {} {}", number(case, "tcId"), text(case, "comment"));
            for (path, key) in &keys {
                let size = key.size();
                let max = match sha {
                    "SHA-256" => OaepSha256::max_message_len(size),
                    "SHA-384" => OaepSha384::max_message_len(size),
                    _ => OaepSha512::max_message_len(size),
                };
                let mut out = vec![0xa5u8; max];
                let got = match sha {
                    "SHA-256" => OaepSha256::decrypt(key, &ct, &label, &mut out),
                    "SHA-384" => OaepSha384::decrypt(key, &ct, &label, &mut out),
                    _ => OaepSha512::decrypt(key, &ct, &label, &mut out),
                };
                match &got {
                    Ok(len) => assert_eq!(&out[..*len], &msg[..], "{bits} {path}: {what}"),
                    Err(e) => {
                        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{what}");
                        assert!(out.iter().all(|b| *b == 0), "{what}: output not cleared");
                    }
                }
                let label = format!("{bits} {sha} {path}");
                judge(&mut t, &label, text(case, "result"), got.is_ok(), &what);
            }
        }
    }
    println!("{t:#?}");
    // Three cases a group at the standard sizes, each run under both
    // constructors; the odd sizes as listed.
    let run = |needle: &str| -> usize {
        t.iter()
            .filter(|(k, _)| k.starts_with(needle))
            .map(|(_, n)| *n)
            .sum()
    };
    for sha in ["SHA-256", "SHA-384", "SHA-512"] {
        assert_eq!(run(&format!("8192 {sha} crt valid accepted")), 3, "{sha}");
        assert_eq!(run(&format!("8192 {sha} plain valid accepted")), 3, "{sha}");
    }
    assert_eq!(run("2688 SHA-256 crt"), 9);
    assert_eq!(run("2688 SHA-256 plain"), 9);
    assert_eq!(run("4032 SHA-256 plain"), 7);
    assert_eq!(run("3104 SHA-384 plain"), 4);
    assert_eq!(run("4032 SHA-256 crt") + run("3104 SHA-384 crt"), 0);
    // The three `acceptable` cases, flagged SmallIntegerCiphertext: a
    // ciphertext of 1 (tcId 376 at 2688 bits, 385 at 4032) or 0 (392 at
    // 3104). SP 800-56B Rev. 2, 7.1.2.1, defines RSADP only for
    // 1 < c < n - 1, so this library refuses them: four refusals, 2688's
    // under both constructors, and none accepted.
    let acceptable = |outcome: &str| -> usize {
        t.iter()
            .filter(|(k, _)| k.ends_with(&format!("acceptable {outcome}")))
            .map(|(_, n)| *n)
            .sum()
    };
    assert_eq!(acceptable("refused"), 4);
    assert_eq!(acceptable("accepted"), 0);
    // Run: three groups of three at each of 2048, 3072, 4096 and 8192 bits,
    // and the 20 cases at the odd sizes.
    assert_eq!(
        t["not run: hash, MGF1 hash or size not offered"],
        395 - 4 * 9 - 20
    );
}
