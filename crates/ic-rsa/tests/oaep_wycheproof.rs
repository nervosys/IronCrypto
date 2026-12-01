//! RSAES-OAEP decryption against Project Wycheproof.
//!
//! The seven files in `data/` are C2SP/wycheproof `testvectors_v1/` at commit
//! 12fd3aaf33eb, unmodified:
//! https://github.com/C2SP/wycheproof/tree/12fd3aaf33eb/testvectors_v1
//! (`rsa_oaep_{2048,3072,4096}_sha256_mgf1sha256_test.json`,
//! `rsa_oaep_{2048}_sha384_mgf1sha384_test.json`,
//! `rsa_oaep_{2048,3072,4096}_sha512_mgf1sha512_test.json` where they exist).
//! Wycheproof is a collection of cases built to catch implementation mistakes,
//! not a standard. RFC 8017 publishes no OAEP vectors; RSA Labs' `oaep-vect.txt`
//! is SHA-1 only, which this crate does not offer.
//!
//! Every case runs. `valid` must decrypt to `msg` under `label`; `invalid`
//! (a corrupted padding, or a corrupted ciphertext) must be refused, with the
//! one error and nothing written to the output.
//!
//! Each key is read from the file's PKCS#8 with `ic_pkix`, and checked against
//! the JSON's own `prime1` and `prime2`, so the key parser and the file agree.

use ic_core::ErrorKind;
use ic_pkix::private_key::PrivateKeyInfo;
use ic_rsa::{OaepSha256, OaepSha384, OaepSha512, RsaPrivateKey};

const FILES: &[(&str, &str)] = &[
    (
        "2048 sha256",
        include_str!("data/rsa_oaep_2048_sha256_mgf1sha256_test.json"),
    ),
    (
        "3072 sha256",
        include_str!("data/rsa_oaep_3072_sha256_mgf1sha256_test.json"),
    ),
    (
        "4096 sha256",
        include_str!("data/rsa_oaep_4096_sha256_mgf1sha256_test.json"),
    ),
    (
        "2048 sha384",
        include_str!("data/rsa_oaep_2048_sha384_mgf1sha384_test.json"),
    ),
    (
        "2048 sha512",
        include_str!("data/rsa_oaep_2048_sha512_mgf1sha512_test.json"),
    ),
    (
        "3072 sha512",
        include_str!("data/rsa_oaep_3072_sha512_mgf1sha512_test.json"),
    ),
    (
        "4096 sha512",
        include_str!("data/rsa_oaep_4096_sha512_mgf1sha512_test.json"),
    ),
];

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn unsigned(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().skip_while(|b| *b == 0).collect()
}

#[test]
fn every_wycheproof_oaep_case() {
    let (mut valid, mut invalid) = (0usize, 0usize);
    for (name, text) in FILES {
        let file = ic_json::parse(text).expect("json");
        for group in file.get("testGroups").and_then(|g| g.as_array()).unwrap() {
            let str_of =
                |v: &ic_json::Json, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap().to_string();
            let sha = str_of(group, "sha");
            assert_eq!(sha, str_of(group, "mgfSha"), "{name}: MGF1 hash differs");
            assert_eq!(str_of(group, "mgf"), "MGF1");

            // The key from its PKCS#8, checked against the JSON's own primes.
            let pkcs8 = hex(&str_of(group, "privateKeyPkcs8"));
            let (p, q, e) = match PrivateKeyInfo::from_der(&pkcs8).expect("pkcs8") {
                PrivateKeyInfo::Rsa {
                    prime1,
                    prime2,
                    public_exponent,
                    ..
                } => (prime1.to_vec(), prime2.to_vec(), public_exponent),
                _ => panic!("{name}: not an RSA key"),
            };
            let json_key = group.get("privateKey").unwrap();
            assert_eq!(unsigned(&p), unsigned(&hex(&str_of(json_key, "prime1"))));
            assert_eq!(unsigned(&q), unsigned(&hex(&str_of(json_key, "prime2"))));
            let key = RsaPrivateKey::from_primes(&unsigned(&p), &unsigned(&q), e).expect("key");
            let size = key.size();
            assert_eq!(
                size * 8,
                group.get("keySize").and_then(|k| k.as_i64()).unwrap() as usize
            );

            for case in group.get("tests").and_then(|t| t.as_array()).unwrap() {
                let id = case.get("tcId").and_then(|x| x.as_i64()).unwrap();
                let (msg, ct, label) = (
                    hex(&str_of(case, "msg")),
                    hex(&str_of(case, "ct")),
                    hex(&str_of(case, "label")),
                );
                let result = str_of(case, "result");
                let max = match sha.as_str() {
                    "SHA-256" => OaepSha256::max_message_len(size),
                    "SHA-384" => OaepSha384::max_message_len(size),
                    "SHA-512" => OaepSha512::max_message_len(size),
                    other => panic!("{other}"),
                };
                let mut out = vec![0xa5u8; max];
                let got = match sha.as_str() {
                    "SHA-256" => OaepSha256::decrypt(&key, &ct, &label, &mut out),
                    "SHA-384" => OaepSha384::decrypt(&key, &ct, &label, &mut out),
                    _ => OaepSha512::decrypt(&key, &ct, &label, &mut out),
                };
                match result.as_str() {
                    "valid" => {
                        let n = got
                            .unwrap_or_else(|e| panic!("{name} tc {id}: valid and refused: {e:?}"));
                        assert_eq!(&out[..n], &msg[..], "{name} tc {id}");
                        valid += 1;
                    }
                    "invalid" => {
                        let e = got
                            .err()
                            .unwrap_or_else(|| panic!("{name} tc {id}: invalid and accepted"));
                        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "{name} tc {id}");
                        assert!(
                            out.iter().all(|b| *b == 0),
                            "{name} tc {id}: output not cleared"
                        );
                        invalid += 1;
                    }
                    other => panic!("{name} tc {id}: unexpected verdict {other}"),
                }
            }
        }
    }
    println!("valid {valid}, invalid {invalid}");
    assert_eq!(valid + invalid, 247);
    assert_eq!(valid, 116);
    assert_eq!(invalid, 131);
}
