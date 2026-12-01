//! X448 against Project Wycheproof's `x448_test.json` (C2SP/wycheproof,
//! `testvectors_v1/x448_test.json`, 510 cases), stored unmodified in
//! `data/x448_test.json`.
//! https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/x448_test.json
//!
//! `valid`: accepted, with Wycheproof's shared secret. `invalid`: refused.
//! `acceptable`: either, and counted.

#![cfg(not(ic_approved_only))]

use ic_core::codec::{hex, unhex};
use ic_core::traits::KeyAgreement;
use ic_ec::X448;

#[test]
fn x448_matches_wycheproof() {
    let text = include_str!("data/x448_test.json");
    let json = ic_json::parse(text).expect("json");
    let (mut valid, mut invalid, mut acceptable, mut total) = (0, 0, 0, 0);
    for group in json
        .get("testGroups")
        .and_then(|g| g.as_array())
        .expect("groups")
    {
        for t in group
            .get("tests")
            .and_then(|g| g.as_array())
            .expect("tests")
        {
            let s = |k: &str| t.get(k).and_then(|x| x.as_str()).expect(k);
            let id = t.get("tcId").and_then(|x| x.as_i64()).expect("tcId");
            let public = unhex(s("public")).expect("public");
            let private = unhex(s("private")).expect("private");
            let mut out = [0u8; 56];
            let result = X448::agree(&private, &public, &mut out);
            total += 1;
            match s("result") {
                "valid" => {
                    valid += 1;
                    result.unwrap_or_else(|e| panic!("tc {id}: valid and refused: {e:?}"));
                    assert_eq!(hex(&out), s("shared"), "tc {id}");
                }
                "invalid" => {
                    invalid += 1;
                    assert!(result.is_err(), "tc {id}: invalid and accepted");
                }
                "acceptable" => {
                    acceptable += 1;
                    if result.is_ok() {
                        assert_eq!(hex(&out), s("shared"), "tc {id}");
                    }
                }
                other => panic!("unknown verdict {other}"),
            }
        }
    }
    println!("valid {valid}, invalid {invalid}, acceptable {acceptable}");
    assert_eq!(total, 510);
}
