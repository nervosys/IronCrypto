//! NIST ACVP and Wycheproof ML-DSA signing vectors checked against both
//! `PreparedSigningKey::new` and `PreparedSigningKey::new_streamed`, across
//! ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! Covers:
//! - ACVP `ml-dsa-{44,65,87}-siggen.json` (pure deterministic and hedged);
//! - ACVP `ml-dsa-mu.json` (`sign-mu`, deterministic and hedged);
//! - Wycheproof `mldsa_{44,65,87}_sign_{noseed,seed}_test.json` (valid,
//!   hedged, external-mu, boundary/many-steps, `InvalidPrivateKey`,
//!   `IncorrectPrivateKeyLength`, and `InvalidContext`).

use ic_core::ErrorKind;
use ic_json::Json;
use std::path::PathBuf;

fn vectors_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("IC_TEST_VECTORS") {
        return PathBuf::from(dir);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testvectors")
}

fn load_json(rel: &str) -> Json {
    let path = vectors_root().join(rel);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    ic_json::parse(&text).unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {}", s.len());
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("valid hex");
    out
}

macro_rules! acvp_siggen {
    ($test_name:ident, $m:ident, $file:literal) => {
        #[test]
        fn $test_name() {
            use ic_mldsa::$m::*;
            let doc = load_json($file);
            let cases = doc.get("cases").unwrap().as_array().unwrap();
            assert!(!cases.is_empty());
            let mut checked = 0usize;
            for (idx, case) in cases.iter().enumerate() {
                let sk = hex(case.get("sk").unwrap().as_str().unwrap());
                let msg = hex(case.get("message").unwrap().as_str().unwrap());
                let ctx = case
                    .get("context")
                    .and_then(Json::as_str)
                    .map(hex)
                    .unwrap_or_default();
                let rnd_vec = case.get("rnd").and_then(Json::as_str).map(hex);
                let want = hex(case.get("signature").unwrap().as_str().unwrap());
                assert_eq!(want.len(), SIGNATURE_LEN);

                let held = PreparedSigningKey::new(&sk).unwrap();
                let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();
                for (label, psk) in [("held", &held), ("streamed", &streamed)] {
                    let mut got = [0u8; SIGNATURE_LEN];
                    if let Some(ref rnd_bytes) = rnd_vec {
                        let rnd: [u8; 32] = rnd_bytes.as_slice().try_into().unwrap();
                        psk.sign(&msg, &ctx, &rnd, &mut got).unwrap();
                    } else {
                        psk.sign_deterministic(&msg, &ctx, &mut got).unwrap();
                    }
                    assert_eq!(
                        &got[..],
                        &want[..],
                        "{} case {idx} ({label}) mismatch",
                        $file
                    );
                }
                checked += 1;
            }
            assert_eq!(checked, cases.len());
        }
    };
}

acvp_siggen!(acvp_siggen_44, sign44, "ml-dsa-44-siggen.json");
acvp_siggen!(acvp_siggen_65, sign, "ml-dsa-65-siggen.json");
acvp_siggen!(acvp_siggen_87, sign87, "ml-dsa-87-siggen.json");

#[test]
fn acvp_sign_mu_all_sets() {
    let doc = load_json("ml-dsa-mu.json");
    let cases = doc.get("cases").unwrap().as_array().unwrap();
    let mut counts = [0usize; 3];

    for (idx, case) in cases.iter().enumerate() {
        if case.get("kind").and_then(Json::as_str) != Some("sign-mu") {
            continue;
        }
        let set = case.get("parameter_set").unwrap().as_str().unwrap();
        let sk = hex(case.get("sk").unwrap().as_str().unwrap());
        let mu_bytes: [u8; 64] = hex(case.get("mu").unwrap().as_str().unwrap())
            .try_into()
            .unwrap();
        let rnd: [u8; 32] = case
            .get("rnd")
            .and_then(Json::as_str)
            .map(|s| hex(s).try_into().unwrap())
            .unwrap_or([0u8; 32]);
        let want = hex(case.get("signature").unwrap().as_str().unwrap());

        macro_rules! run_set {
            ($m:ident, $slot:expr) => {{
                use ic_mldsa::$m::*;
                let held = PreparedSigningKey::new(&sk).unwrap();
                let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();
                for (label, psk) in [("held", &held), ("streamed", &streamed)] {
                    let mut got = [0u8; SIGNATURE_LEN];
                    psk.sign_mu(&mu_bytes, &rnd, &mut got).unwrap();
                    assert_eq!(
                        &got[..],
                        &want[..],
                        "{set} sign-mu case {idx} ({label}) mismatch"
                    );
                }
                counts[$slot] += 1;
            }};
        }

        match set {
            "ML-DSA-44" => run_set!(sign44, 0),
            "ML-DSA-65" => run_set!(sign, 1),
            "ML-DSA-87" => run_set!(sign87, 2),
            other => panic!("unexpected parameter_set: {other}"),
        }
    }

    assert!(
        counts[0] > 0 && counts[1] > 0 && counts[2] > 0,
        "{counts:?}"
    );
}

macro_rules! wycheproof_sign_noseed {
    ($test_name:ident, $m:ident, $file:literal) => {
        #[test]
        fn $test_name() {
            use ic_mldsa::$m::*;
            let doc = load_json($file);
            let groups = doc.get("testGroups").unwrap().as_array().unwrap();
            let mut valid = 0usize;
            let mut invalid_key = 0usize;
            let mut invalid_ctx = 0usize;

            for group in groups {
                let sk = hex(group.get("privateKey").unwrap().as_str().unwrap());
                let tests = group.get("tests").unwrap().as_array().unwrap();
                let held = PreparedSigningKey::new(&sk);
                let streamed = PreparedSigningKey::new_streamed(&sk);

                if sk.len() != SECRET_KEY_LEN {
                    assert_eq!(held.unwrap_err().kind(), ErrorKind::InvalidLength);
                    assert_eq!(streamed.unwrap_err().kind(), ErrorKind::InvalidLength);
                    invalid_key += tests.len();
                    continue;
                }

                // If `new` refused an in-length key, it must be an invalid
                // private key case (`MalformedEncoding`), and both constructors
                // must agree.
                let (held, streamed) = match (held, streamed) {
                    (Ok(h), Ok(s)) => (h, s),
                    (Err(eh), Err(es)) => {
                        assert_eq!(eh.kind(), ErrorKind::MalformedEncoding);
                        assert_eq!(es.kind(), ErrorKind::MalformedEncoding);
                        for tc in tests {
                            assert_eq!(
                                tc.get("result").unwrap().as_str().unwrap(),
                                "invalid",
                                "valid vector rejected at key construction: tcId {:?}",
                                tc.get("tcId")
                            );
                            invalid_key += 1;
                        }
                        continue;
                    }
                    (h, s) => panic!(
                        "held vs streamed disagreed: held={} streamed={}",
                        h.is_ok(),
                        s.is_ok()
                    ),
                };

                for tc in tests {
                    let result = tc.get("result").unwrap().as_str().unwrap();
                    let tc_id = tc.get("tcId").and_then(Json::as_i64).unwrap_or(-1);
                    let rnd: [u8; 32] = tc
                        .get("rnd")
                        .and_then(Json::as_str)
                        .map(|s| hex(s).try_into().unwrap())
                        .unwrap_or([0u8; 32]);
                    let has_msg = tc.get("msg").and_then(Json::as_str).is_some();
                    let ctx = tc
                        .get("ctx")
                        .and_then(Json::as_str)
                        .map(hex)
                        .unwrap_or_default();

                    for (label, psk) in [("held", &held), ("streamed", &streamed)] {
                        let mut got = [0u8; SIGNATURE_LEN];
                        if has_msg {
                            let msg = hex(tc.get("msg").unwrap().as_str().unwrap());
                            let res = psk.sign(&msg, &ctx, &rnd, &mut got);
                            if result == "valid" {
                                res.unwrap_or_else(|e| {
                                    panic!("{} tcId {tc_id} ({label}) failed: {e:?}", $file)
                                });
                                let want = hex(tc.get("sig").unwrap().as_str().unwrap());
                                assert_eq!(&got[..], &want[..], "{} tcId {tc_id} ({label})", $file);
                            } else {
                                assert_eq!(
                                    res.unwrap_err().kind(),
                                    ErrorKind::InvalidParameter,
                                    "{} tcId {tc_id} ({label})",
                                    $file
                                );
                            }
                        } else {
                            // Internal (external-mu) test case.
                            let mu: [u8; MU_LEN] = hex(tc.get("mu").unwrap().as_str().unwrap())
                                .try_into()
                                .unwrap();
                            let res = psk.sign_mu(&mu, &rnd, &mut got);
                            assert_eq!(result, "valid", "{} tcId {tc_id}", $file);
                            res.unwrap();
                            let want = hex(tc.get("sig").unwrap().as_str().unwrap());
                            assert_eq!(&got[..], &want[..], "{} tcId {tc_id} ({label})", $file);
                        }
                    }

                    if result == "valid" {
                        valid += 1;
                    } else {
                        invalid_ctx += 1;
                    }
                }
            }
            assert!(valid > 0, "{}: no valid cases ran", $file);
            assert!(invalid_key > 0, "{}: no invalid-key cases ran", $file);
            assert!(invalid_ctx > 0, "{}: no invalid-context cases ran", $file);
        }
    };
}

wycheproof_sign_noseed!(
    wycheproof_sign_noseed_44,
    sign44,
    "sources/wycheproof/mldsa_44_sign_noseed_test.json"
);
wycheproof_sign_noseed!(
    wycheproof_sign_noseed_65,
    sign,
    "sources/wycheproof/mldsa_65_sign_noseed_test.json"
);
wycheproof_sign_noseed!(
    wycheproof_sign_noseed_87,
    sign87,
    "sources/wycheproof/mldsa_87_sign_noseed_test.json"
);

macro_rules! wycheproof_sign_seed {
    ($test_name:ident, $m:ident, $file:literal) => {
        #[test]
        fn $test_name() {
            use ic_mldsa::$m::*;
            let doc = load_json($file);
            let groups = doc.get("testGroups").unwrap().as_array().unwrap();
            let mut valid = 0usize;

            for group in groups {
                let seed = hex(group.get("privateSeed").unwrap().as_str().unwrap());
                if seed.len() != SEED_LEN {
                    continue;
                }
                let xi: [u8; SEED_LEN] = seed.try_into().unwrap();
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                assert!(keygen(&xi, &mut pk, &mut sk));
                let held = PreparedSigningKey::new(&sk).unwrap();
                let streamed = PreparedSigningKey::new_streamed(&sk).unwrap();

                for tc in group.get("tests").unwrap().as_array().unwrap() {
                    let result = tc.get("result").unwrap().as_str().unwrap();
                    let tc_id = tc.get("tcId").and_then(Json::as_i64).unwrap_or(-1);
                    let rnd: [u8; 32] = tc
                        .get("rnd")
                        .and_then(Json::as_str)
                        .map(|s| hex(s).try_into().unwrap())
                        .unwrap_or([0u8; 32]);
                    let has_msg = tc.get("msg").and_then(Json::as_str).is_some();
                    let ctx = tc
                        .get("ctx")
                        .and_then(Json::as_str)
                        .map(hex)
                        .unwrap_or_default();

                    for (label, psk) in [("held", &held), ("streamed", &streamed)] {
                        let mut got = [0u8; SIGNATURE_LEN];
                        if has_msg {
                            let msg = hex(tc.get("msg").unwrap().as_str().unwrap());
                            let res = psk.sign(&msg, &ctx, &rnd, &mut got);
                            if result == "valid" {
                                res.unwrap();
                                let want = hex(tc.get("sig").unwrap().as_str().unwrap());
                                assert_eq!(&got[..], &want[..], "{} tcId {tc_id} ({label})", $file);
                            } else {
                                assert_eq!(res.unwrap_err().kind(), ErrorKind::InvalidParameter);
                            }
                        } else {
                            let mu: [u8; MU_LEN] = hex(tc.get("mu").unwrap().as_str().unwrap())
                                .try_into()
                                .unwrap();
                            psk.sign_mu(&mu, &rnd, &mut got).unwrap();
                            let want = hex(tc.get("sig").unwrap().as_str().unwrap());
                            assert_eq!(&got[..], &want[..], "{} tcId {tc_id} ({label})", $file);
                        }
                    }

                    if result == "valid" {
                        valid += 1;
                    }
                }
            }
            assert!(valid > 0, "{}: no valid cases ran", $file);
        }
    };
}

wycheproof_sign_seed!(
    wycheproof_sign_seed_44,
    sign44,
    "sources/wycheproof/mldsa_44_sign_seed_test.json"
);
wycheproof_sign_seed!(
    wycheproof_sign_seed_65,
    sign,
    "sources/wycheproof/mldsa_65_sign_seed_test.json"
);
wycheproof_sign_seed!(
    wycheproof_sign_seed_87,
    sign87,
    "sources/wycheproof/mldsa_87_sign_seed_test.json"
);
