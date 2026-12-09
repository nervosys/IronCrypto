//! Vector tests for anything whose vectors are not in the repository.
//!
//! Each of these loads a file from `testvectors/`, checks against it, and skips
//! with a printed notice when it is absent. See `testvectors/README.md`.
//!
//! The AES Key Wrap case is different: its file *is* bundled, because a harness
//! nobody can exercise proves nothing. It runs on every build and is what
//! demonstrates the loading, decoding and comparison machinery actually works,
//! so that when someone drops in an ACVP file the only new thing is the data.

use ic_vectors::{hex, hex_field, optional_hex_field, VectorFile};
#[cfg(not(ic_approved_only))]
use ironcrypto::prelude::*;
use ironcrypto::{cipher, mldsa, mlkem};

/// RFC 3394, loaded from the bundled file rather than inlined.
///
/// The same vectors are asserted inline in `ic_cipher::keywrap`. The
/// duplication is on purpose: that test proves Key Wrap is correct, and this
/// one proves the harness is, using data whose answer is already known.
#[test]
fn aes_key_wrap_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("aes-kw") else {
        panic!("testvectors/aes-kw.json is bundled and must be present");
    };
    assert!(!file.cases.is_empty());

    for (index, case) in file.cases.iter().enumerate() {
        let kek = hex_field(case, "key");
        let pt = hex_field(case, "pt");
        let want = hex_field(case, "ct");

        let mut got = vec![0u8; pt.len() + 8];
        match kek.len() {
            16 => cipher::Aes128Kw::wrap(&kek, &pt, &mut got),
            24 => cipher::Aes192Kw::wrap(&kek, &pt, &mut got),
            32 => cipher::Aes256Kw::wrap(&kek, &pt, &mut got),
            other => panic!("case {index}: unsupported KEK length {other}"),
        }
        .unwrap();
        assert_eq!(hex(&got), hex(&want), "wrap, case {index}");

        let mut back = vec![0u8; pt.len()];
        match kek.len() {
            16 => cipher::Aes128Kw::unwrap(&kek, &want, &mut back),
            24 => cipher::Aes192Kw::unwrap(&kek, &want, &mut back),
            _ => cipher::Aes256Kw::unwrap(&kek, &want, &mut back),
        }
        .unwrap();
        assert_eq!(hex(&back), hex(&pt), "unwrap, case {index}");
    }
}

/// RFC 8452 Appendix C, when someone supplies it.
///
/// This is the file that would move AES-GCM-SIV from `experimental` to
/// `available`. Everything beneath it is verified; only the assembly is not.
#[cfg(not(ic_approved_only))]
#[test]
fn aes_gcm_siv_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("aes-gcm-siv") else {
        return;
    };

    for (index, case) in file.cases.iter().enumerate() {
        let key = hex_field(case, "key");
        let nonce = hex_field(case, "nonce");
        let aad = optional_hex_field(case, "aad").unwrap_or_default();
        let pt = hex_field(case, "pt");
        let want = hex_field(case, "ct");
        assert_eq!(
            want.len(),
            pt.len() + 16,
            "case {index}: ct should carry the 16-byte tag"
        );

        let mut buf = pt.clone();
        let mut tag = [0u8; 16];
        match key.len() {
            16 => {
                let c = cipher::Aes128GcmSiv::new(&key).unwrap();
                c.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
            }
            32 => {
                let c = cipher::Aes256GcmSiv::new(&key).unwrap();
                c.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
            }
            other => panic!("case {index}: unsupported key length {other}"),
        }
        let mut got = buf.clone();
        got.extend_from_slice(&tag);
        assert_eq!(hex(&got), hex(&want), "seal, case {index}");

        // And the other direction, from the published ciphertext.
        let mut opened = want[..pt.len()].to_vec();
        let published_tag = &want[pt.len()..];
        match key.len() {
            16 => cipher::Aes128GcmSiv::new(&key).unwrap().open_detached(
                &nonce,
                &aad,
                &mut opened,
                published_tag,
            ),
            _ => cipher::Aes256GcmSiv::new(&key).unwrap().open_detached(
                &nonce,
                &aad,
                &mut opened,
                published_tag,
            ),
        }
        .unwrap();
        assert_eq!(hex(&opened), hex(&pt), "open, case {index}");
    }
}

/// ACVP ML-KEM key generation, when someone supplies it.
///
/// Key generation is the right place to start: it is deterministic in `d` and
/// `z`, so a single vector pins the matrix expansion, both samplers, the NTT
/// and the whole encoding at once. If this passes, very little of the scheme is
/// left unchecked.
#[test]
fn ml_kem_keygen_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("ml-kem-768-keygen") else {
        return;
    };

    for (index, case) in file.cases.iter().enumerate() {
        let d = hex_field(case, "d");
        let z = hex_field(case, "z");
        let want_ek = hex_field(case, "ek");
        let want_dk = hex_field(case, "dk");
        assert_eq!(d.len(), 32, "case {index}: d");
        assert_eq!(z.len(), 32, "case {index}: z");

        let mut ek = [0u8; mlkem::kem::ENCAPS_KEY_LEN];
        let mut dk = [0u8; mlkem::kem::DECAPS_KEY_LEN];
        mlkem::MlKem768::keygen_deterministic(
            d[..].try_into().unwrap(),
            z[..].try_into().unwrap(),
            &mut ek,
            &mut dk,
        )
        .unwrap();

        assert_eq!(hex(&ek), hex(&want_ek), "encapsulation key, case {index}");
        assert_eq!(hex(&dk), hex(&want_dk), "decapsulation key, case {index}");
    }
}

/// ACVP ML-KEM encapsulation, when someone supplies it.
#[test]
fn ml_kem_encap_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("ml-kem-768-encap") else {
        return;
    };

    for (index, case) in file.cases.iter().enumerate() {
        let ek = hex_field(case, "ek");
        let m = hex_field(case, "m");
        let want_ct = hex_field(case, "c");
        let want_k = hex_field(case, "k");

        let ek: &[u8; mlkem::kem::ENCAPS_KEY_LEN] = ek[..]
            .try_into()
            .unwrap_or_else(|_| panic!("case {index}: ek is the wrong length"));

        let mut ct = [0u8; mlkem::kem::CIPHERTEXT_LEN];
        let mut shared = [0u8; mlkem::kem::SHARED_SECRET_LEN];
        mlkem::MlKem768::encapsulate_deterministic(
            m[..].try_into().unwrap(),
            ek,
            &mut ct,
            &mut shared,
        )
        .unwrap();

        assert_eq!(hex(&ct), hex(&want_ct), "ciphertext, case {index}");
        assert_eq!(hex(&shared), hex(&want_k), "shared secret, case {index}");

        // The same case through the prepared key, which holds `A^T` and
        // `H(ek)` from construction rather than computing them per call.
        let prepared = mlkem::kem::PreparedEncapsulationKey::new(ek)
            .unwrap_or_else(|e| panic!("case {index}: prepared key refused: {e}"));
        let mut ct = [0u8; mlkem::kem::CIPHERTEXT_LEN];
        let mut shared = [0u8; mlkem::kem::SHARED_SECRET_LEN];
        prepared
            .encapsulate_deterministic(m[..].try_into().unwrap(), &mut ct, &mut shared)
            .unwrap();
        assert_eq!(hex(&ct), hex(&want_ct), "prepared ciphertext, case {index}");
        assert_eq!(
            hex(&shared),
            hex(&want_k),
            "prepared shared secret, case {index}"
        );
    }
}

/// ACVP key generation and encapsulation for ML-KEM-512 and ML-KEM-1024.
///
/// The same checks as the ML-KEM-768 tests above, for the parameter sets that
/// share its code through `ic_mlkem::scheme`. A set is only registered
/// `available` once its own vectors pass: sharing code with a verified set is
/// not the same as being verified, since the five parameters are exactly what
/// differs.
macro_rules! ml_kem_acvp {
    ($keygen:ident, $encap:ident, $module:ident, $ty:ident, $file:literal) => {
        #[test]
        fn $keygen() {
            let Some(file) = VectorFile::load_or_report(concat!($file, "-keygen")) else {
                return;
            };
            assert_eq!(file.cases.len(), 25, "every ACVP key-generation case");
            for (index, case) in file.cases.iter().enumerate() {
                let d = hex_field(case, "d");
                let z = hex_field(case, "z");
                let mut ek = [0u8; mlkem::$module::ENCAPS_KEY_LEN];
                let mut dk = [0u8; mlkem::$module::DECAPS_KEY_LEN];
                mlkem::$ty::keygen_deterministic(
                    d[..].try_into().unwrap(),
                    z[..].try_into().unwrap(),
                    &mut ek,
                    &mut dk,
                )
                .unwrap();
                assert_eq!(hex(&ek), hex(&hex_field(case, "ek")), "ek, case {index}");
                assert_eq!(hex(&dk), hex(&hex_field(case, "dk")), "dk, case {index}");
            }
        }

        #[test]
        fn $encap() {
            let Some(file) = VectorFile::load_or_report(concat!($file, "-encap")) else {
                return;
            };
            assert_eq!(file.cases.len(), 25, "every ACVP encapsulation case");
            for (index, case) in file.cases.iter().enumerate() {
                let ek = hex_field(case, "ek");
                let ek: &[u8; mlkem::$module::ENCAPS_KEY_LEN] = ek[..]
                    .try_into()
                    .unwrap_or_else(|_| panic!("case {index}: ek is the wrong length"));
                let mut ct = [0u8; mlkem::$module::CIPHERTEXT_LEN];
                let mut shared = [0u8; mlkem::$module::SHARED_SECRET_LEN];
                mlkem::$ty::encapsulate_deterministic(
                    hex_field(case, "m")[..].try_into().unwrap(),
                    ek,
                    &mut ct,
                    &mut shared,
                )
                .unwrap();
                assert_eq!(
                    hex(&ct),
                    hex(&hex_field(case, "c")),
                    "ciphertext, case {index}"
                );
                assert_eq!(
                    hex(&shared),
                    hex(&hex_field(case, "k")),
                    "secret, case {index}"
                );

                // And through the prepared key.
                let prepared = mlkem::$module::PreparedEncapsulationKey::new(ek)
                    .unwrap_or_else(|e| panic!("case {index}: prepared key refused: {e}"));
                let mut ct = [0u8; mlkem::$module::CIPHERTEXT_LEN];
                let mut shared = [0u8; mlkem::$module::SHARED_SECRET_LEN];
                prepared
                    .encapsulate_deterministic(
                        hex_field(case, "m")[..].try_into().unwrap(),
                        &mut ct,
                        &mut shared,
                    )
                    .unwrap();
                assert_eq!(
                    hex(&ct),
                    hex(&hex_field(case, "c")),
                    "prepared ciphertext, case {index}"
                );
                assert_eq!(
                    hex(&shared),
                    hex(&hex_field(case, "k")),
                    "prepared secret, case {index}"
                );
            }
        }
    };
}

ml_kem_acvp!(
    ml_kem_512_keygen_vectors_from_file,
    ml_kem_512_encap_vectors_from_file,
    kem512,
    MlKem512,
    "ml-kem-512"
);
ml_kem_acvp!(
    ml_kem_1024_keygen_vectors_from_file,
    ml_kem_1024_encap_vectors_from_file,
    kem1024,
    MlKem1024,
    "ml-kem-1024"
);

/// ACVP ML-DSA key generation, when someone supplies it.
///
/// As with ML-KEM, key generation is the right place to start: it is
/// deterministic in the seed, so one case pins `ExpandA`, `ExpandS`, the NTT,
/// `Power2Round` and the whole key encoding at once.
#[test]
fn ml_dsa_keygen_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("ml-dsa-65-keygen") else {
        return;
    };

    for (index, case) in file.cases.iter().enumerate() {
        let seed = hex_field(case, "seed");
        let want_pk = hex_field(case, "pk");
        let want_sk = hex_field(case, "sk");
        assert_eq!(seed.len(), 32, "case {index}: seed");

        let mut pk = [0u8; mldsa::sign::PUBLIC_KEY_LEN];
        let mut sk = [0u8; mldsa::sign::SECRET_KEY_LEN];
        assert!(
            mldsa::sign::keygen(seed[..].try_into().unwrap(), &mut pk, &mut sk),
            "case {index}: the generated key failed its consistency test"
        );

        assert_eq!(hex(&pk), hex(&want_pk), "verification key, case {index}");
        assert_eq!(hex(&sk), hex(&want_sk), "signing key, case {index}");

        // The allocation-free path, to the same bytes.
        let (mut pk, mut sk) = (
            [0u8; mldsa::sign::PUBLIC_KEY_LEN],
            [0u8; mldsa::sign::SECRET_KEY_LEN],
        );
        assert!(mldsa::sign::keygen_streamed(
            seed[..].try_into().unwrap(),
            &mut pk,
            &mut sk
        ));
        assert_eq!(
            hex(&pk),
            hex(&want_pk),
            "streamed verification key, case {index}"
        );
        assert_eq!(
            hex(&sk),
            hex(&want_sk),
            "streamed signing key, case {index}"
        );
    }
}

/// ACVP ML-DSA signature generation, when someone supplies it.
///
/// `rnd` is optional: absent means the deterministic variant, which is the
/// same code path with zeros.
#[test]
fn ml_dsa_siggen_vectors_from_file() {
    let Some(file) = VectorFile::load_or_report("ml-dsa-65-siggen") else {
        return;
    };

    for (index, case) in file.cases.iter().enumerate() {
        let sk = hex_field(case, "sk");
        let message = hex_field(case, "message");
        let ctx = optional_hex_field(case, "context").unwrap_or_default();
        let rnd = optional_hex_field(case, "rnd").unwrap_or_else(|| vec![0u8; 32]);
        let want = hex_field(case, "signature");

        let sk: &[u8; mldsa::sign::SECRET_KEY_LEN] = sk[..]
            .try_into()
            .unwrap_or_else(|_| panic!("case {index}: sk is the wrong length"));

        let mut sig = [0u8; mldsa::sign::SIGNATURE_LEN];
        assert!(
            mldsa::sign::sign(sk, &message, &ctx, rnd[..].try_into().unwrap(), &mut sig),
            "case {index}: signing failed"
        );
        assert_eq!(hex(&sig), hex(&want), "signature, case {index}");

        let mut sig = [0u8; mldsa::sign::SIGNATURE_LEN];
        assert!(
            mldsa::sign::sign_streamed(sk, &message, &ctx, rnd[..].try_into().unwrap(), &mut sig),
            "case {index}: streamed signing failed"
        );
        assert_eq!(hex(&sig), hex(&want), "streamed signature, case {index}");
    }
}

/// ACVP key generation and signature generation for ML-DSA-44 and ML-DSA-87.
///
/// The ML-DSA-65 checks above, for the parameter sets that share its code
/// through `ic_mldsa`'s `scheme`: each is registered `available` only on its
/// own vectors, since its parameters are what differs.
macro_rules! ml_dsa_acvp {
    ($keygen:ident, $siggen:ident, $module:ident, $file:literal) => {
        #[test]
        fn $keygen() {
            let Some(file) = VectorFile::load_or_report(concat!($file, "-keygen")) else {
                return;
            };
            assert_eq!(file.cases.len(), 25, "every ACVP key-generation case");
            for (index, case) in file.cases.iter().enumerate() {
                let seed = hex_field(case, "seed");
                let mut pk = [0u8; mldsa::$module::PUBLIC_KEY_LEN];
                let mut sk = [0u8; mldsa::$module::SECRET_KEY_LEN];
                assert!(
                    mldsa::$module::keygen(seed[..].try_into().unwrap(), &mut pk, &mut sk),
                    "case {index}: the generated key failed its consistency test"
                );
                assert_eq!(hex(&pk), hex(&hex_field(case, "pk")), "pk, case {index}");
                assert_eq!(hex(&sk), hex(&hex_field(case, "sk")), "sk, case {index}");
                let mut pk = [0u8; mldsa::$module::PUBLIC_KEY_LEN];
                let mut sk = [0u8; mldsa::$module::SECRET_KEY_LEN];
                assert!(mldsa::$module::keygen_streamed(
                    seed[..].try_into().unwrap(),
                    &mut pk,
                    &mut sk
                ));
                assert_eq!(
                    hex(&pk),
                    hex(&hex_field(case, "pk")),
                    "streamed pk, case {index}"
                );
                assert_eq!(
                    hex(&sk),
                    hex(&hex_field(case, "sk")),
                    "streamed sk, case {index}"
                );
            }
        }

        #[test]
        fn $siggen() {
            let Some(file) = VectorFile::load_or_report(concat!($file, "-siggen")) else {
                return;
            };
            assert_eq!(
                file.cases.len(),
                30,
                "every external, pure ACVP signature case"
            );
            let hedged = file
                .cases
                .iter()
                .filter(|c| optional_hex_field(c, "rnd").is_some())
                .count();
            assert_eq!(hedged, 15, "15 hedged and 15 deterministic");
            for (index, case) in file.cases.iter().enumerate() {
                let sk = hex_field(case, "sk");
                let sk: &[u8; mldsa::$module::SECRET_KEY_LEN] = sk[..]
                    .try_into()
                    .unwrap_or_else(|_| panic!("case {index}: sk is the wrong length"));
                let message = hex_field(case, "message");
                let ctx = optional_hex_field(case, "context").unwrap_or_default();
                let rnd = optional_hex_field(case, "rnd").unwrap_or_else(|| vec![0u8; 32]);
                let mut sig = [0u8; mldsa::$module::SIGNATURE_LEN];
                assert!(
                    mldsa::$module::sign(sk, &message, &ctx, rnd[..].try_into().unwrap(), &mut sig),
                    "case {index}: signing failed"
                );
                assert_eq!(
                    hex(&sig),
                    hex(&hex_field(case, "signature")),
                    "signature, case {index}"
                );
                let mut sig = [0u8; mldsa::$module::SIGNATURE_LEN];
                assert!(
                    mldsa::$module::sign_streamed(
                        sk,
                        &message,
                        &ctx,
                        rnd[..].try_into().unwrap(),
                        &mut sig
                    ),
                    "case {index}: streamed signing failed"
                );
                assert_eq!(
                    hex(&sig),
                    hex(&hex_field(case, "signature")),
                    "streamed signature, case {index}"
                );
            }
        }
    };
}

ml_dsa_acvp!(
    ml_dsa_44_keygen_vectors_from_file,
    ml_dsa_44_siggen_vectors_from_file,
    sign44,
    "ml-dsa-44"
);
ml_dsa_acvp!(
    ml_dsa_87_keygen_vectors_from_file,
    ml_dsa_87_siggen_vectors_from_file,
    sign87,
    "ml-dsa-87"
);

/// The harness's own contract: an absent file must skip, not fail.
///
/// Without this, a typo in a filename would look exactly like a passing test,
/// which is the failure mode the whole design is trying to avoid.
#[test]
fn a_missing_vector_file_skips_rather_than_failing() {
    assert!(VectorFile::load_or_report("no-such-algorithm-exists").is_none());
}

/// ACVP ML-DSA's internal-interface groups, all three parameter sets:
/// `testvectors/ml-dsa-mu.json`, from `scripts/gen_mldsa_mu_vectors.py`.
///
/// `sign-mu` and `verify-mu` are the `externalMu` groups: the case gives
/// `mu`, and `sign_mu` must reproduce the signature and `verify_mu` give the
/// verdict. `sign-internal` and `verify-internal` give M' instead, the input to
/// ML-DSA.Sign_internal; the test forms `mu = H(H(pk, 64) || M', 64)` as FIPS
/// 204 Algorithm 7 lines 1 and 6 do and goes through the same two functions.
/// Every signature made is verified, and the ACVP pure-message cases above
/// reach the same core through `sign`, so `mu`'s framing is held to them too.
#[test]
fn ml_dsa_internal_interface_and_external_mu_vectors() {
    let file = VectorFile::load_or_report("ml-dsa-mu")
        .expect("testvectors/ml-dsa-mu.json is bundled and must be present");
    let mut tally: std::collections::BTreeMap<String, usize> = Default::default();
    for case in &file.cases {
        let at = &case["source"];
        let pk = hex_field(case, "pk");
        let mu: [u8; 64] = match optional_hex_field(case, "mu") {
            Some(m) => m.try_into().unwrap(),
            None => {
                let mut tr = [0u8; 64];
                ironcrypto::hash::Shake256::xof(&pk, &mut tr).unwrap();
                let mut input = tr.to_vec();
                input.extend(hex_field(case, "message"));
                let mut m = [0u8; 64];
                ironcrypto::hash::Shake256::xof(&input, &mut m).unwrap();
                m
            }
        };
        let signature = hex_field(case, "signature");
        let kind = case["kind"].as_str();
        macro_rules! run {
            ($m:ident) => {{
                let pk: &[u8; mldsa::$m::PUBLIC_KEY_LEN] = pk[..].try_into().unwrap();
                let prepared = mldsa::$m::PreparedVerifyingKey::new(pk).unwrap();
                let prepared_streamed = mldsa::$m::PreparedVerifyingKey::new_streamed(pk).unwrap();
                if kind.starts_with("sign") {
                    let sk = hex_field(case, "sk");
                    let rnd = optional_hex_field(case, "rnd").unwrap_or_else(|| vec![0u8; 32]);
                    let mut sig = [0u8; mldsa::$m::SIGNATURE_LEN];
                    assert!(
                        mldsa::$m::sign_mu(
                            sk[..].try_into().unwrap(),
                            &mu,
                            rnd[..].try_into().unwrap(),
                            &mut sig
                        ),
                        "{at}: signing failed"
                    );
                    assert_eq!(hex(&sig), hex(&signature), "{at}");
                    assert!(mldsa::$m::verify_mu(pk, &mu, &sig), "{at}: does not verify");
                    assert!(
                        prepared.verify_mu(&mu, &sig),
                        "{at}: prepared does not verify"
                    );
                    assert!(
                        prepared_streamed.verify_mu(&mu, &sig),
                        "{at}: prepared streamed does not verify"
                    );
                    let mut sig = [0u8; mldsa::$m::SIGNATURE_LEN];
                    assert!(
                        mldsa::$m::sign_mu_streamed(
                            sk[..].try_into().unwrap(),
                            &mu,
                            rnd[..].try_into().unwrap(),
                            &mut sig
                        ),
                        "{at}: streamed signing failed"
                    );
                    assert_eq!(hex(&sig), hex(&signature), "{at}: streamed");
                    assert!(
                        mldsa::$m::verify_mu_streamed(pk, &mu, &sig),
                        "{at}: streamed, does not verify"
                    );
                    true
                } else {
                    let signature: &[u8; mldsa::$m::SIGNATURE_LEN] =
                        signature[..].try_into().unwrap();
                    let got = mldsa::$m::verify_mu(pk, &mu, signature);
                    assert_eq!(got, case["valid"] == "01", "{at}");
                    assert_eq!(
                        mldsa::$m::verify_mu_streamed(pk, &mu, signature),
                        got,
                        "{at}: streamed"
                    );
                    assert_eq!(prepared.verify_mu(&mu, signature), got, "{at}: prepared");
                    assert_eq!(
                        prepared_streamed.verify_mu(&mu, signature),
                        got,
                        "{at}: prepared streamed"
                    );
                    got
                }
            }};
        }
        let verdict = match case["parameter_set"].as_str() {
            "ML-DSA-44" => run!(sign44),
            "ML-DSA-65" => run!(sign),
            "ML-DSA-87" => run!(sign87),
            other => panic!("{at}: {other}"),
        };
        let key = format!("{kind} {}", if verdict { "ok" } else { "refused" });
        *tally.entry(key).or_insert(0) += 1;
    }
    println!("{tally:#?}");
    // Per parameter set, in each of the two kinds: 30 signatures (15
    // deterministic, 15 hedged) and 15 verifications, 3 valid.
    for kind in ["mu", "internal"] {
        assert_eq!(tally[&format!("sign-{kind} ok")], 90, "{kind}");
        assert_eq!(tally[&format!("verify-{kind} ok")], 9, "{kind}");
        assert_eq!(tally[&format!("verify-{kind} refused")], 36, "{kind}");
    }
}
