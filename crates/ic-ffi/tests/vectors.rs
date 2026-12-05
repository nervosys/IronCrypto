//! Published vectors, through the C entry points.
//!
//! None of the values below was produced here. Each comes from a file the
//! repository already carries and cites, or from the RFC itself:
//!
//! - **RFC 6979, appendix A.2.6** (P-384 with SHA-384): the key pair, and the
//!   signatures over "sample" and "test". Both published `s` values are
//!   above `n/2`, so the FFI's low-`s` output must be the published
//!   signature passed through `ic_ec`'s `normalize_s`: same `r`, `s`
//!   replaced by `n - s`. The published signatures, high as they are, must
//!   verify.
//! - **NIST ACVP ML-DSA-87** (`testvectors/ml-dsa-87-keygen.json` and
//!   `-siggen.json`, ACVP-Server at 975de31eb83d): all 25 key generations
//!   through `ic_mldsa87_keypair`, and the 15 deterministic signatures
//!   through `ic_mldsa87_sign_expanded`. The 15 hedged ones carry the
//!   randomness they were made with, which this ABI draws from the OS and
//!   does not take, so they cannot be reproduced through it.
//! - **Project Wycheproof ML-DSA-87** (`testvectors/sources/wycheproof/`,
//!   C2SP/wycheproof at 12fd3aaf, digests in `SHA256SUMS`): every verify
//!   case through `ic_mldsa87_verify`, including the wrong-length ones the
//!   Rust API cannot even be handed; and every sign-from-seed case through
//!   `ic_mldsa87_public_key` and `ic_mldsa87_sign`.
//! - **RFC 10073, Appendix E**, the same values as
//!   draft-ietf-lamps-pq-composite-sigs-19's
//!   (`testvectors/composite-mldsa-draft19.json`), the
//!   `id-MLDSA87-ECDSA-P384-SHA512` case: the public key derived from the
//!   private key, and both signatures verified, through the composite entry
//!   points.

use core::ptr::null;
use ic_ec::p384::EcdsaP384Sha384;
use ic_vectors::{hex, hex_field, optional_hex_field, read_source, VectorFile};
use ironcrypto_ffi::*;
use std::collections::BTreeMap;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

fn bundled(name: &str) -> VectorFile {
    VectorFile::load(name).unwrap_or_else(|| panic!("testvectors/{name}.json is bundled"))
}

// -- RFC 6979 A.2.6 ----------------------------------------------------------

/// RFC 6979, A.2.6, "ECDSA, 384 Bits (Prime Field)": the private key `x`.
const A26_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8
                     96d5724e4c70a825f872c9ea60d2edf5";
/// The public key `Ux`, `Uy`.
const A26_UX: &str = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64
                      def8f0ea9055866064a254515480bc13";
const A26_UY: &str = "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1
                      288b231c3ae0d4fe7344fd2533264720";
/// With SHA-384, message = "sample": `r`, `s`.
const A26_SAMPLE: (&str, &str) = (
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c
     81a648152e44acf96e36dd1e80fabe46",
    "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f
     a329c145786e679e7b82c71a38628ac8",
);
/// With SHA-384, message = "test": `r`, `s`.
const A26_TEST: (&str, &str) = (
    "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb
     0542a7f0812998da8f1dd3ca3cf023db",
    "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e0
     6a739f040649a667bf3b828246baa5a5",
);

#[test]
fn rfc6979_a26_p384_sha384() {
    let x = unhex(A26_X);
    let mut pk = [0u8; 97];
    // SAFETY: valid buffers of the stated lengths.
    assert_eq!(
        unsafe { ic_p384_public_key(x.as_ptr(), 48, pk.as_mut_ptr(), 97) },
        IC_OK
    );
    assert_eq!(pk[0], 0x04);
    assert_eq!(hex(&pk[1..49]), hex(&unhex(A26_UX)), "Ux");
    assert_eq!(hex(&pk[49..]), hex(&unhex(A26_UY)), "Uy");

    for (msg, (r, s)) in [(&b"sample"[..], A26_SAMPLE), (&b"test"[..], A26_TEST)] {
        let mut published = [0u8; 96];
        published[..48].copy_from_slice(&unhex(r));
        published[48..].copy_from_slice(&unhex(s));
        assert!(
            !EcdsaP384Sha384::has_low_s(&published).unwrap(),
            "the published s is high, so normalization is exercised"
        );
        let mut want = published;
        EcdsaP384Sha384::normalize_s(&mut want).unwrap();

        let mut sig = [0u8; 96];
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe {
            ic_p384_sign(
                x.as_ptr(),
                48,
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                96,
            )
        };
        assert_eq!(code, IC_OK);
        assert_eq!(hex(&sig[..48]), hex(&published[..48]), "r");
        assert_eq!(hex(&sig[48..]), hex(&want[48..]), "s, as n - s");
        assert_ne!(sig[48..], published[48..]);

        // The published signature, high-s, verifies; so does ours.
        for candidate in [&published, &sig] {
            // SAFETY: valid buffers of the stated lengths.
            let code = unsafe {
                ic_p384_verify(
                    pk.as_ptr(),
                    97,
                    msg.as_ptr(),
                    msg.len(),
                    candidate.as_ptr(),
                    96,
                )
            };
            assert_eq!(code, IC_OK);
        }
    }
}

// -- NIST ACVP ML-DSA-87 -----------------------------------------------------

#[test]
fn acvp_mldsa87_keygen() {
    let file = bundled("ml-dsa-87-keygen");
    assert_eq!(file.cases.len(), 25);
    for (i, case) in file.cases.iter().enumerate() {
        let seed = hex_field(case, "seed");
        let (mut pk, mut sk) = (
            vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN],
            vec![0u8; IC_MLDSA87_SECRET_KEY_LEN],
        );
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe {
            ic_mldsa87_keypair(
                seed.as_ptr(),
                seed.len(),
                pk.as_mut_ptr(),
                pk.len(),
                sk.as_mut_ptr(),
                sk.len(),
            )
        };
        assert_eq!(code, IC_OK, "case {i}");
        assert_eq!(hex(&pk), hex(&hex_field(case, "pk")), "pk, case {i}");
        assert_eq!(hex(&sk), hex(&hex_field(case, "sk")), "sk, case {i}");

        let mut pk2 = vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN];
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe {
            ic_mldsa87_public_key(seed.as_ptr(), seed.len(), pk2.as_mut_ptr(), pk2.len())
        };
        assert_eq!(code, IC_OK);
        assert_eq!(pk2, pk);
    }
}

#[test]
fn acvp_mldsa87_deterministic_siggen() {
    let file = bundled("ml-dsa-87-siggen");
    assert_eq!(file.cases.len(), 30);
    let mut reproduced = 0;
    for (i, case) in file.cases.iter().enumerate() {
        if optional_hex_field(case, "rnd").is_some() {
            continue;
        }
        let sk = hex_field(case, "sk");
        let msg = hex_field(case, "message");
        let ctx = optional_hex_field(case, "context").unwrap_or_default();
        let mut sig = vec![0u8; IC_MLDSA87_SIGNATURE_LEN];
        // SAFETY: valid buffers of the stated lengths.
        let code = unsafe {
            ic_mldsa87_sign_expanded(
                sk.as_ptr(),
                sk.len(),
                msg.as_ptr(),
                msg.len(),
                ctx.as_ptr(),
                ctx.len(),
                IC_SIGN_DETERMINISTIC,
                sig.as_mut_ptr(),
                sig.len(),
            )
        };
        assert_eq!(code, IC_OK, "case {i}");
        assert_eq!(hex(&sig), hex(&hex_field(case, "signature")), "case {i}");
        reproduced += 1;
    }
    assert_eq!(reproduced, 15, "every deterministic case");
}

// -- Wycheproof ML-DSA-87 ------------------------------------------------------

fn wycheproof(name: &str) -> ic_json::Json {
    let bytes = read_source(&format!("wycheproof/{name}"))
        .unwrap_or_else(|| panic!("testvectors/sources/wycheproof/{name} is bundled"));
    ic_json::parse(std::str::from_utf8(&bytes).unwrap()).unwrap()
}

fn field<'a>(v: &'a ic_json::Json, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}

fn items<'a>(v: &'a ic_json::Json, k: &str) -> &'a [ic_json::Json] {
    v.get(k).and_then(|x| x.as_array()).unwrap()
}

fn flags(case: &ic_json::Json) -> Vec<String> {
    case.get("flags")
        .and_then(|f| f.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn wycheproof_mldsa87_verify() {
    let f = wycheproof("mldsa_87_verify_test.json");
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for g in items(&f, "testGroups") {
        let pk = unhex(field(g, "publicKey").unwrap());
        for case in items(g, "tests") {
            let at = format!("tc {:?}", case.get("tcId"));
            let valid = field(case, "result") == Some("valid");
            let msg = unhex(field(case, "msg").unwrap());
            let ctx = unhex(field(case, "ctx").unwrap_or(""));
            let sig = unhex(field(case, "sig").unwrap());
            // SAFETY: valid buffers of the stated lengths.
            let code = unsafe {
                ic_mldsa87_verify(
                    pk.as_ptr(),
                    pk.len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    sig.as_ptr(),
                    sig.len(),
                )
            };
            let key = if valid {
                assert_eq!(code, IC_OK, "{at}: valid");
                "valid: IC_OK"
            } else if pk.len() != IC_MLDSA87_PUBLIC_KEY_LEN || sig.len() != IC_MLDSA87_SIGNATURE_LEN
            {
                assert_eq!(code, IC_ERR_LENGTH, "{at}: wrong length");
                "wrong length: IC_ERR_LENGTH"
            } else if ctx.len() > IC_MAX_CONTEXT_LEN {
                assert_eq!(code, IC_ERR_INVALID, "{at}: long context");
                "context over 255: IC_ERR_INVALID"
            } else {
                assert_eq!(code, IC_ERR_VERIFY, "{at}: invalid");
                "invalid: IC_ERR_VERIFY"
            };
            *tally.entry(key).or_insert(0) += 1;
        }
    }
    println!("{tally:#?}");
    assert_eq!(tally.values().sum::<usize>(), 241, "every case in the file");
    assert_eq!(tally["wrong length: IC_ERR_LENGTH"], 7);
    assert_eq!(tally["valid: IC_OK"], 71);
}

#[test]
fn wycheproof_mldsa87_sign_from_seed() {
    let f = wycheproof("mldsa_87_sign_seed_test.json");
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for g in items(&f, "testGroups") {
        let seed = unhex(field(g, "privateSeed").unwrap());
        let pk = unhex(field(g, "publicKey").unwrap_or(""));
        if seed.len() == IC_MLDSA87_SEED_LEN {
            let mut got = vec![0u8; IC_MLDSA87_PUBLIC_KEY_LEN];
            // SAFETY: valid buffers of the stated lengths.
            let code =
                unsafe { ic_mldsa87_public_key(seed.as_ptr(), 32, got.as_mut_ptr(), got.len()) };
            assert_eq!(code, IC_OK);
            assert_eq!(hex(&got), hex(&pk), "the seed's public key");
        }
        for case in items(g, "tests") {
            let at = format!("tc {:?}", case.get("tcId"));
            let valid = field(case, "result") == Some("valid");
            let Some(msg) = field(case, "msg") else {
                // An external-mu case, which this ABI does not offer.
                assert!(flags(case).iter().any(|f| f == "Internal"), "{at}");
                *tally.entry("mu only: not offered").or_insert(0) += 1;
                continue;
            };
            let msg = unhex(msg);
            let ctx = unhex(field(case, "ctx").unwrap_or(""));
            let randomized = field(case, "rnd").is_some();
            let mut sig = vec![0xa5u8; IC_MLDSA87_SIGNATURE_LEN];
            let flag = if randomized {
                IC_SIGN_HEDGED
            } else {
                IC_SIGN_DETERMINISTIC
            };
            // SAFETY: valid buffers of the stated lengths.
            let code = unsafe {
                ic_mldsa87_sign(
                    seed.as_ptr(),
                    seed.len(),
                    msg.as_ptr(),
                    msg.len(),
                    ctx.as_ptr(),
                    ctx.len(),
                    flag,
                    sig.as_mut_ptr(),
                    sig.len(),
                )
            };
            let key = if !valid {
                let want = if seed.len() != IC_MLDSA87_SEED_LEN {
                    IC_ERR_LENGTH
                } else {
                    IC_ERR_INVALID
                };
                assert_eq!(code, want, "{at}: invalid ({:?})", flags(case));
                assert!(sig.iter().all(|&b| b == 0), "{at}: zeroed");
                if want == IC_ERR_LENGTH {
                    "seed of the wrong length: IC_ERR_LENGTH"
                } else {
                    "context over 255: IC_ERR_INVALID"
                }
            } else {
                assert_eq!(code, IC_OK, "{at}");
                let published = unhex(field(case, "sig").unwrap());
                if !randomized {
                    assert_eq!(hex(&sig), hex(&published), "{at}: reproduced");
                }
                // Ours and the published one both verify through the FFI.
                for s in [&sig, &published] {
                    // SAFETY: valid buffers of the stated lengths.
                    let code = unsafe {
                        ic_mldsa87_verify(
                            pk.as_ptr(),
                            pk.len(),
                            msg.as_ptr(),
                            msg.len(),
                            ctx.as_ptr(),
                            ctx.len(),
                            s.as_ptr(),
                            s.len(),
                        )
                    };
                    assert_eq!(code, IC_OK, "{at}: verifies");
                }
                if randomized {
                    "randomized: signed and verified, not reproducible"
                } else {
                    "deterministic: reproduced"
                }
            };
            *tally.entry(key).or_insert(0) += 1;
        }
    }
    println!("{tally:#?}");
    assert_eq!(tally.values().sum::<usize>(), 96, "every case in the file");
    assert_eq!(tally["deterministic: reproduced"], 74);
}

// -- RFC 10073 (draft-19's values), Appendix E -------------------------------

#[cfg(not(ic_approved_only))]
#[test]
fn composite_draft19_appendix_e_mldsa87_ecdsa_p384() {
    let file = bundled("composite-mldsa-draft19");
    let case = file
        .cases
        .iter()
        .find(|c| c["tcId"] == "id-MLDSA87-ECDSA-P384-SHA512")
        .expect("the ECDSA case");
    let (pk, sk, m, ctx, s, s_ctx) = (
        hex_field(case, "pk"),
        hex_field(case, "sk"),
        hex_field(case, "m"),
        hex_field(case, "ctx"),
        hex_field(case, "s"),
        hex_field(case, "sWithContext"),
    );
    assert_eq!(sk.len(), IC_COMPOSITE_PRIVATE_KEY_LEN);
    let mut derived = vec![0u8; IC_COMPOSITE_PUBLIC_KEY_LEN];
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_composite_public_key(sk.as_ptr(), sk.len(), derived.as_mut_ptr(), derived.len())
    };
    assert_eq!(code, IC_OK);
    assert_eq!(hex(&derived), hex(&pk), "the draft's public key");

    let verify = |ctx: &[u8], sig: &[u8]| {
        // SAFETY: valid buffers of the stated lengths.
        unsafe {
            ic_composite_verify(
                pk.as_ptr(),
                pk.len(),
                m.as_ptr(),
                m.len(),
                ctx.as_ptr(),
                ctx.len(),
                sig.as_ptr(),
                sig.len(),
            )
        }
    };
    assert_eq!(verify(b"", &s), IC_OK, "s, empty context");
    assert_eq!(verify(&ctx, &s_ctx), IC_OK, "sWithContext");
    assert_eq!(verify(&ctx, &s), IC_ERR_VERIFY);
    assert_eq!(verify(b"", &s_ctx), IC_ERR_VERIFY);

    // A signature made here under the draft's key verifies under its key.
    let mut sig = vec![0u8; IC_COMPOSITE_MAX_SIGNATURE_LEN];
    let mut n = 0usize;
    // SAFETY: valid buffers of the stated lengths.
    let code = unsafe {
        ic_composite_sign(
            sk.as_ptr(),
            sk.len(),
            m.as_ptr(),
            m.len(),
            null(),
            0,
            sig.as_mut_ptr(),
            sig.len(),
            &mut n,
        )
    };
    assert_eq!(code, IC_OK);
    assert_eq!(verify(b"", &sig[..n]), IC_OK);
}
