//! Composite ML-DSA against RFC 10073.
//!
//! `testvectors/composite-mldsa-draft19.json`, from
//! `scripts/gen_composite_sig_vectors.py`: Appendix E's three EdDSA
//! composites and id-MLDSA87-ECDSA-P384-SHA512, converted from
//! draft-ietf-lamps-pq-composite-sigs-19, whose Appendix E values RFC 10073
//! carries unchanged (docs/FIPS.md). For each:
//!
//! - the private key derives the RFC's public key byte for byte;
//! - the RFC's signature verifies, over the empty context and over its
//!   context, and neither verifies under the other context, another message,
//!   or another composite;
//! - a signature made here verifies, and fails with either half altered.
//!
//! ML-DSA signing is hedged, so the RFC's signatures cannot be reproduced
//! byte for byte; the public key and verification are what the vectors hold.
#![cfg(not(ic_approved_only))]

use composite::Composite;
use ic_core::ErrorKind;
use ic_vectors::{hex_field, VectorFile};

/// `ic_sig::composite`, with `verify` held to the same result as
/// `verify_streamed`, `Ok` or the same error: every verification here runs
/// through both.
mod composite {
    pub use ironcrypto::sig::composite::*;

    pub fn verify(
        algorithm: Composite,
        public_key: &[u8],
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> ic_core::Result<()> {
        let result =
            ironcrypto::sig::composite::verify(algorithm, public_key, message, context, signature);
        assert_eq!(
            verify_streamed(algorithm, public_key, message, context, signature),
            result,
            "{}: verify_streamed",
            algorithm.id()
        );
        result
    }
}

/// `ic_sig::verify_spki`, with `verify_spki_streamed` held to the same
/// result, `Ok` or the same error.
fn verify_spki(
    alg: ironcrypto::core_types::sig::SignatureAlgorithm,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> ic_core::Result<()> {
    let result = ironcrypto::sig::verify_spki(alg, spki, message, signature);
    assert_eq!(
        ironcrypto::sig::verify_spki_streamed(alg, spki, message, signature),
        result,
        "{}: verify_spki_streamed",
        alg.id()
    );
    result
}

fn algorithm(tc_id: &str) -> Composite {
    match tc_id {
        "id-MLDSA44-Ed25519-SHA512" => Composite::MlDsa44Ed25519Sha512,
        "id-MLDSA65-Ed25519-SHA512" => Composite::MlDsa65Ed25519Sha512,
        "id-MLDSA87-Ed448-SHAKE256" => Composite::MlDsa87Ed448Shake256,
        "id-MLDSA87-ECDSA-P384-SHA512" => Composite::MlDsa87EcdsaP384Sha512,
        other => panic!("unexpected case {other}"),
    }
}

#[test]
fn composites_match_the_draft() {
    let Some(file) = VectorFile::load_or_report("composite-mldsa-draft19") else {
        return;
    };
    assert_eq!(file.cases.len(), 4);
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x77; 48], b"composite test").unwrap();
    for case in &file.cases {
        let name = case["tcId"].as_str();
        let alg = algorithm(name);
        let (pk, sk, m, ctx, s, s_ctx) = (
            hex_field(case, "pk"),
            hex_field(case, "sk"),
            hex_field(case, "m"),
            hex_field(case, "ctx"),
            hex_field(case, "s"),
            hex_field(case, "sWithContext"),
        );
        assert_eq!(pk.len(), alg.public_key_len(), "{name}");
        assert_eq!(sk.len(), alg.private_key_len(), "{name}");
        if alg == Composite::MlDsa87EcdsaP384Sha512 {
            // DER: the RFC's two signatures are 4730 bytes, and its
            // certificate's 4731, so both lengths are exercised.
            assert!(s.len() <= alg.signature_len(), "{name}");
        } else {
            assert_eq!(s.len(), alg.signature_len(), "{name}");
        }

        let mut derived = vec![0u8; alg.public_key_len()];
        composite::public_key(alg, &sk, &mut derived).unwrap();
        assert!(derived == pk, "{name}: public key");

        composite::verify(alg, &pk, &m, b"", &s).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        composite::verify(alg, &pk, &m, &ctx, &s_ctx)
            .unwrap_or_else(|e| panic!("{name} ctx: {e:?}"));
        let refused = |r: ironcrypto::core_types::Result<()>| {
            assert_eq!(
                r.unwrap_err().kind(),
                ErrorKind::AuthenticationFailed,
                "{name}"
            )
        };
        refused(composite::verify(alg, &pk, &m, &ctx, &s));
        refused(composite::verify(alg, &pk, &m, b"", &s_ctx));
        refused(composite::verify(alg, &pk, b"another message", b"", &s));
        for other in Composite::ALL.into_iter().filter(|o| *o != alg) {
            refused(composite::verify(other, &pk, &m, b"", &s));
        }

        // Signed here.
        let mut sig = vec![0u8; alg.signature_len()];
        let n = composite::sign(alg, &sk, &m, &ctx, &mut rng, &mut sig).unwrap();
        sig.truncate(n);
        composite::verify(alg, &pk, &m, &ctx, &sig).unwrap();
        // Either half altered fails: the first byte of ML-DSA's, the last of
        // the traditional one's.
        for at in [0, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            refused(composite::verify(alg, &pk, &m, &ctx, &bad));
        }
        // Too long a context is the caller's error.
        assert_eq!(
            composite::sign(alg, &sk, &m, &[0u8; 256], &mut rng, &mut sig)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }
}

/// Each half is checked. Two more keys share one component with the
/// vector's key and differ in the other: one shares the ML-DSA seed, one the
/// EdDSA seed. A signature with one half taken from such a key verifies under
/// the key it now matches and is refused under the vector's -- so a verifier
/// that skipped either half would accept what this refuses.
#[test]
fn both_halves_are_checked() {
    let Some(file) = VectorFile::load_or_report("composite-mldsa-draft19") else {
        return;
    };
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x78; 48], b"composite halves").unwrap();
    for case in &file.cases {
        let name = case["tcId"].as_str();
        let alg = algorithm(name);
        let (pk, sk) = (hex_field(case, "pk"), hex_field(case, "sk"));
        // Where the ML-DSA signature ends.
        let split = match alg {
            Composite::MlDsa44Ed25519Sha512 => 2420,
            Composite::MlDsa65Ed25519Sha512 => 3309,
            _ => 4627,
        };
        let m = b"spliced";
        let mut sig = vec![0u8; alg.signature_len()];
        let n = composite::sign(alg, &sk, m, b"", &mut rng, &mut sig).unwrap();
        sig.truncate(n);

        // Byte 0 is in the ML-DSA seed, byte 40 in the EdDSA seed or the
        // P-384 scalar (which starts at 39, after the ECPrivateKey header).
        for (flip, half) in [(40usize, "traditional"), (0, "ml-dsa")] {
            let mut sk2 = sk.clone();
            sk2[flip] ^= 1;
            let mut pk2 = vec![0u8; alg.public_key_len()];
            composite::public_key(alg, &sk2, &mut pk2).unwrap();
            let mut sig2 = vec![0u8; alg.signature_len()];
            let n2 = composite::sign(alg, &sk2, m, b"", &mut rng, &mut sig2).unwrap();
            sig2.truncate(n2);
            // The vector key's signature with the changed component's half
            // taken from the other key's signature.
            let spliced = if half == "traditional" {
                [&sig[..split], &sig2[split..]].concat()
            } else {
                [&sig2[..split], &sig[split..]].concat()
            };
            assert!(
                composite::verify(alg, &pk, m, b"", &spliced).is_err(),
                "{name}: a foreign {half} half was accepted"
            );
            composite::verify(alg, &pk2, m, b"", &spliced)
                .unwrap_or_else(|e| panic!("{name} {half}: {e:?}"));
        }
    }
}

/// DER: `tag`, its length, `content`.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=127 => out.push(n as u8),
        n @ 128..=255 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// A `SubjectPublicKeyInfo`, with NULL parameters if asked.
fn spki_of(oid: &[u8], parameters: bool, key: &[u8]) -> Vec<u8> {
    let mut alg = der(0x06, oid);
    if parameters {
        alg.extend([0x05, 0x00]);
    }
    let mut bits = vec![0u8];
    bits.extend_from_slice(key);
    der(0x30, &[der(0x30, &alg), der(0x03, &bits)].concat())
}

/// A version 0 PKCS#8 key, with NULL parameters if asked, and anything after
/// the private key octet string.
fn pkcs8_of(oid: &[u8], parameters: bool, key: &[u8], after: &[u8]) -> Vec<u8> {
    let mut alg = der(0x06, oid);
    if parameters {
        alg.extend([0x05, 0x00]);
    }
    der(
        0x30,
        &[&[2, 1, 0][..], &der(0x30, &alg), &der(0x04, key), after].concat(),
    )
}

/// The composites through `SubjectPublicKeyInfo`, PKCS#8, `ic_sig::verify`
/// and `SoftwareSigner`, against the RFC's keys and the self-signed
/// certificate each case carries.
#[test]
fn composites_through_spki_pkcs8_and_certificates() {
    use ironcrypto::core_types::sig::{SignatureAlgorithm, Signer};
    use ironcrypto::sig::{PublicKey, SoftwareSigner};
    let Some(file) = VectorFile::load_or_report("composite-mldsa-draft19") else {
        return;
    };
    let kind = |r: ironcrypto::core_types::Result<()>| r.unwrap_err().kind();
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x78; 48], b"composite pkix").unwrap();
    for case in &file.cases {
        let name = case["tcId"].as_str();
        let c = algorithm(name);
        let alg = SignatureAlgorithm::from_id(c.id()).unwrap();
        let (pk, sk_pkcs8, sk, m, s, s_ctx, oid, spki, tbs, cert_sig) = (
            hex_field(case, "pk"),
            hex_field(case, "sk_pkcs8"),
            hex_field(case, "sk"),
            hex_field(case, "m"),
            hex_field(case, "s"),
            hex_field(case, "sWithContext"),
            hex_field(case, "oid"),
            hex_field(case, "spki"),
            hex_field(case, "tbs"),
            hex_field(case, "certSignature"),
        );
        assert_eq!(oid, c.oid(), "{name}");

        // The certificate's key is read as the composite, and the
        // certificate's own signature verifies.
        assert_eq!(
            PublicKey::from_spki(&spki).unwrap(),
            PublicKey::Composite(c, &pk),
            "{name}"
        );
        verify_spki(alg, &spki, &tbs, &cert_sig).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        verify_spki(alg, &spki, &m, &s).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        // `verify` is the empty context: the signature over `ctx` is refused.
        assert_eq!(
            kind(verify_spki(alg, &spki, &m, &s_ctx)),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );
        let mut tbs_altered = tbs.clone();
        tbs_altered[10] ^= 1;
        assert_eq!(
            kind(verify_spki(alg, &spki, &tbs_altered, &cert_sig)),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );
        for &other in SignatureAlgorithm::ALL.iter().filter(|a| **a != alg) {
            assert_eq!(
                kind(verify_spki(other, &spki, &tbs, &cert_sig)),
                ErrorKind::InvalidParameter,
                "{name} as {}",
                other.id()
            );
        }

        // The RFC's PKCS#8 key signs, and reports the certificate's key.
        let signer =
            SoftwareSigner::from_pkcs8(&sk_pkcs8).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(signer.algorithms(), [alg], "{name}");
        assert!(signer.public_key() == spki.as_slice(), "{name}: public key");
        let mut out = vec![0u8; alg.max_signature_len()];
        let n = signer.sign(alg, &m, &mut rng, &mut out).unwrap();
        if c == Composite::MlDsa87EcdsaP384Sha512 {
            assert!(n <= c.signature_len() && n > 4627);
        } else {
            assert_eq!(n, c.signature_len());
        }
        verify_spki(alg, &spki, &m, &out[..n]).unwrap();
        assert_eq!(
            kind(
                signer
                    .sign(alg, &m, &mut rng, &mut out[..n - 1])
                    .map(|_| ())
            ),
            ErrorKind::InvalidLength,
            "{name}"
        );

        // Against the rule rather than a value. These builders reproduce the
        // RFC's encodings first, so each refusal below is for the one thing
        // changed.
        assert_eq!(spki_of(&oid, false, &pk), spki, "{name}");
        assert_eq!(pkcs8_of(&oid, false, &sk, &[]), sk_pkcs8, "{name}");
        let spki_err = |bytes: Vec<u8>| PublicKey::from_spki(&bytes).unwrap_err().kind();
        assert_eq!(
            spki_err(spki_of(&oid, true, &pk)),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            spki_err(spki_of(&oid, false, &pk[1..])),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            spki_err(spki_of(&oid, false, &[&pk[..], &[0]].concat())),
            ErrorKind::MalformedEncoding
        );
        let pkcs8_err = |bytes: Vec<u8>| SoftwareSigner::from_pkcs8(&bytes).unwrap_err().kind();
        assert_eq!(
            pkcs8_err(pkcs8_of(&oid, true, &sk, &[])),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            pkcs8_err(pkcs8_of(&oid, false, &sk[1..], &[])),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            pkcs8_err(pkcs8_of(&oid, false, &[&sk[..], &[0]].concat(), &[])),
            ErrorKind::MalformedEncoding
        );
        // A stated public key is refused, as `ic_pkix` refuses one for every
        // algorithm. RFC 5958 puts one only in a version 1 key.
        let mut stated = vec![0u8];
        stated.extend_from_slice(&pk);
        let mut with_public = pkcs8_of(&oid, false, &sk, &der(0x81, &stated));
        assert_eq!(with_public[4..7], [2, 1, 0]);
        with_public[6] = 1;
        assert_eq!(pkcs8_err(with_public), ErrorKind::Unsupported);
    }
}

/// The ECDSA composite's halves, each checked on its own against the RFC's
/// vector by a transcription of RFC sections 2.2 and 3.3 that does not go
/// through `composite`: `M'` built here, the ML-DSA-87 half verified with the
/// label as its context, the ECDSA half verified as P-384 with SHA-384 over
/// `M'`. Then the same for a signature made here, whose ECDSA half must be
/// RFC 6979's -- what `EcdsaP384Sha384` signs over `M'`, DER-encoded.
#[test]
fn the_ecdsa_composites_halves_by_transcription() {
    use ironcrypto::core_types::traits::internal::Digest;
    use ironcrypto::core_types::traits::SignatureScheme;
    use ironcrypto::ec::p384::EcdsaP384Sha384;
    let Some(file) = VectorFile::load_or_report("composite-mldsa-draft19") else {
        return;
    };
    let case = file
        .cases
        .iter()
        .find(|c| c["tcId"].as_str() == "id-MLDSA87-ECDSA-P384-SHA512")
        .expect("the draft's ECDSA P-384 case");
    let (pk, sk, m, ctx, s, s_ctx) = (
        hex_field(case, "pk"),
        hex_field(case, "sk"),
        hex_field(case, "m"),
        hex_field(case, "ctx"),
        hex_field(case, "s"),
        hex_field(case, "sWithContext"),
    );
    let label = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
    let representative = |ctx: &[u8]| {
        let mut h = ironcrypto::hash::Sha512::new();
        h.update(&m);
        [
            &b"CompositeAlgorithmSignatures2025"[..],
            label,
            &[ctx.len() as u8],
            ctx,
            h.finalize().as_ref(),
        ]
        .concat()
    };
    let (ml_pk, ec_pk) = pk.split_at(2592);
    let ml_pk: &[u8; 2592] = ml_pk.try_into().unwrap();
    let halves = |sig: &[u8], ctx: &[u8]| -> (bool, bool) {
        let rep = representative(ctx);
        let (ml, ec) = sig.split_at(4627);
        let ml_ok = ironcrypto::mldsa::sign87::verify(ml_pk, &rep, label, ml.try_into().unwrap());
        let mut fixed = [0u8; 96];
        let ec_ok = ironcrypto::pkix::ecdsa_signature::from_der(ec, &mut fixed).is_ok()
            && EcdsaP384Sha384::verify(ec_pk, &rep, &fixed).is_ok();
        (ml_ok, ec_ok)
    };
    assert_eq!(halves(&s, b""), (true, true));
    assert_eq!(halves(&s_ctx, &ctx), (true, true));
    assert_eq!(halves(&s, &ctx), (false, false));

    // The private key: the seed, then ECPrivateKey with the curve and no
    // public key. Rebuilt from its parts, byte for byte.
    let scalar = &sk[39..87];
    assert_eq!(sk[32..39], [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
    let mut rebuilt = vec![0u8; 96];
    composite::private_key_from_parts(
        Composite::MlDsa87EcdsaP384Sha512,
        sk[..32].try_into().unwrap(),
        scalar,
        &mut rebuilt,
    )
    .unwrap();
    assert_eq!(rebuilt, sk);
    let mut ec_pk_here = [0u8; 97];
    EcdsaP384Sha384::public_key(scalar, &mut ec_pk_here).unwrap();
    assert_eq!(&ec_pk_here[..], ec_pk);

    // Signed here: both halves verify on their own, and the ECDSA half is
    // deterministic, RFC 6979's over M'.
    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x79; 48], b"ecdsa halves").unwrap();
    let mut sig = vec![0u8; 4731];
    let n = composite::sign(
        Composite::MlDsa87EcdsaP384Sha512,
        &sk,
        &m,
        &ctx,
        &mut rng,
        &mut sig,
    )
    .unwrap();
    sig.truncate(n);
    assert_eq!(halves(&sig, &ctx), (true, true));
    let mut fixed = [0u8; 96];
    EcdsaP384Sha384::sign(scalar, &representative(&ctx), &mut fixed).unwrap();
    let mut der = [0u8; 104];
    let len = ironcrypto::pkix::ecdsa_signature::to_der(&fixed, &mut der).unwrap();
    assert_eq!(&sig[4627..], &der[..len]);
}

/// The ECDSA composite refuses, against the rule: a signature with no ECDSA
/// half, or one past the longest, or whose ECDSA half is not strict DER; and
/// a private key whose ECPrivateKey carries its public key, names another
/// curve, or holds a scalar out of range.
#[test]
fn the_ecdsa_composite_refuses_what_the_draft_does_not_allow() {
    let alg = Composite::MlDsa87EcdsaP384Sha512;
    let Some(file) = VectorFile::load_or_report("composite-mldsa-draft19") else {
        return;
    };
    let case = file
        .cases
        .iter()
        .find(|c| c["tcId"].as_str() == "id-MLDSA87-ECDSA-P384-SHA512")
        .unwrap();
    let (pk, sk, m, s) = (
        hex_field(case, "pk"),
        hex_field(case, "sk"),
        hex_field(case, "m"),
        hex_field(case, "s"),
    );
    let refused = |sig: &[u8]| {
        assert_eq!(
            composite::verify(alg, &pk, &m, b"", sig)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        )
    };
    composite::verify(alg, &pk, &m, b"", &s).unwrap();
    refused(&s[..4627]);
    refused(&[&s[..], &[0u8][..]].concat());
    refused(&[&s[..], &vec![0u8; 4731 - s.len() + 1][..]].concat());
    // The RFC's s has a 49-byte s-integer or r-integer and the other 48:
    // re-encode r with a superfluous leading zero, which strict DER refuses.
    let ec = &s[4627..];
    assert_eq!(ec[0], 0x30);
    let mut loose = vec![0x30, ec[1] + 1, 0x02, ec[3] + 1, 0x00];
    loose.extend_from_slice(&ec[4..]);
    assert_eq!(loose.len(), ec.len() + 1);
    refused(&[&s[..4627], &loose[..]].concat());

    let mut rng = ironcrypto::drbg::Rng::from_entropy(&[0x7a; 48], b"ecdsa refusals").unwrap();
    let mut out = vec![0u8; 4731];
    let mut pk_out = vec![0u8; 2689];
    let bad_key = |key: &[u8]| -> ErrorKind {
        let mut pk_out = vec![0u8; 2689];
        composite::public_key(alg, key, &mut pk_out)
            .unwrap_err()
            .kind()
    };
    // [0] secp384r1 (1.3.132.0.34) becomes secp521r1 (1.3.132.0.35).
    let mut other_curve = sk.clone();
    other_curve[95] = 0x23;
    assert_eq!(bad_key(&other_curve), ErrorKind::MalformedEncoding);
    // The ECPrivateKey's sequence tag changed.
    let mut not_der = sk.clone();
    not_der[32] = 0x31;
    assert_eq!(bad_key(&not_der), ErrorKind::MalformedEncoding);
    // A scalar of zero.
    let mut zero = sk.clone();
    zero[39..87].fill(0);
    assert!(composite::public_key(alg, &zero, &mut pk_out).is_err());
    assert!(composite::sign(alg, &zero, &m, b"", &mut rng, &mut out).is_err());
    // The same key with its publicKey field, which the RFC leaves out, is
    // no longer 96 bytes.
    let mut ec_key = sk[34..96].to_vec();
    let mut bits = vec![0x03, 0x62, 0x00];
    bits.extend_from_slice(&pk[2592..]);
    ec_key.extend_from_slice(&[0xa1, bits.len() as u8]);
    ec_key.extend_from_slice(&bits);
    let mut with_public = sk[..32].to_vec();
    with_public.extend_from_slice(&[0x30, 0x81, ec_key.len() as u8]);
    with_public.extend_from_slice(&ec_key);
    assert_eq!(bad_key(&with_public), ErrorKind::InvalidLength);
    // A buffer one short of the longest signature is refused before signing.
    assert_eq!(
        composite::sign(alg, &sk, &m, b"", &mut rng, &mut out[..4730])
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidLength
    );
    // `generate` makes a key whose public half is its private half's.
    let mut fresh = vec![0u8; 96];
    composite::generate(alg, &mut rng, &mut fresh, &mut pk_out).unwrap();
    let mut derived = vec![0u8; 2689];
    composite::public_key(alg, &fresh, &mut derived).unwrap();
    assert_eq!(derived, pk_out);
    let n = composite::sign(alg, &fresh, &m, b"", &mut rng, &mut out).unwrap();
    composite::verify(alg, &pk_out, &m, b"", &out[..n]).unwrap();
}
