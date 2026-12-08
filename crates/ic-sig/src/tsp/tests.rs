use super::*;
use ic_core::ErrorKind;
use std::vec::Vec;

fn token() -> Vec<u8> {
    let mut buf = std::vec![0u8; SELF_TEST_TOKEN.len() / 2];
    ic_core::codec::hex_decode(SELF_TEST_TOKEN, &mut buf).unwrap();
    buf
}

fn kind<T: core::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.expect_err("must be refused").kind()
}

#[test]
fn the_self_test_passes() {
    self_test().unwrap();
}

#[test]
fn the_self_test_token_reads_as_openssl_reported() {
    let t = token();
    let v = verify(&t, SELF_TEST_DATA, &VerifyOptions::default()).unwrap();
    assert_eq!(v.imprint_algorithm, DigestAlgorithm::Sha256);
    assert!(v.tst_info.ordering);
    assert!(v.tst_info.tsa.is_some());
    let a = v.accuracy.unwrap();
    assert_eq!(
        (a.seconds, a.millis, a.micros),
        (Some(1), Some(500), Some(100))
    );
    check_time_stamping_eku(v.tsa_cert_der).unwrap();
}

#[test]
fn every_one_byte_change_is_refused_or_changes_nothing_signed() {
    let t = token();
    let good = verify(&t, SELF_TEST_DATA, &VerifyOptions::default()).unwrap();
    for i in 0..t.len() {
        for flip in [0x01u8, 0x80] {
            let mut m = t.clone();
            m[i] ^= flip;
            if let Ok(v) = verify(&m, SELF_TEST_DATA, &VerifyOptions::default()) {
                // Only the SignedData's digestAlgorithms is outside both the
                // signature and the certificate's hash.
                assert_eq!(v.tst_info, good.tst_info, "{i}");
                assert_eq!(v.tsa_cert_der, good.tsa_cert_der, "{i}");
            }
        }
    }
    for n in 0..t.len() {
        assert_eq!(
            kind(verify(&t[..n], SELF_TEST_DATA, &VerifyOptions::default())),
            ErrorKind::MalformedEncoding,
            "{n}"
        );
    }
}

#[test]
fn signature_algorithms_are_held_to_the_digest_and_the_key() {
    let p256 = [4u8; 65];
    let key = PublicKey::EcP256(&p256);
    let alg = |oid: &'static [u8], parameters: Option<&'static [u8]>| AlgorithmIdentifier {
        oid,
        parameters,
    };
    assert_eq!(
        signature_algorithm(
            alg(oid::ECDSA_WITH_SHA256, None),
            DigestAlgorithm::Sha256,
            &key
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaP256Sha256
    );
    // Another digest, parameters where there are none, another hash.
    for (sig, d) in [
        (alg(oid::ECDSA_WITH_SHA256, None), DigestAlgorithm::Sha384),
        (
            alg(oid::ECDSA_WITH_SHA256, Some(&[0x05, 0x00])),
            DigestAlgorithm::Sha256,
        ),
        (alg(oid::ECDSA_WITH_SHA384, None), DigestAlgorithm::Sha384),
        (alg(oid::EC_PUBLIC_KEY, None), DigestAlgorithm::Sha256),
        (alg(oid::RSA_ENCRYPTION, None), DigestAlgorithm::Sha256),
        (alg(oid::ED25519, None), DigestAlgorithm::Sha512),
    ] {
        assert_eq!(
            kind(signature_algorithm(sig, d, &key)),
            ErrorKind::Unsupported
        );
    }
}

#[test]
fn pss_parameters_must_be_written_out_and_agree() {
    // SEQUENCE { [0] sha256, [1] mgf1(sha256), [2] 32 }, as OpenSSL writes it.
    let sha256 = [
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    let build = |hash: &[u8], mgf_hash: &[u8], salt: u8, trailer: bool| -> Vec<u8> {
        let mut mgf = std::vec![0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
        mgf.extend_from_slice(mgf_hash);
        let mut mgf_seq = std::vec![0x30, mgf.len() as u8];
        mgf_seq.extend(mgf);
        let mut body = Vec::new();
        body.extend([0xa0, hash.len() as u8]);
        body.extend_from_slice(hash);
        body.extend([0xa1, mgf_seq.len() as u8]);
        body.extend(mgf_seq);
        body.extend([0xa2, 0x03, 0x02, 0x01, salt]);
        if trailer {
            body.extend([0xa3, 0x03, 0x02, 0x01, 0x01]);
        }
        let mut out = std::vec![0x30, body.len() as u8];
        out.extend(body);
        out
    };
    assert_eq!(
        pss_parameters(&build(&sha256, &sha256, 32, false)).unwrap(),
        DigestAlgorithm::Sha256
    );
    let mut sha384 = sha256;
    sha384[12] = 0x02;
    assert_eq!(
        kind(pss_parameters(&build(&sha256, &sha384, 32, false))),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(pss_parameters(&build(&sha256, &sha256, 20, false))),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(pss_parameters(&build(&sha256, &sha256, 32, true))),
        ErrorKind::MalformedEncoding
    );
    // The empty sequence: every default, SHA-1's.
    assert_eq!(kind(pss_parameters(&[0x30, 0x00])), ErrorKind::Unsupported);
}
