use super::*;
use crate::{cose, SoftwareSigner};
use ic_core::sig::Signer;
use ic_core::traits::RandomSource;
use ic_core::{ErrorKind, Zeroizing};
use ic_pkix::cert::{self, SignatureAlgorithm as CertAlgorithm};
use ic_pkix::{MlDsaParameterSet, MlDsaPrivateKey};
use std::sync::OnceLock;
use std::{vec, vec::Vec};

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

// ---------------------------------------------------------------------------
// RFC 9882 ML-DSA time-stamp tokens and post-quantum C2PA sigTst2.
// ---------------------------------------------------------------------------

/// DER element: tag, minimal length, content.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn der_oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(i) => &bytes[i..],
        None => &[0u8][..],
    };
    if trimmed[0] & 0x80 != 0 {
        let mut content = Vec::with_capacity(trimmed.len() + 1);
        content.push(0);
        content.extend_from_slice(trimmed);
        tlv(0x02, &content)
    } else {
        tlv(0x02, trimmed)
    }
}

fn der_name(cn: &str) -> Vec<u8> {
    seq(&[&tlv(
        0x31,
        &seq(&[&der_oid(oid::COMMON_NAME), &tlv(0x0c, cn.as_bytes())]),
    )])
}

fn der_extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let o = der_oid(id);
    let v = tlv(0x04, value);
    if critical {
        let c = tlv(0x01, &[0xff]);
        seq(&[&o, &c, &v])
    } else {
        seq(&[&o, &v])
    }
}

/// X.690 section 11.6 DER `SET OF` ordering: shorter padded with trailing zeros.
fn der_set_of_cmp(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    core::cmp::Ordering::Equal
}

fn hash_bytes(alg: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match alg {
        DigestAlgorithm::Sha256 => ic_hash::Sha256::digest(data).unwrap().to_vec(),
        DigestAlgorithm::Sha384 => ic_hash::Sha384::digest(data).unwrap().to_vec(),
        DigestAlgorithm::Sha512 => ic_hash::Sha512::digest(data).unwrap().to_vec(),
        #[allow(unreachable_patterns)]
        _ => unreachable!(),
    }
}

fn offset_of(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - whole.as_ptr() as usize
}

struct ZeroRng;
impl RandomSource for ZeroRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MlDsaSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaSet {
    fn oid(self) -> &'static [u8] {
        match self {
            Self::MlDsa44 => oid::ML_DSA_44,
            Self::MlDsa65 => oid::ML_DSA_65,
            Self::MlDsa87 => oid::ML_DSA_87,
        }
    }

    fn sig_alg(self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44 => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }

    fn cert_alg(self) -> CertAlgorithm {
        match self {
            Self::MlDsa44 => CertAlgorithm::MlDsa44,
            Self::MlDsa65 => CertAlgorithm::MlDsa65,
            Self::MlDsa87 => CertAlgorithm::MlDsa87,
        }
    }

    fn pkix_set(self) -> MlDsaParameterSet {
        match self {
            Self::MlDsa44 => MlDsaParameterSet::MlDsa44,
            Self::MlDsa65 => MlDsaParameterSet::MlDsa65,
            Self::MlDsa87 => MlDsaParameterSet::MlDsa87,
        }
    }

    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => ic_mldsa::sign44::SIGNATURE_LEN,
            Self::MlDsa65 => ic_mldsa::sign::SIGNATURE_LEN,
            Self::MlDsa87 => ic_mldsa::sign87::SIGNATURE_LEN,
        }
    }

    fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => ic_mldsa::sign44::PUBLIC_KEY_LEN,
            Self::MlDsa65 => ic_mldsa::sign::PUBLIC_KEY_LEN,
            Self::MlDsa87 => ic_mldsa::sign87::PUBLIC_KEY_LEN,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

/// A self-signed X.509 v3 ML-DSA TSA identity with critical `id-kp-timeStamping` EKU.
struct MlDsaTsa {
    set: MlDsaSet,
    seed: Zeroizing<[u8; 32]>,
    sk: Zeroizing<Vec<u8>>,
    cert_der: Vec<u8>,
    issuer_der: Vec<u8>,
    serial_content: Vec<u8>,
    ski: Vec<u8>,
}

impl MlDsaTsa {
    fn for_set(set: MlDsaSet) -> &'static Self {
        static TSA44: OnceLock<MlDsaTsa> = OnceLock::new();
        static TSA65: OnceLock<MlDsaTsa> = OnceLock::new();
        static TSA87: OnceLock<MlDsaTsa> = OnceLock::new();
        match set {
            MlDsaSet::MlDsa44 => TSA44.get_or_init(|| Self::generate(set, [0x44u8; 32])),
            MlDsaSet::MlDsa65 => TSA65.get_or_init(|| Self::generate(set, [0x65u8; 32])),
            MlDsaSet::MlDsa87 => TSA87.get_or_init(|| Self::generate(set, [0x87u8; 32])),
        }
    }

    fn generate(set: MlDsaSet, seed_bytes: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed_bytes);
        let (pk, sk) = match set {
            MlDsaSet::MlDsa44 => {
                let mut pk = vec![0u8; ic_mldsa::sign44::PUBLIC_KEY_LEN];
                let mut sk = Zeroizing::new(vec![0u8; ic_mldsa::sign44::SECRET_KEY_LEN]);
                assert!(ic_mldsa::sign44::keygen(
                    seed.get(),
                    (&mut pk[..]).try_into().unwrap(),
                    (&mut sk.get_mut()[..]).try_into().unwrap(),
                ));
                (pk, sk)
            }
            MlDsaSet::MlDsa65 => {
                let mut pk = vec![0u8; ic_mldsa::sign::PUBLIC_KEY_LEN];
                let mut sk = Zeroizing::new(vec![0u8; ic_mldsa::sign::SECRET_KEY_LEN]);
                assert!(ic_mldsa::sign::keygen(
                    seed.get(),
                    (&mut pk[..]).try_into().unwrap(),
                    (&mut sk.get_mut()[..]).try_into().unwrap(),
                ));
                (pk, sk)
            }
            MlDsaSet::MlDsa87 => {
                let mut pk = vec![0u8; ic_mldsa::sign87::PUBLIC_KEY_LEN];
                let mut sk = Zeroizing::new(vec![0u8; ic_mldsa::sign87::SECRET_KEY_LEN]);
                assert!(ic_mldsa::sign87::keygen(
                    seed.get(),
                    (&mut pk[..]).try_into().unwrap(),
                    (&mut sk.get_mut()[..]).try_into().unwrap(),
                ));
                (pk, sk)
            }
        };

        let mut spki_buf = vec![0u8; set.public_key_len() + 64];
        let spki_len = cert::write_ml_dsa_public_key(set.cert_alg(), &pk, &mut spki_buf).unwrap();
        spki_buf.truncate(spki_len);

        let ski = ic_hash::Sha256::digest(&pk).unwrap()[..20].to_vec();
        let cn = match set {
            MlDsaSet::MlDsa44 => "IronCrypto TSA ML-DSA-44",
            MlDsaSet::MlDsa65 => "IronCrypto TSA ML-DSA-65",
            MlDsaSet::MlDsa87 => "IronCrypto TSA ML-DSA-87",
        };
        let serial_bytes = [0x07u8, seed_bytes[0], 0x31, 0x61];
        let issuer = der_name(cn);
        let validity = seq(&[&tlv(0x17, b"260101000000Z"), &tlv(0x17, b"360101000000Z")]);
        let extensions = seq(&[
            &der_extension(oid::BASIC_CONSTRAINTS, true, &seq(&[])),
            &der_extension(oid::KEY_USAGE, true, &tlv(0x03, &[0x07, 0x80])),
            &der_extension(
                oid::EXTENDED_KEY_USAGE,
                true,
                &seq(&[&der_oid(oid::TIME_STAMPING)]),
            ),
            &der_extension(oid::SUBJECT_KEY_IDENTIFIER, false, &tlv(0x04, &ski)),
        ]);
        let tbs = seq(&[
            &tlv(0xa0, &der_uint(&[2])),
            &der_uint(&serial_bytes),
            &seq(&[&der_oid(set.oid())]),
            &issuer,
            &validity,
            &issuer,
            &spki_buf,
            &tlv(0xa3, &extensions),
        ]);

        let tsa_tmp = Self {
            set,
            seed,
            sk,
            cert_der: Vec::new(),
            issuer_der: issuer,
            serial_content: serial_bytes.to_vec(),
            ski,
        };
        let cert_sig = tsa_tmp.sign_deterministic(&tbs, b"");
        let mut cert_buf = vec![0u8; tbs.len() + cert_sig.len() + 128];
        let cert_len =
            cert::write_certificate(&tbs, set.cert_alg(), &cert_sig, &mut cert_buf).unwrap();
        cert_buf.truncate(cert_len);

        // Sanity-check the generated certificate's structure, self-signature, and TSA EKU.
        let parsed = Certificate::parse(&cert_buf).unwrap();
        crate::verify_spki(set.sig_alg(), parsed.spki, &tbs, &cert_sig).unwrap();
        check_time_stamping_eku(&cert_buf).unwrap();
        let serial_content = parsed.serial.to_vec();

        Self {
            cert_der: cert_buf,
            serial_content,
            ..tsa_tmp
        }
    }

    fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        match self.set {
            MlDsaSet::MlDsa44 => {
                let mut sig = vec![0u8; ic_mldsa::sign44::SIGNATURE_LEN];
                assert!(ic_mldsa::sign44::sign_deterministic(
                    self.sk.get().as_slice().try_into().unwrap(),
                    msg,
                    ctx,
                    (&mut sig[..]).try_into().unwrap(),
                ));
                sig
            }
            MlDsaSet::MlDsa65 => {
                let mut sig = vec![0u8; ic_mldsa::sign::SIGNATURE_LEN];
                assert!(ic_mldsa::sign::sign_deterministic(
                    self.sk.get().as_slice().try_into().unwrap(),
                    msg,
                    ctx,
                    (&mut sig[..]).try_into().unwrap(),
                ));
                sig
            }
            MlDsaSet::MlDsa87 => {
                let mut sig = vec![0u8; ic_mldsa::sign87::SIGNATURE_LEN];
                assert!(ic_mldsa::sign87::sign_deterministic(
                    self.sk.get().as_slice().try_into().unwrap(),
                    msg,
                    ctx,
                    (&mut sig[..]).try_into().unwrap(),
                ));
                sig
            }
        }
    }

    fn software_signer(&self) -> SoftwareSigner {
        let mut pkcs8 = Zeroizing::new([0u8; 64]);
        let n = MlDsaPrivateKey::Seed {
            set: self.set.pkix_set(),
            seed: self.seed.get(),
        }
        .to_der(pkcs8.get_mut())
        .unwrap();
        SoftwareSigner::from_pkcs8(&pkcs8.get()[..n]).unwrap()
    }
}

struct TokenBuild<'a> {
    imprint_alg: DigestAlgorithm,
    digest_alg: DigestAlgorithm,
    ess_hash_alg: DigestAlgorithm,
    sig_oid: &'a [u8],
    sig_params: Option<&'a [u8]>,
    ctx: &'a [u8],
    embed_cert: bool,
    use_software_signer: bool,
    use_ski_sid: bool,
    corrupt_ess_hash: bool,
    corrupt_ess_serial: bool,
    policy: &'a [u8],
    serial: &'a [u8],
    gen_time: &'a [u8],
    signature_override: Option<Vec<u8>>,
}

impl<'a> TokenBuild<'a> {
    fn new(set: MlDsaSet, digest_alg: DigestAlgorithm) -> Self {
        Self {
            imprint_alg: digest_alg,
            digest_alg,
            ess_hash_alg: digest_alg,
            sig_oid: set.oid(),
            sig_params: None,
            ctx: b"",
            embed_cert: true,
            use_software_signer: false,
            use_ski_sid: false,
            corrupt_ess_hash: false,
            corrupt_ess_serial: false,
            policy: &[0x2a, 0x03, 0x04, 0x05, 0x06],
            serial: &[0x01, 0x23, 0x45],
            gen_time: b"20261210123456.789Z",
            signature_override: None,
        }
    }

    fn build(&self, tsa: &MlDsaTsa, data: &[u8]) -> Vec<u8> {
        // TSTInfo (RFC 3161 section 2.4.2).
        let imprint = seq(&[
            &seq(&[&der_oid(self.imprint_alg.oid())]),
            &tlv(0x04, &hash_bytes(self.imprint_alg, data)),
        ]);
        let tst_info = seq(&[
            &der_uint(&[1]),
            &der_oid(self.policy),
            &imprint,
            &der_uint(self.serial),
            &tlv(0x18, self.gen_time),
        ]);

        // Signed attributes: content-type, message-digest, signing-certificate-v2.
        let ct_attr = seq(&[
            &der_oid(oid::CONTENT_TYPE),
            &tlv(0x31, &der_oid(oid::CT_TST_INFO)),
        ]);
        let md_attr = seq(&[
            &der_oid(oid::MESSAGE_DIGEST),
            &tlv(0x31, &tlv(0x04, &hash_bytes(self.digest_alg, &tst_info))),
        ]);

        let mut cert_hash = hash_bytes(self.ess_hash_alg, &tsa.cert_der);
        if self.corrupt_ess_hash {
            cert_hash[0] ^= 0x01;
        }
        let mut ess_serial = tsa.serial_content.clone();
        if self.corrupt_ess_serial {
            *ess_serial.last_mut().unwrap() ^= 0x01;
        }
        let issuer_serial = seq(&[
            &seq(&[&tlv(0xa4, &tsa.issuer_der)]),
            &tlv(0x02, &ess_serial),
        ]);
        // RFC 5035 / DER DEFAULT: SHA-256 with absent parameters is omitted.
        let ess_alg = if self.ess_hash_alg == DigestAlgorithm::Sha256 {
            Vec::new()
        } else {
            seq(&[&der_oid(self.ess_hash_alg.oid())])
        };
        let ess_id = seq(&[&ess_alg, &tlv(0x04, &cert_hash), &issuer_serial]);
        let ess_attr = seq(&[
            &der_oid(oid::SIGNING_CERTIFICATE_V2),
            &tlv(0x31, &seq(&[&seq(&[&ess_id])])),
        ]);

        let mut attrs = [ct_attr, md_attr, ess_attr];
        attrs.sort_by(|a, b| der_set_of_cmp(a, b));
        let attrs_content = attrs.concat();
        let to_be_signed = tlv(0x31, &attrs_content);

        let signature = if let Some(override_sig) = &self.signature_override {
            override_sig.clone()
        } else if self.use_software_signer {
            let signer = tsa.software_signer();
            let mut rng = ic_drbg::Rng::from_entropy(&[0x5a; 48], b"ic-sig tsp mldsa").unwrap();
            let mut out = vec![0u8; tsa.set.signature_len()];
            let n = signer
                .sign(tsa.set.sig_alg(), &to_be_signed, &mut rng, &mut out)
                .unwrap();
            out.truncate(n);
            out
        } else {
            tsa.sign_deterministic(&to_be_signed, self.ctx)
        };

        let digest_alg_id = seq(&[&der_oid(self.digest_alg.oid())]);
        let sig_alg_id = match self.sig_params {
            None => seq(&[&der_oid(self.sig_oid)]),
            Some(p) => seq(&[&der_oid(self.sig_oid), p]),
        };
        let (si_version, sid) = if self.use_ski_sid {
            (3u8, tlv(0x80, &tsa.ski))
        } else {
            (
                1u8,
                seq(&[&tsa.issuer_der, &tlv(0x02, &tsa.serial_content)]),
            )
        };
        let signer_info = seq(&[
            &der_uint(&[si_version]),
            &sid,
            &digest_alg_id,
            &tlv(0xa0, &attrs_content),
            &sig_alg_id,
            &tlv(0x04, &signature),
        ]);

        let eci = seq(&[
            &der_oid(oid::CT_TST_INFO),
            &tlv(0xa0, &tlv(0x04, &tst_info)),
        ]);
        let certs = if self.embed_cert {
            tlv(0xa0, &tsa.cert_der)
        } else {
            Vec::new()
        };
        let signed_data = seq(&[
            &der_uint(&[3]),
            &tlv(0x31, &digest_alg_id),
            &eci,
            &certs,
            &tlv(0x31, &signer_info),
        ]);
        seq(&[&der_oid(oid::SIGNED_DATA), &tlv(0xa0, &signed_data)])
    }
}

/// Every RFC 9882 Table 1 permitted SHA-2 combination for ML-DSA-44, -65 and -87
/// verifies with embedded and external TSA certificates, via both deterministic
/// `ic_mldsa` signing and `SoftwareSigner`.
#[test]
fn ml_dsa_rfc9882_table1_permitted_combinations_verify() {
    use DigestAlgorithm as D;
    let data = b"IronCrypto RFC 9882 ML-DSA time-stamp payload";

    let permitted = [
        (MlDsaSet::MlDsa44, D::Sha256),
        (MlDsaSet::MlDsa44, D::Sha384),
        (MlDsaSet::MlDsa44, D::Sha512),
        (MlDsaSet::MlDsa65, D::Sha384),
        (MlDsaSet::MlDsa65, D::Sha512),
        (MlDsaSet::MlDsa87, D::Sha512),
    ];

    for (set, digest) in permitted {
        let tsa = MlDsaTsa::for_set(set);

        // Embedded certificate.
        let cfg = TokenBuild::new(set, digest);
        let tok = cfg.build(tsa, data);
        let parsed = TimeStampToken::parse(&tok).unwrap();
        assert_eq!(parsed.signer.signature.len(), set.signature_len());

        let v = verify(&tok, data, &VerifyOptions::default())
            .unwrap_or_else(|e| panic!("{} + {:?}: {e:?}", set.name(), digest));
        assert_eq!(v.gen_time.as_str(), "20261210123456.789Z");
        assert_eq!(v.serial, cfg.serial);
        assert_eq!(v.policy, cfg.policy);
        assert_eq!(v.imprint_algorithm, digest);
        assert_eq!(v.signature_algorithm, set.sig_alg());
        assert_eq!(v.tsa_cert_der, tsa.cert_der.as_slice());
        check_time_stamping_eku(v.tsa_cert_der).unwrap();

        // Imprint verification matches as well.
        let imprint = hash_bytes(digest, data);
        let vi = verify_imprint(&tok, digest, &imprint, &VerifyOptions::default()).unwrap();
        assert_eq!(vi, v);

        // External certificate (token carries none).
        let mut ext_cfg = TokenBuild::new(set, digest);
        ext_cfg.embed_cert = false;
        let ext_tok = ext_cfg.build(tsa, data);
        assert_eq!(
            kind(verify(&ext_tok, data, &VerifyOptions::default())),
            ErrorKind::InvalidParameter
        );
        let opts = VerifyOptions {
            tsa_certificate: Some(&tsa.cert_der),
            imprint_algorithm: Some(digest),
        };
        let ve = verify(&ext_tok, data, &opts).unwrap();
        assert_eq!(ve.gen_time.as_str(), "20261210123456.789Z");
        assert_eq!(ve.serial, ext_cfg.serial);
        assert_eq!(ve.policy, ext_cfg.policy);
        assert_eq!(ve.imprint_algorithm, digest);
        assert_eq!(ve.signature_algorithm, set.sig_alg());
        assert_eq!(ve.tsa_cert_der, tsa.cert_der.as_slice());
        check_time_stamping_eku(ve.tsa_cert_der).unwrap();
    }

    // Hedged signing through `SoftwareSigner` and SignerInfo v3 (SKI) across all three sets.
    for (set, digest) in [
        (MlDsaSet::MlDsa44, D::Sha256),
        (MlDsaSet::MlDsa65, D::Sha384),
        (MlDsaSet::MlDsa87, D::Sha512),
    ] {
        let tsa = MlDsaTsa::for_set(set);
        let mut cfg = TokenBuild::new(set, digest);
        cfg.use_software_signer = true;
        cfg.use_ski_sid = true;
        cfg.ess_hash_alg = D::Sha256; // exercises omitted default SHA-256 in ESSCertIDv2
        let tok = cfg.build(tsa, data);
        let v = verify(&tok, data, &VerifyOptions::default()).unwrap();
        assert_eq!(v.signature_algorithm, set.sig_alg());
        assert_eq!(v.tsa_cert_der, tsa.cert_der.as_slice());
        check_time_stamping_eku(v.tsa_cert_der).unwrap();
    }
}

/// RFC 9882 Table 1 disallowed digests, non-absent `signatureAlgorithm` parameters
/// (including explicit `NULL`), and cross-parameter key/OID mismatches are refused
/// as `Unsupported` — both in `signature_algorithm` directly and end-to-end on
/// genuinely signed time-stamp tokens.
#[test]
fn ml_dsa_rfc9882_table1_and_parameter_rules_refuse_unsupported() {
    use DigestAlgorithm as D;
    let data = b"IronCrypto RFC 9882 refusal check";
    let alg = |oid: &'static [u8], parameters: Option<&'static [u8]>| AlgorithmIdentifier {
        oid,
        parameters,
    };

    // 1. RFC 9882 Table 1 disallowed digests:
    //    ML-DSA-65 + SHA-256; ML-DSA-87 + SHA-256; ML-DSA-87 + SHA-384.
    for (set, bad_digest) in [
        (MlDsaSet::MlDsa65, D::Sha256),
        (MlDsaSet::MlDsa87, D::Sha256),
        (MlDsaSet::MlDsa87, D::Sha384),
    ] {
        let tsa = MlDsaTsa::for_set(set);
        let cert = Certificate::parse(&tsa.cert_der).unwrap();
        let key = PublicKey::from_spki(cert.spki).unwrap();
        assert_eq!(
            kind(signature_algorithm(alg(set.oid(), None), bad_digest, &key)),
            ErrorKind::Unsupported,
            "{} + {:?}",
            set.name(),
            bad_digest
        );
        // Genuinely signed token: only RFC 9882 Table 1 refuses it.
        let tok = TokenBuild::new(set, bad_digest).build(tsa, data);
        assert_eq!(
            kind(verify(&tok, data, &VerifyOptions::default())),
            ErrorKind::Unsupported,
            "token {} + {:?}",
            set.name(),
            bad_digest
        );
    }

    // 2. RFC 9882 section 2: parameters MUST be absent; explicit NULL or any other
    //    parameter in signatureAlgorithm is refused as Unsupported.
    for (set, digest) in [
        (MlDsaSet::MlDsa44, D::Sha256),
        (MlDsaSet::MlDsa65, D::Sha384),
        (MlDsaSet::MlDsa87, D::Sha512),
    ] {
        let tsa = MlDsaTsa::for_set(set);
        let cert = Certificate::parse(&tsa.cert_der).unwrap();
        let key = PublicKey::from_spki(cert.spki).unwrap();
        for bad_params in [&[0x05u8, 0x00][..], &[0x04u8, 0x00][..]] {
            assert_eq!(
                kind(signature_algorithm(
                    alg(set.oid(), Some(bad_params)),
                    digest,
                    &key
                )),
                ErrorKind::Unsupported,
                "{} params {bad_params:02x?}",
                set.name()
            );
            // Genuinely signed token with explicit parameters in signatureAlgorithm.
            let mut cfg = TokenBuild::new(set, digest);
            cfg.sig_params = Some(bad_params);
            let tok = cfg.build(tsa, data);
            assert_eq!(
                kind(verify(&tok, data, &VerifyOptions::default())),
                ErrorKind::Unsupported,
                "token {} params {bad_params:02x?}",
                set.name()
            );
        }
    }

    // 3. Cross-parameter key / OID mismatches (all 6 ordered pairs).
    let cross_pairs = [
        (MlDsaSet::MlDsa44, oid::ML_DSA_65, D::Sha512),
        (MlDsaSet::MlDsa44, oid::ML_DSA_87, D::Sha512),
        (MlDsaSet::MlDsa65, oid::ML_DSA_44, D::Sha512),
        (MlDsaSet::MlDsa65, oid::ML_DSA_87, D::Sha512),
        (MlDsaSet::MlDsa87, oid::ML_DSA_44, D::Sha512),
        (MlDsaSet::MlDsa87, oid::ML_DSA_65, D::Sha512),
    ];
    for (key_set, claimed_oid, digest) in cross_pairs {
        let tsa = MlDsaTsa::for_set(key_set);
        let cert = Certificate::parse(&tsa.cert_der).unwrap();
        let key = PublicKey::from_spki(cert.spki).unwrap();
        assert_eq!(
            kind(signature_algorithm(alg(claimed_oid, None), digest, &key)),
            ErrorKind::Unsupported
        );
        let mut cfg = TokenBuild::new(key_set, digest);
        cfg.sig_oid = claimed_oid;
        let tok = cfg.build(tsa, data);
        assert_eq!(
            kind(verify(&tok, data, &VerifyOptions::default())),
            ErrorKind::Unsupported
        );
    }

    // 4. Classical key with ML-DSA OIDs is also refused as Unsupported.
    let p256 = [4u8; 65];
    let p256_key = PublicKey::EcP256(&p256);
    for id in [oid::ML_DSA_44, oid::ML_DSA_65, oid::ML_DSA_87] {
        assert_eq!(
            kind(signature_algorithm(alg(id, None), D::Sha512, &p256_key)),
            ErrorKind::Unsupported
        );
    }
}

/// Cryptographic and binding tampering on ML-DSA time-stamp tokens fails with
/// `AuthenticationFailed`: flipped signature bits, truncated/overlong signatures,
/// non-empty FIPS 204 context strings, wrong data, tampered `TSTInfo`, and
/// mismatched `ESSCertIDv2` hashes or serials.
#[test]
fn ml_dsa_authentication_failures_are_refused() {
    use DigestAlgorithm as D;
    let data = b"IronCrypto RFC 9882 authentication checks";

    for (set, digest) in [
        (MlDsaSet::MlDsa44, D::Sha256),
        (MlDsaSet::MlDsa65, D::Sha384),
        (MlDsaSet::MlDsa87, D::Sha512),
    ] {
        let tsa = MlDsaTsa::for_set(set);
        let good = TokenBuild::new(set, digest).build(tsa, data);
        let parsed = TimeStampToken::parse(&good).unwrap();
        verify(&good, data, &VerifyOptions::default()).unwrap();

        // 1-bit flip in ML-DSA signature (first, middle, last byte).
        let sig_off = offset_of(&good, parsed.signer.signature);
        let sig_len = parsed.signer.signature.len();
        for pos in [0, sig_len / 2, sig_len - 1] {
            let mut mutated = good.clone();
            mutated[sig_off + pos] ^= 0x01;
            assert_eq!(
                kind(verify(&mutated, data, &VerifyOptions::default())),
                ErrorKind::AuthenticationFailed,
                "{} flip at {pos}",
                set.name()
            );
        }

        // Truncated signature (sig_len - 1) and overlong signature (sig_len + 1).
        let mut truncated_cfg = TokenBuild::new(set, digest);
        truncated_cfg.signature_override = Some(parsed.signer.signature[..sig_len - 1].to_vec());
        assert_eq!(
            kind(verify(
                &truncated_cfg.build(tsa, data),
                data,
                &VerifyOptions::default()
            )),
            ErrorKind::AuthenticationFailed,
            "{} truncated signature",
            set.name()
        );

        let mut overlong_sig = parsed.signer.signature.to_vec();
        overlong_sig.push(0x00);
        let mut overlong_cfg = TokenBuild::new(set, digest);
        overlong_cfg.signature_override = Some(overlong_sig);
        assert_eq!(
            kind(verify(
                &overlong_cfg.build(tsa, data),
                data,
                &VerifyOptions::default()
            )),
            ErrorKind::AuthenticationFailed,
            "{} overlong signature",
            set.name()
        );

        // Valid ML-DSA signature computed with a non-empty FIPS 204 context ("ctx").
        let mut ctx_cfg = TokenBuild::new(set, digest);
        ctx_cfg.ctx = b"ctx";
        assert_eq!(
            kind(verify(
                &ctx_cfg.build(tsa, data),
                data,
                &VerifyOptions::default()
            )),
            ErrorKind::AuthenticationFailed,
            "{} non-empty FIPS 204 context",
            set.name()
        );

        // Wrong data (imprint mismatch).
        assert_eq!(
            kind(verify(&good, b"different data", &VerifyOptions::default())),
            ErrorKind::AuthenticationFailed,
            "{} wrong data",
            set.name()
        );

        // Tampered TSTInfo (1-bit flip inside hashed_message after signing).
        let mut tampered_tst = good.clone();
        let imprint_off = offset_of(&good, parsed.tst_info.hashed_message);
        tampered_tst[imprint_off] ^= 0x01;
        assert_eq!(
            kind(verify(&tampered_tst, data, &VerifyOptions::default())),
            ErrorKind::AuthenticationFailed,
            "{} tampered TSTInfo",
            set.name()
        );

        // Wrong ESSCertIDv2 certificate hash (re-signed legitimately).
        let mut bad_ess = TokenBuild::new(set, digest);
        bad_ess.corrupt_ess_hash = true;
        assert_eq!(
            kind(verify(
                &bad_ess.build(tsa, data),
                data,
                &VerifyOptions::default()
            )),
            ErrorKind::AuthenticationFailed,
            "{} wrong ESSCertIDv2 cert hash",
            set.name()
        );

        // Wrong ESSCertIDv2 issuer/serial (re-signed legitimately).
        let mut bad_serial = TokenBuild::new(set, digest);
        bad_serial.corrupt_ess_serial = true;
        assert_eq!(
            kind(verify(
                &bad_serial.build(tsa, data),
                data,
                &VerifyOptions::default()
            )),
            ErrorKind::AuthenticationFailed,
            "{} wrong ESSCertIDv2 serial",
            set.name()
        );

        // Wrong external certificate passed in VerifyOptions.
        let other_set = match set {
            MlDsaSet::MlDsa44 => MlDsaSet::MlDsa65,
            MlDsaSet::MlDsa65 => MlDsaSet::MlDsa87,
            MlDsaSet::MlDsa87 => MlDsaSet::MlDsa44,
        };
        let stranger = MlDsaTsa::for_set(other_set);
        let opts = VerifyOptions {
            tsa_certificate: Some(&stranger.cert_der),
            imprint_algorithm: None,
        };
        assert_eq!(
            kind(verify(&good, data, &opts)),
            ErrorKind::AuthenticationFailed,
            "{} stranger external cert",
            set.name()
        );
    }
}

/// End-to-end post-quantum C2PA `COSE_Sign1` (RFC 9964 `ML-DSA-87`, `-50`)
/// paired with an RFC 9882 `ML-DSA-87` + SHA-512 RFC 3161 time-stamp carried
/// in the unprotected `sigTst2` header. Works in both default and
/// `ic_approved_only` builds.
#[test]
fn post_quantum_c2pa_cose_sign1_and_sigtst2_mldsa87_end_to_end() {
    // 1. C2PA manifest signer: ML-DSA-87 identity distinct from the TSA.
    let manifest_seed = Zeroizing::new([0xc2u8; 32]);
    let mut pkcs8 = Zeroizing::new([0u8; 64]);
    let pkcs8_len = MlDsaPrivateKey::Seed {
        set: MlDsaParameterSet::MlDsa87,
        seed: manifest_seed.get(),
    }
    .to_der(pkcs8.get_mut())
    .unwrap();
    let cose_signer = SoftwareSigner::from_pkcs8(&pkcs8.get()[..pkcs8_len]).unwrap();
    let cose_key = PublicKey::from_spki(cose_signer.public_key()).unwrap();

    // Genuine self-signed ML-DSA-87 leaf certificate for `x5chain`.
    let mut tbs_buf = vec![0u8; 4096];
    let tbs_len = cert::write_tbs_certificate(
        &cert::CertificateParams {
            serial: &[0x01, 0xc2, 0x87],
            issuer_common_name: "IronCrypto C2PA Signer ML-DSA-87",
            subject_common_name: "IronCrypto C2PA Signer ML-DSA-87",
            not_before: 1_767_225_600,
            not_after: 2_082_758_400,
            subject_public_key_info: cose_signer.public_key(),
            basic_constraints: cert::BasicConstraints::EndEntity,
            key_usage: cert::KeyUsage::DIGITAL_SIGNATURE,
            extended_key_usage: &[],
            subject_alt_names: &[],
            subject_key_id: None,
            authority_key_id: None,
        },
        CertAlgorithm::MlDsa87,
        &mut tbs_buf,
    )
    .unwrap();
    let mut leaf_sig = vec![0u8; ic_mldsa::sign87::SIGNATURE_LEN];
    let mut zero_rng = ZeroRng;
    let leaf_sig_len = cose_signer
        .sign(
            SignatureAlgorithm::MlDsa87,
            &tbs_buf[..tbs_len],
            &mut zero_rng,
            &mut leaf_sig,
        )
        .unwrap();
    let mut leaf_cert = vec![0u8; tbs_len + leaf_sig_len + 128];
    let leaf_cert_len = cert::write_certificate(
        &tbs_buf[..tbs_len],
        CertAlgorithm::MlDsa87,
        &leaf_sig[..leaf_sig_len],
        &mut leaf_cert,
    )
    .unwrap();
    leaf_cert.truncate(leaf_cert_len);

    // 2. Sign the bare COSE_Sign1 with ML-DSA-87 (-50) deterministically (ZeroRng).
    let payload = b"c2pa claim payload signed under ML-DSA-87";
    let bare = cose::Sign1Builder::new(cose::Algorithm::MlDsa87)
        .x5chain(&[leaf_cert.as_slice()])
        .sign(payload, &cose_signer, &mut zero_rng)
        .unwrap();
    let bare_sign1 = cose::Sign1::parse(&bare).unwrap();
    assert_eq!(bare_sign1.alg(), cose::Algorithm::MlDsa87);
    assert_eq!(
        bare_sign1.signature().len(),
        ic_mldsa::sign87::SIGNATURE_LEN
    );

    // 3. Build a valid ML-DSA-87 + SHA-512 RFC 3161 token over C2PA's countersignature TBS.
    let tbs = cose::c2pa_timestamp_to_be_signed(&bare_sign1);
    let tsa = MlDsaTsa::for_set(MlDsaSet::MlDsa87);
    let tst_token = TokenBuild::new(MlDsaSet::MlDsa87, DigestAlgorithm::Sha512).build(tsa, &tbs);

    // 4. Attach the token in unprotected `"sigTst2": { "tstTokens": [ { "val": bstr } ] }`.
    let mut enc = cose::cbor::Encoder::new();
    enc.map(1)
        .text("tstTokens")
        .array(1)
        .map(1)
        .text("val")
        .bytes(&tst_token);
    let sig_tst2 = enc.finish();

    let stamped = cose::Sign1Builder::new(cose::Algorithm::MlDsa87)
        .x5chain(&[leaf_cert.as_slice()])
        .unprotected(
            cose::Label::Text(cose::SIG_TST2),
            cose::Value::Cbor(&sig_tst2),
        )
        .sign(payload, &cose_signer, &mut zero_rng)
        .unwrap();

    // Unprotected header does not change the protected header or deterministic ML-DSA-87 signature.
    let stamped_sign1 = cose::Sign1::parse(&stamped).unwrap();
    assert_eq!(stamped_sign1.signature(), bare_sign1.signature());
    assert_eq!(cose::c2pa_timestamp_to_be_signed(&stamped_sign1), tbs);

    // 5. Verify both the COSE_Sign1 and the sigTst2 ML-DSA-87 RFC 3161 timestamp.
    let verified = cose::verify1(&stamped, None, b"", &cose_key).unwrap();
    assert_eq!(verified.alg(), cose::Algorithm::MlDsa87);
    assert_eq!(verified.x5chain(), [leaf_cert.as_slice()]);

    let stamps = cose::verify_sig_tst2(verified.message(), &VerifyOptions::default()).unwrap();
    assert_eq!(stamps.len(), 1);
    assert_eq!(stamps[0].signature_algorithm, SignatureAlgorithm::MlDsa87);
    assert_eq!(stamps[0].imprint_algorithm, DigestAlgorithm::Sha512);
    assert_eq!(stamps[0].tsa_cert_der, tsa.cert_der.as_slice());
    check_time_stamping_eku(stamps[0].tsa_cert_der).unwrap();

    // 6a. Tampering with the COSE signature fails both `verify1` and `verify_sig_tst2`.
    let sig_off = offset_of(&stamped, verified.message().signature());
    let mut tampered_cose_sig = stamped.clone();
    tampered_cose_sig[sig_off] ^= 0x01;
    assert_eq!(
        kind(cose::verify1(&tampered_cose_sig, None, b"", &cose_key)),
        ErrorKind::AuthenticationFailed
    );
    let tampered_sign1 = cose::Sign1::parse(&tampered_cose_sig).unwrap();
    assert_eq!(
        kind(cose::verify_sig_tst2(
            &tampered_sign1,
            &VerifyOptions::default()
        )),
        ErrorKind::AuthenticationFailed
    );

    // 6b. Tampering with the TSA's ML-DSA-87 signature inside `sigTst2` fails `verify_sig_tst2`.
    let parsed_tst = TimeStampToken::parse(&tst_token).unwrap();
    let tst_in_stamped = offset_of(
        &stamped,
        cose::sig_tst2_tokens(verified.message()).unwrap()[0],
    );
    let tsa_sig_in_tst = offset_of(&tst_token, parsed_tst.signer.signature);
    let mut tampered_tsa_sig = stamped.clone();
    tampered_tsa_sig[tst_in_stamped + tsa_sig_in_tst] ^= 0x01;
    // COSE signature still verifies (sigTst2 is unprotected), but timestamp verification fails.
    let v2 = cose::verify1(&tampered_tsa_sig, None, b"", &cose_key).unwrap();
    assert_eq!(
        kind(cose::verify_sig_tst2(
            v2.message(),
            &VerifyOptions::default()
        )),
        ErrorKind::AuthenticationFailed
    );
}
