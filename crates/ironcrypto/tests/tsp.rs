//! `ic_sig::tsp` against RFC 3161 time-stamp tokens OpenSSL issued.
//!
//! RFC 3161 publishes no complete token, so `testvectors/rfc3161-tst.json`
//! comes from `scripts/gen_tst_vectors.py`: a throwaway CA and TSAs, tokens
//! from `openssl ts -reply` (ECDSA over P-256, P-384 and P-521, RSA PKCS#1
//! v1.5) and from `openssl cms -sign -cades` over an `openssl ts` TSTInfo
//! (RSASSA-PSS, Ed25519), each verified by OpenSSL before it was written,
//! with OpenSSL's own reading of each TSTInfo beside it. For each token:
//!
//! - it verifies over its data, and what it says -- `genTime`, serial
//!   number, policy, imprint, accuracy, ordering, nonce, TSA name -- reads as
//!   OpenSSL read it;
//! - it fails over other data, under another imprint hash, with a byte of
//!   its TSTInfo or its signature changed, under a certificate that is not
//!   the one it names, truncated, extended, and re-encoded as BER.
//!
//! The Ed25519 TSA's key is derived from a seed the script publishes, so the
//! tests below rebuild its token from parts and re-sign it: a missing or
//! wrong attribute is refused for itself, not because the signature broke.
//! Those tests need Ed25519 signing, which an approved-only build refuses.

use ic_core::ErrorKind;
use ic_vectors::{hex_field, VectorFile};
#[cfg(not(ic_approved_only))]
use ironcrypto::pkix::der::Reader;
#[cfg(not(ic_approved_only))]
use ironcrypto::pkix::tsp::Certificate;
use ironcrypto::pkix::tsp::{DigestAlgorithm, TimeStampToken};
use ironcrypto::sig::cose;
use ironcrypto::sig::tsp::{self, VerifyOptions};
use std::collections::BTreeMap;

type Case = BTreeMap<String, String>;

fn kind<T: std::fmt::Debug>(r: ic_core::Result<T>) -> ErrorKind {
    r.expect_err("must be refused").kind()
}

fn cases(kind: &str) -> Vec<Case> {
    let Some(file) = VectorFile::load_or_report("rfc3161-tst") else {
        return Vec::new();
    };
    file.cases
        .into_iter()
        .filter(|c| c["kind"] == kind)
        .collect()
}

fn case(name: &str) -> Case {
    cases("token")
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn digest_named(name: &str) -> DigestAlgorithm {
    match name {
        "sha256" => DigestAlgorithm::Sha256,
        "sha384" => DigestAlgorithm::Sha384,
        "sha512" => DigestAlgorithm::Sha512,
        _ => panic!("{name}"),
    }
}

fn hash(alg: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    use ic_core::traits::Digest;
    match alg {
        DigestAlgorithm::Sha256 => ironcrypto::hash::Sha256::digest(data).unwrap().to_vec(),
        DigestAlgorithm::Sha384 => ironcrypto::hash::Sha384::digest(data).unwrap().to_vec(),
        _ => ironcrypto::hash::Sha512::digest(data).unwrap().to_vec(),
    }
}

/// A big-endian number as OpenSSL prints it: hex, no leading zeros.
fn trimmed(hex: &str) -> &str {
    let t = hex.trim_start_matches('0');
    if t.is_empty() {
        "0"
    } else {
        t
    }
}

fn hex(bytes: &[u8]) -> String {
    ic_vectors::hex(bytes)
}

fn offset_of(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - whole.as_ptr() as usize
}

fn options_for<'a>(c: &Case, cert: &'a [u8]) -> VerifyOptions<'a> {
    VerifyOptions {
        tsa_certificate: (c["cert_included"] == "false").then_some(cert),
        imprint_algorithm: None,
    }
}

#[test]
fn tokens_openssl_issued_verify_and_read_as_openssl_reads_them() {
    let all = cases("token");
    if all.is_empty() {
        return;
    }
    let mut verified = 0;
    for c in &all {
        let name = c["name"].as_str();
        let token = hex_field(c, "token");
        let data = hex_field(c, "data");
        let cert = hex_field(c, "tsa_cert");
        let options = options_for(c, &cert);

        if c["expect"] == "unsupported" {
            // ESSCertID alone: a SHA-1 hash this library cannot check.
            assert_eq!(
                kind(tsp::verify(&token, &data, &options)),
                ErrorKind::Unsupported,
                "{name}"
            );
            continue;
        }
        if cfg!(ic_approved_only) && name == "ed25519" {
            assert_eq!(
                kind(tsp::verify(&token, &data, &options)),
                ErrorKind::NotApprovedInFipsMode
            );
            continue;
        }

        let v = tsp::verify(&token, &data, &options).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        // What it says, as OpenSSL read it.
        assert_eq!(v.gen_time.as_str(), c["gen_time"], "{name}");
        assert_eq!(trimmed(&hex(v.serial)), trimmed(&c["serial"]), "{name}");
        assert_eq!(v.policy, &hex_field(c, "policy_der")[..], "{name}");
        assert_eq!(
            v.imprint_algorithm,
            digest_named(&c["imprint_hash"]),
            "{name}"
        );
        assert_eq!(
            v.tst_info.hashed_message,
            &hex_field(c, "imprint")[..],
            "{name}"
        );
        assert_eq!(v.tsa_cert_der, &cert[..], "{name}");
        assert_eq!(c["version"], "1");
        assert_eq!(v.tst_info.ordering, c["ordering"] == "true", "{name}");
        assert_eq!(v.tst_info.tsa.is_some(), c["tsa_name"] == "true", "{name}");
        assert_eq!(
            v.nonce.map(|n| trimmed(&hex(n)).to_string()),
            (!c["nonce"].is_empty()).then(|| trimmed(&c["nonce"]).to_string()),
            "{name}"
        );
        let num = |field: &str| (!c[field].is_empty()).then(|| c[field].parse::<u64>().unwrap());
        match v.accuracy {
            None => assert_eq!(c["accuracy"], "false", "{name}"),
            Some(a) => {
                assert_eq!(a.seconds, num("accuracy_seconds"), "{name}");
                assert_eq!(a.millis.map(u64::from), num("accuracy_millis"), "{name}");
                assert_eq!(a.micros.map(u64::from), num("accuracy_micros"), "{name}");
            }
        }
        // The imprint is OpenSSL's, and is the hash of the data.
        assert_eq!(
            hash(v.imprint_algorithm, &data),
            hex_field(c, "imprint"),
            "{name}"
        );
        // genTime as a number agrees with its text.
        let g = v.gen_time;
        assert_eq!(&g.as_str()[..4], format!("{:04}", g.year), "{name}");
        assert!(g.unix_seconds() > 1_700_000_000, "{name}");

        // Over the imprint directly.
        let imprint = hash(v.imprint_algorithm, &data);
        tsp::verify_imprint(&token, v.imprint_algorithm, &imprint, &options).unwrap();
        let other_alg = if v.imprint_algorithm == DigestAlgorithm::Sha256 {
            DigestAlgorithm::Sha384
        } else {
            DigestAlgorithm::Sha256
        };
        assert_eq!(
            kind(tsp::verify_imprint(
                &token,
                other_alg,
                &hash(other_alg, &data),
                &options
            )),
            ErrorKind::InvalidParameter,
            "{name}: another imprint hash"
        );
        let mut wrong_imprint = imprint.clone();
        wrong_imprint[0] ^= 1;
        assert_eq!(
            kind(tsp::verify_imprint(
                &token,
                v.imprint_algorithm,
                &wrong_imprint,
                &options
            )),
            ErrorKind::AuthenticationFailed
        );
        // A caller that requires another imprint hash.
        let require_other = VerifyOptions {
            imprint_algorithm: Some(other_alg),
            ..options
        };
        assert_eq!(
            kind(tsp::verify(&token, &data, &require_other)),
            ErrorKind::InvalidParameter
        );
        let require_same = VerifyOptions {
            imprint_algorithm: Some(v.imprint_algorithm),
            ..options
        };
        tsp::verify(&token, &data, &require_same).unwrap();

        // Other data.
        let mut other = data.clone();
        other.push(b'!');
        assert_eq!(
            kind(tsp::verify(&token, &other, &options)),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );

        // The certificate passed in, even where the token carries it.
        let given = VerifyOptions {
            tsa_certificate: Some(&cert),
            imprint_algorithm: None,
        };
        tsp::verify(&token, &data, &given).unwrap();
        // A certificate that is not the one the token names.
        let stranger = all.iter().find(|o| o["name"] != c["name"]).unwrap();
        let stranger_cert = hex_field(stranger, "tsa_cert");
        let wrong = VerifyOptions {
            tsa_certificate: Some(&stranger_cert),
            imprint_algorithm: None,
        };
        assert_eq!(
            kind(tsp::verify(&token, &data, &wrong)),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );

        let parsed = TimeStampToken::parse(&token).unwrap();
        // A byte of the TSTInfo changed: the hashed message's first, which
        // still parses, so it is the message-digest attribute that refuses it.
        let mut t = token.clone();
        t[offset_of(&token, parsed.tst_info.hashed_message)] ^= 1;
        assert_eq!(
            kind(tsp::verify(&t, &data, &options)),
            ErrorKind::AuthenticationFailed,
            "{name}"
        );
        // A byte of the signature changed.
        for at in [
            0,
            parsed.signer.signature.len() / 2,
            parsed.signer.signature.len() - 1,
        ] {
            let mut t = token.clone();
            t[offset_of(&token, parsed.signer.signature) + at] ^= 0x10;
            assert_eq!(
                kind(tsp::verify(&t, &data, &options)),
                ErrorKind::AuthenticationFailed,
                "{name}"
            );
        }

        // Trailing bytes, truncation, and BER's indefinite length.
        let mut t = token.clone();
        t.push(0);
        assert_eq!(
            kind(tsp::verify(&t, &data, &options)),
            ErrorKind::MalformedEncoding
        );
        assert_eq!(
            kind(tsp::verify(&token[..token.len() - 1], &data, &options)),
            ErrorKind::MalformedEncoding
        );
        let header = 2 + usize::from(token[1] & 0x7f);
        let mut indefinite = vec![0x30, 0x80];
        indefinite.extend_from_slice(&token[header..]);
        indefinite.extend_from_slice(&[0, 0]);
        assert_eq!(
            kind(tsp::verify(&indefinite, &data, &options)),
            ErrorKind::MalformedEncoding
        );
        // The same length in a longer form than it needs.
        let mut long = vec![0x30, 0x80 | ((token[1] & 0x7f) + 1), 0];
        long.extend_from_slice(&token[2..]);
        assert_eq!(
            kind(tsp::verify(&long, &data, &options)),
            ErrorKind::MalformedEncoding
        );

        verified += 1;
    }
    let want = if cfg!(ic_approved_only) { 6 } else { 7 };
    assert_eq!(verified, want);
}

#[test]
fn a_token_without_its_certificate_needs_the_caller_to_pass_one() {
    if cases("token").is_empty() {
        return;
    }
    let c = case("rsa-pkcs1-sha256-no-cert");
    let token = hex_field(&c, "token");
    let data = hex_field(&c, "data");
    assert_eq!(
        TimeStampToken::parse(&token)
            .unwrap()
            .certificates()
            .count(),
        0
    );
    assert_eq!(
        kind(tsp::verify(&token, &data, &VerifyOptions::default())),
        ErrorKind::InvalidParameter
    );
}

#[test]
fn the_extended_key_usage_helper_holds_rfc_3161_section_2_3() {
    let all = cases("eku");
    if all.is_empty() {
        return;
    }
    assert_eq!(all.len(), 5);
    for c in &all {
        let cert = hex_field(c, "cert");
        let r = tsp::check_time_stamping_eku(&cert);
        if c["time_stamping_only"] == "true" {
            r.unwrap_or_else(|e| panic!("{}: {e:?}", c["name"]));
        } else {
            assert_eq!(kind(r), ErrorKind::AuthenticationFailed, "{}", c["name"]);
        }
    }
    // Every TSA certificate OpenSSL signed with passes it.
    for c in cases("token") {
        tsp::check_time_stamping_eku(&hex_field(&c, "tsa_cert")).unwrap();
    }
}

#[test]
fn a_c2pa_sigtst2_timestamp_verifies_over_the_countersignature() {
    let Some(c) = cases("c2pa").into_iter().next() else {
        return;
    };
    let message = hex_field(&c, "cose");
    let sign1 = cose::Sign1::parse(&message).unwrap();
    // The script's ToBeSigned, built from C2PA 2.2 independently.
    assert_eq!(
        cose::c2pa_timestamp_to_be_signed(&sign1),
        hex_field(&c, "to_be_signed")
    );
    let tokens = cose::sig_tst2_tokens(&sign1).unwrap();
    assert_eq!(tokens, [&hex_field(&c, "token")[..]]);

    // The message itself still verifies: sigTst2 is unprotected.
    let key_der = hex_field(&c, "cose_spki");
    let key = ironcrypto::sig::PublicKey::from_spki(&key_der).unwrap();
    let payload = hex_field(&c, "cose_payload");
    let detached = c["cose_detached"] == "true";
    let aad = hex_field(&c, "cose_external_aad");
    let v = cose::verify1(&message, detached.then_some(&payload[..]), &aad, &key).unwrap();

    let stamps = cose::verify_sig_tst2(v.message(), &VerifyOptions::default()).unwrap();
    assert_eq!(stamps.len(), 1);
    assert_eq!(stamps[0].gen_time.as_str(), c["gen_time"]);
    assert_eq!(stamps[0].tsa_cert_der, &hex_field(&c, "tsa_cert")[..]);

    // A token over the signature bytes alone, or the payload, is not one
    // over the countersignature structure: hold the structure to its rule
    // by changing each element in turn.
    let tbs = cose::c2pa_timestamp_to_be_signed(&sign1);
    let token = tokens[0];
    tsp::verify(token, &tbs, &VerifyOptions::default()).unwrap();
    for wrong in [
        sign1.signature().to_vec(),
        sign1.signature_encoded().to_vec(),
        cose::sig_structure(sign1.protected_bytes(), b"", sign1.signature_encoded()),
    ] {
        assert_eq!(
            kind(tsp::verify(token, &wrong, &VerifyOptions::default())),
            ErrorKind::AuthenticationFailed
        );
    }
}

#[test]
fn a_tampered_sigtst2_container_is_refused() {
    let Some(c) = cases("c2pa").into_iter().next() else {
        return;
    };
    let message = hex_field(&c, "cose");
    // "tstTokens" renamed: the container no longer has its array.
    let at = message.windows(9).position(|w| w == b"tstTokens").unwrap();
    let mut m = message.clone();
    m[at] = b'x';
    let sign1 = cose::Sign1::parse(&m).unwrap();
    assert_eq!(
        kind(cose::sig_tst2_tokens(&sign1)),
        ErrorKind::MalformedEncoding
    );
    // A byte of the token inside it changed: it no longer verifies.
    let token = hex_field(&c, "token");
    let at = message
        .windows(token.len())
        .position(|w| w == token)
        .unwrap();
    let mut m = message.clone();
    m[at + token.len() - 1] ^= 1;
    let sign1 = cose::Sign1::parse(&m).unwrap();
    assert!(cose::verify_sig_tst2(&sign1, &VerifyOptions::default()).is_err());
}

// ---------------------------------------------------------------------------
// Rebuilt and re-signed: each rule on its own.
// ---------------------------------------------------------------------------

/// DER: a tag, a minimal length, the content.
#[cfg(not(ic_approved_only))]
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

#[cfg(not(ic_approved_only))]
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

#[cfg(not(ic_approved_only))]
fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &cat(parts))
}

#[cfg(not(ic_approved_only))]
fn oid(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

/// The elements of a DER `SEQUENCE`, each whole.
#[cfg(not(ic_approved_only))]
fn elements(der: &[u8]) -> Vec<Vec<u8>> {
    let mut outer = Reader::new(der);
    let mut r = outer.sequence().unwrap();
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.any().unwrap().2.to_vec());
    }
    out
}

#[cfg(not(ic_approved_only))]
const ID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];

/// The Ed25519 token's pieces, and a way to put them back together.
#[cfg(not(ic_approved_only))]
struct Rebuild {
    signer: ironcrypto::sig::SoftwareSigner,
    data: Vec<u8>,
    tst_info: Vec<u8>,
    cert: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
}

#[cfg(not(ic_approved_only))]
impl Rebuild {
    fn new() -> Option<Self> {
        if cases("token").is_empty() {
            return None;
        }
        let c = case("ed25519");
        let seed = hex_field(&c, "tsa_seed");
        let mut pkcs8 = [0u8; 64];
        let n = ironcrypto::pkix::PrivateKeyInfo::Ed25519(&seed)
            .to_der(&mut pkcs8)
            .unwrap();
        let signer = ironcrypto::sig::SoftwareSigner::from_pkcs8(&pkcs8[..n]).unwrap();
        let token = hex_field(&c, "token");
        let cert = hex_field(&c, "tsa_cert");
        let parsed = Certificate::parse(&cert).unwrap();
        let (issuer, serial) = (parsed.issuer.to_vec(), parsed.serial.to_vec());
        let tst_info = TimeStampToken::parse(&token).unwrap().tst_info_der.to_vec();
        let r = Self {
            signer,
            data: hex_field(&c, "data"),
            tst_info,
            cert,
            issuer,
            serial,
        };
        // The certificate is the seed's key's.
        let spki = Certificate::parse(&r.cert).unwrap().spki;
        assert_eq!(spki, ic_core::sig::Signer::public_key(&r.signer));
        Some(r)
    }

    fn content_type(&self, value: &[u8]) -> Vec<u8> {
        seq(&[
            &oid(ironcrypto::pkix::oid::CONTENT_TYPE),
            &tlv(0x31, &oid(value)),
        ])
    }

    fn message_digest(&self, content: &[u8]) -> Vec<u8> {
        let d = hash(DigestAlgorithm::Sha512, content);
        seq(&[
            &oid(ironcrypto::pkix::oid::MESSAGE_DIGEST),
            &tlv(0x31, &tlv(0x04, &d)),
        ])
    }

    /// `SigningCertificateV2` with one `ESSCertIDv2`: SHA-256 by default,
    /// with issuer and serial number.
    fn ess_v2(&self, hash_alg: &[u8], cert_hash: &[u8], serial: &[u8]) -> Vec<u8> {
        let issuer_serial = seq(&[&seq(&[&tlv(0xa4, &self.issuer)]), &tlv(0x02, serial)]);
        let id = seq(&[hash_alg, &tlv(0x04, cert_hash), &issuer_serial]);
        let value = seq(&[&seq(&[&id])]);
        seq(&[
            &oid(ironcrypto::pkix::oid::SIGNING_CERTIFICATE_V2),
            &tlv(0x31, &value),
        ])
    }

    fn good_ess_v2(&self) -> Vec<u8> {
        self.ess_v2(
            &[],
            &hash(DigestAlgorithm::Sha256, &self.cert),
            &self.serial,
        )
    }

    fn good_attributes(&self) -> Vec<Vec<u8>> {
        vec![
            self.content_type(ironcrypto::pkix::oid::CT_TST_INFO),
            self.message_digest(&self.tst_info),
            self.good_ess_v2(),
        ]
    }

    /// A SignerInfo over `attrs`, sorted into DER order unless `unsorted`.
    fn signer_info(
        &self,
        mut attrs: Vec<Vec<u8>>,
        sorted: bool,
        version: u8,
        sid_serial: &[u8],
    ) -> Vec<u8> {
        if sorted {
            attrs.sort();
        }
        let content = attrs.concat();
        let mut sig = [0u8; 64];
        let mut rng = ironcrypto::drbg::Rng::from_entropy(&[7u8; 48], b"tsp test").unwrap();
        let n = ic_core::sig::Signer::sign(
            &self.signer,
            ic_core::sig::SignatureAlgorithm::Ed25519,
            &tlv(0x31, &content),
            &mut rng,
            &mut sig,
        )
        .unwrap();
        let sid = seq(&[&self.issuer, &tlv(0x02, sid_serial)]);
        seq(&[
            &tlv(0x02, &[version]),
            &sid,
            &seq(&[&oid(ironcrypto::pkix::oid::SHA512)]),
            &tlv(0xa0, &content),
            &seq(&[&oid(ironcrypto::pkix::oid::ED25519)]),
            &tlv(0x04, &sig[..n]),
        ])
    }

    fn token(
        &self,
        tst_info: &[u8],
        signer_infos: &[&[u8]],
        sd_version: u8,
        content_type: &[u8],
    ) -> Vec<u8> {
        let eci = seq(&[&oid(content_type), &tlv(0xa0, &tlv(0x04, tst_info))]);
        let sd = seq(&[
            &tlv(0x02, &[sd_version]),
            &tlv(0x31, &seq(&[&oid(ironcrypto::pkix::oid::SHA512)])),
            &eci,
            &tlv(0xa0, &self.cert),
            &tlv(0x31, &cat(signer_infos)),
        ]);
        seq(&[&oid(ironcrypto::pkix::oid::SIGNED_DATA), &tlv(0xa0, &sd)])
    }

    /// A token over `tst_info` with these signed attributes.
    fn with(&self, tst_info: &[u8], attrs: Vec<Vec<u8>>) -> Vec<u8> {
        let si = self.signer_info(attrs, true, 1, &self.serial);
        self.token(tst_info, &[&si], 3, ironcrypto::pkix::oid::CT_TST_INFO)
    }

    /// A token over a changed TSTInfo, with a message digest that matches it.
    fn with_tst_info(&self, tst_info: &[u8]) -> Vec<u8> {
        let attrs = vec![
            self.content_type(ironcrypto::pkix::oid::CT_TST_INFO),
            self.message_digest(tst_info),
            self.good_ess_v2(),
        ];
        self.with(tst_info, attrs)
    }

    fn verify(&self, token: &[u8]) -> ic_core::Result<()> {
        tsp::verify(token, &self.data, &VerifyOptions::default()).map(|_| ())
    }
}

#[cfg(not(ic_approved_only))]
#[test]
fn a_rebuilt_token_verifies_so_the_rebuilding_is_sound() {
    let Some(r) = Rebuild::new() else { return };
    r.verify(&r.with(&r.tst_info, r.good_attributes())).unwrap();
    // And with the signing time OpenSSL added, and RFC 2634's ESSCertID
    // beside the v2 one: RFC 5816 allows both, and only the v2 is checked.
    let mut attrs = r.good_attributes();
    attrs.push(seq(&[
        &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05]),
        &tlv(0x31, &tlv(0x17, b"261208000000Z")),
    ]));
    attrs.push(seq(&[
        &oid(ironcrypto::pkix::oid::SIGNING_CERTIFICATE),
        &tlv(0x31, &seq(&[&seq(&[&seq(&[&tlv(0x04, &[0u8; 20])])])])),
    ]));
    r.verify(&r.with(&r.tst_info, attrs)).unwrap();
}

#[cfg(not(ic_approved_only))]
#[test]
fn content_type_and_message_digest_must_be_present_and_right() {
    let Some(r) = Rebuild::new() else { return };
    let good = r.good_attributes();
    // Missing.
    for drop in [0, 1] {
        let mut attrs = good.clone();
        attrs.remove(drop);
        assert_eq!(
            kind(r.verify(&r.with(&r.tst_info, attrs))),
            ErrorKind::MalformedEncoding,
            "{drop}"
        );
    }
    // Wrong: content-type id-data, and a digest of something else.
    let mut attrs = good.clone();
    attrs[0] = r.content_type(ID_DATA);
    assert_eq!(
        kind(r.verify(&r.with(&r.tst_info, attrs))),
        ErrorKind::AuthenticationFailed
    );
    let mut attrs = good.clone();
    attrs[1] = r.message_digest(b"something else");
    assert_eq!(
        kind(r.verify(&r.with(&r.tst_info, attrs))),
        ErrorKind::AuthenticationFailed
    );
    // Twice, and with two values.
    let mut attrs = good.clone();
    attrs.push(r.content_type(ironcrypto::pkix::oid::CT_TST_INFO));
    assert_eq!(
        kind(r.verify(&r.with(&r.tst_info, attrs))),
        ErrorKind::MalformedEncoding
    );
    let mut attrs = good.clone();
    let d = hash(DigestAlgorithm::Sha512, &r.tst_info);
    let two = cat(&[&tlv(0x04, &d), &tlv(0x04, &d)]);
    attrs[1] = seq(&[
        &oid(ironcrypto::pkix::oid::MESSAGE_DIGEST),
        &tlv(0x31, &two),
    ]);
    assert_eq!(
        kind(r.verify(&r.with(&r.tst_info, attrs))),
        ErrorKind::MalformedEncoding
    );
    // Out of DER order.
    let mut attrs = good.clone();
    attrs.sort();
    attrs.reverse();
    let si = r.signer_info(attrs, false, 1, &r.serial);
    let t = r.token(&r.tst_info, &[&si], 3, ironcrypto::pkix::oid::CT_TST_INFO);
    assert_eq!(kind(r.verify(&t)), ErrorKind::MalformedEncoding);
}

#[cfg(not(ic_approved_only))]
#[test]
fn the_certificate_identifier_must_match() {
    let Some(r) = Rebuild::new() else { return };
    let good = r.good_attributes();
    let with_ess = |ess: Vec<u8>| {
        let mut attrs = good.clone();
        attrs[2] = ess;
        r.verify(&r.with(&r.tst_info, attrs))
    };
    // Neither ESSCertID nor ESSCertIDv2.
    let mut attrs = good.clone();
    attrs.remove(2);
    assert_eq!(
        kind(r.verify(&r.with(&r.tst_info, attrs))),
        ErrorKind::MalformedEncoding
    );
    // The hash of another certificate.
    let mut h = hash(DigestAlgorithm::Sha256, &r.cert);
    h[31] ^= 1;
    assert_eq!(
        kind(with_ess(r.ess_v2(&[], &h, &r.serial))),
        ErrorKind::AuthenticationFailed
    );
    // The right hash, another serial number.
    let mut serial = r.serial.clone();
    *serial.last_mut().unwrap() ^= 1;
    let h = hash(DigestAlgorithm::Sha256, &r.cert);
    assert_eq!(
        kind(with_ess(r.ess_v2(&[], &h, &serial))),
        ErrorKind::AuthenticationFailed
    );
    // SHA-384, named.
    let alg = seq(&[&oid(ironcrypto::pkix::oid::SHA384)]);
    with_ess(r.ess_v2(&alg, &hash(DigestAlgorithm::Sha384, &r.cert), &r.serial)).unwrap();
    // SHA-256 named although it is the default: not DER.
    let alg = seq(&[&oid(ironcrypto::pkix::oid::SHA256)]);
    assert_eq!(
        kind(with_ess(r.ess_v2(&alg, &h, &r.serial))),
        ErrorKind::MalformedEncoding
    );
    // RFC 2634's ESSCertID alone.
    let v1 = seq(&[
        &oid(ironcrypto::pkix::oid::SIGNING_CERTIFICATE),
        &tlv(0x31, &seq(&[&seq(&[&seq(&[&tlv(0x04, &[0u8; 20])])])])),
    ]);
    assert_eq!(kind(with_ess(v1)), ErrorKind::Unsupported);
}

#[cfg(not(ic_approved_only))]
#[test]
fn the_signer_identifier_must_name_the_certificate() {
    let Some(r) = Rebuild::new() else { return };
    let mut serial = r.serial.clone();
    *serial.last_mut().unwrap() ^= 1;
    let si = r.signer_info(r.good_attributes(), true, 1, &serial);
    let t = r.token(&r.tst_info, &[&si], 3, ironcrypto::pkix::oid::CT_TST_INFO);
    // The carried certificate is not the one named, so there is none.
    assert_eq!(kind(r.verify(&t)), ErrorKind::InvalidParameter);
    // Passed in, it is refused as not the one named.
    let given = VerifyOptions {
        tsa_certificate: Some(&r.cert),
        imprint_algorithm: None,
    };
    assert_eq!(
        kind(tsp::verify(&t, &r.data, &given)),
        ErrorKind::AuthenticationFailed
    );
}

#[cfg(not(ic_approved_only))]
#[test]
fn versions_and_structure_are_held_to_rfc_3161_and_rfc_5652() {
    let Some(r) = Rebuild::new() else { return };
    let si = r.signer_info(r.good_attributes(), true, 1, &r.serial);
    // SignedData version 1, and SignerInfo version 3 with issuerAndSerial.
    let t = r.token(&r.tst_info, &[&si], 1, ironcrypto::pkix::oid::CT_TST_INFO);
    assert_eq!(kind(r.verify(&t)), ErrorKind::Unsupported);
    let si3 = r.signer_info(r.good_attributes(), true, 3, &r.serial);
    let t = r.token(&r.tst_info, &[&si3], 3, ironcrypto::pkix::oid::CT_TST_INFO);
    assert_eq!(kind(r.verify(&t)), ErrorKind::Unsupported);
    // Two signatures.
    let t = r.token(
        &r.tst_info,
        &[&si, &si],
        3,
        ironcrypto::pkix::oid::CT_TST_INFO,
    );
    assert_eq!(kind(r.verify(&t)), ErrorKind::MalformedEncoding);
    // Content that is not a TSTInfo.
    let t = r.token(&r.tst_info, &[&si], 3, ID_DATA);
    assert_eq!(kind(r.verify(&t)), ErrorKind::MalformedEncoding);

    // TSTInfo version 2, correctly signed.
    let mut e = elements(&r.tst_info);
    e[0] = tlv(0x02, &[2]);
    let t = r.with_tst_info(&seq(&e.iter().map(|x| &x[..]).collect::<Vec<_>>()));
    assert_eq!(kind(r.verify(&t)), ErrorKind::Unsupported);

    let tst = |e: &[Vec<u8>]| seq(&e.iter().map(|x| &x[..]).collect::<Vec<_>>());
    // A changed TSTInfo, re-signed, verifies: the checks below fail for
    // their own reasons. Here the imprint under SHA-384.
    let mut e = elements(&r.tst_info);
    let imprint = seq(&[
        &seq(&[&oid(ironcrypto::pkix::oid::SHA384)]),
        &tlv(0x04, &hash(DigestAlgorithm::Sha384, &r.data)),
    ]);
    e[2] = imprint;
    let t = r.with_tst_info(&tst(&e));
    r.verify(&t).unwrap();
    let want256 = VerifyOptions {
        tsa_certificate: None,
        imprint_algorithm: Some(DigestAlgorithm::Sha256),
    };
    assert_eq!(
        kind(tsp::verify(&t, &r.data, &want256)),
        ErrorKind::InvalidParameter
    );
    // An imprint named SHA-512 that is 32 bytes long.
    let mut e = elements(&r.tst_info);
    e[2] = seq(&[
        &seq(&[&oid(ironcrypto::pkix::oid::SHA512)]),
        &tlv(0x04, &hash(DigestAlgorithm::Sha256, &r.data)),
    ]);
    assert_eq!(
        kind(r.verify(&r.with_tst_info(&tst(&e)))),
        ErrorKind::MalformedEncoding
    );
    // An imprint under SHA-1.
    let mut e = elements(&r.tst_info);
    e[2] = seq(&[
        &seq(&[&oid(ironcrypto::pkix::oid::SHA1)]),
        &tlv(0x04, &[0u8; 20]),
    ]);
    assert_eq!(
        kind(r.verify(&r.with_tst_info(&tst(&e)))),
        ErrorKind::Unsupported
    );

    // genTime: a fraction with a trailing zero, no seconds, no Z.
    for bad in [
        &b"20261208155820.50Z"[..],
        b"202612081558Z",
        b"20261208155820",
        b"20261308155820Z",
    ] {
        let mut e = elements(&r.tst_info);
        e[4] = tlv(0x18, bad);
        assert_eq!(
            kind(r.verify(&r.with_tst_info(&tst(&e)))),
            ErrorKind::MalformedEncoding,
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    // A fraction RFC 3161 allows.
    let mut e = elements(&r.tst_info);
    e[4] = tlv(0x18, b"20240229235959.000001Z");
    let t = r.with_tst_info(&tst(&e));
    let v = tsp::verify(&t, &r.data, &VerifyOptions::default()).unwrap();
    assert_eq!(v.gen_time.fraction, "000001");
    assert_eq!(v.gen_time.unix_seconds(), 1_709_251_199);

    // ordering written as its default, FALSE.
    let mut e = elements(&r.tst_info);
    e.insert(5, tlv(0x01, &[0x00]));
    assert_eq!(
        kind(r.verify(&r.with_tst_info(&tst(&e)))),
        ErrorKind::MalformedEncoding
    );
    // A critical extension in the TSTInfo.
    let mut e = elements(&r.tst_info);
    let ext = seq(&[&oid(&[0x2a, 0x03]), &tlv(0x01, &[0xff]), &tlv(0x04, b"x")]);
    e.push(tlv(0xa1, &ext));
    assert_eq!(
        kind(r.verify(&r.with_tst_info(&tst(&e)))),
        ErrorKind::Unsupported
    );
    // The same extension, not critical, is carried.
    let mut e = elements(&r.tst_info);
    let ext = seq(&[&oid(&[0x2a, 0x03]), &tlv(0x04, b"x")]);
    e.push(tlv(0xa1, &ext));
    r.verify(&r.with_tst_info(&tst(&e))).unwrap();
}
