use super::*;
use crate::SoftwareSigner;
use ic_core::sig::Custody;
use ic_core::ErrorKind;
use ic_pkix::{
    cert::{write_ml_dsa_public_key, SignatureAlgorithm as CertAlgorithm},
    KeyAlgorithm, MlDsaParameterSet, MlDsaPrivateKey, PrivateKeyInfo, PublicKeyInfo,
};
use std::sync::OnceLock;
use std::{format, vec, vec::Vec};

fn kind<T: core::fmt::Debug>(r: Result<T>) -> ErrorKind {
    r.expect_err("must be refused").kind()
}

fn rng() -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[0xc0; 48], b"ic-sig cose").unwrap()
}

fn ec_signer(algorithm: KeyAlgorithm, len: usize, last: u8) -> SoftwareSigner {
    let mut private = vec![0u8; len];
    private[1] = 0x42;
    private[len - 1] = last;
    let mut buf = [0u8; 300];
    let n = PrivateKeyInfo::Ec {
        algorithm,
        private_key: &private,
        public_key: None,
    }
    .to_der(&mut buf)
    .unwrap();
    SoftwareSigner::from_pkcs8(&buf[..n]).unwrap()
}

#[cfg(not(ic_approved_only))]
fn ed25519_signer(seed: &[u8; 32]) -> SoftwareSigner {
    let mut buf = [0u8; 64];
    let n = PrivateKeyInfo::Ed25519(seed).to_der(&mut buf).unwrap();
    SoftwareSigner::from_pkcs8(&buf[..n]).unwrap()
}

fn ml_dsa_signer(set: MlDsaParameterSet, seed: &[u8; 32]) -> SoftwareSigner {
    let mut buf = [0u8; 64];
    let n = MlDsaPrivateKey::Seed { set, seed }
        .to_der(&mut buf)
        .unwrap();
    SoftwareSigner::from_pkcs8(&buf[..n]).unwrap()
}

struct ZeroRng;
impl RandomSource for ZeroRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0);
        Ok(())
    }
}

/// A 2048-bit RSA key signing PSS, generated once for every test here.
struct RsaSigner {
    key: ic_rsa::RsaPrivateKey,
    spki: Vec<u8>,
}

impl Signer for RsaSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &[
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPssSha512,
        ]
    }
    fn public_key(&self) -> &[u8] {
        &self.spki
    }
    fn custody(&self) -> Custody {
        Custody::Software
    }
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        let n = self.key.size();
        let out = &mut out[..n];
        match algorithm {
            SignatureAlgorithm::RsaPssSha256 => {
                ic_rsa::PssSha256::sign(&self.key, message, rng, out)
            }
            SignatureAlgorithm::RsaPssSha384 => {
                ic_rsa::PssSha384::sign(&self.key, message, rng, out)
            }
            SignatureAlgorithm::RsaPssSha512 => {
                ic_rsa::PssSha512::sign(&self.key, message, rng, out)
            }
            _ => Err(err!(InvalidParameter, "not pss")),
        }?;
        Ok(n)
    }
}

fn rsa_signer() -> &'static RsaSigner {
    static KEY: OnceLock<RsaSigner> = OnceLock::new();
    KEY.get_or_init(|| {
        let key = ic_rsa::generate(2048, &mut rng()).unwrap();
        let public = key.public_key();
        let mut modulus = vec![0u8; public.size()];
        public.modulus_bytes(&mut modulus).unwrap();
        let mut buf = vec![0u8; 600];
        let n = PublicKeyInfo::Rsa {
            modulus: &modulus,
            exponent: public.exponent(),
        }
        .to_der(&mut buf)
        .unwrap();
        buf.truncate(n);
        RsaSigner { key, spki: buf }
    })
}

/// Every algorithm, with a signer for it.
fn signers() -> Vec<(Algorithm, &'static dyn Signer)> {
    static EC: OnceLock<[SoftwareSigner; 3]> = OnceLock::new();
    let ec = EC.get_or_init(|| {
        [
            ec_signer(KeyAlgorithm::EcP256, 32, 1),
            ec_signer(KeyAlgorithm::EcP384, 48, 2),
            ec_signer(KeyAlgorithm::EcP521, 66, 3),
        ]
    });
    let rsa: &'static dyn Signer = rsa_signer();
    #[allow(unused_mut)]
    let mut all: Vec<(Algorithm, &'static dyn Signer)> = vec![
        (Algorithm::Es256, &ec[0]),
        (Algorithm::Es384, &ec[1]),
        (Algorithm::Es512, &ec[2]),
        (Algorithm::Ps256, rsa),
        (Algorithm::Ps384, rsa),
        (Algorithm::Ps512, rsa),
    ];
    #[cfg(not(ic_approved_only))]
    {
        static ED: OnceLock<SoftwareSigner> = OnceLock::new();
        let ed: &'static dyn Signer = ED.get_or_init(|| ed25519_signer(&[9u8; 32]));
        all.push((Algorithm::EdDsa, ed));
        all.push((Algorithm::Ed25519, ed));
    }
    static ML_DSA: OnceLock<[SoftwareSigner; 3]> = OnceLock::new();
    let ml_dsa = ML_DSA.get_or_init(|| {
        [
            ml_dsa_signer(MlDsaParameterSet::MlDsa44, &[0x44u8; 32]),
            ml_dsa_signer(MlDsaParameterSet::MlDsa65, &[0x65u8; 32]),
            ml_dsa_signer(MlDsaParameterSet::MlDsa87, &[0x87u8; 32]),
        ]
    });
    all.push((Algorithm::MlDsa44, &ml_dsa[0]));
    all.push((Algorithm::MlDsa65, &ml_dsa[1]));
    all.push((Algorithm::MlDsa87, &ml_dsa[2]));
    all
}

fn key_of(signer: &dyn Signer) -> PublicKey<'_> {
    PublicKey::from_spki(signer.public_key()).unwrap()
}

// ---------------------------------------------------------------------------
// RFC 9052 appendix C.2.1
// ---------------------------------------------------------------------------

/// RFC 9052 appendix C.2.1, "Single ECDSA Signature", as printed at
/// https://www.rfc-editor.org/rfc/rfc9052.txt: 98 bytes, ES256, `kid` '11'
/// unprotected, payload 'This is the content.'. The key is appendix C.7.1's
/// kid '11'. The signature verifies only over the `Sig_structure` this
/// module builds, so it checks that too.
#[test]
fn rfc_9052_c_2_1_verifies() {
    let mut message = [0u8; 98];
    ic_core::codec::hex_decode(RFC9052_C21, &mut message).unwrap();
    let mut point = [0u8; 65];
    ic_core::codec::hex_decode(RFC9052_KEY_11, &mut point).unwrap();
    let key = PublicKey::EcP256(&point);

    let parsed = Sign1::parse(&message).unwrap();
    assert!(parsed.tagged());
    assert_eq!(parsed.alg(), Algorithm::Es256);
    assert_eq!(parsed.protected_bytes(), [0xa1, 0x01, 0x26]);
    assert_eq!(parsed.kid(), Some(&b"11"[..]));
    assert_eq!(
        parsed.unprotected().get(Label::Int(KID)),
        Some(&[0x42, b'1', b'1'][..])
    );
    assert_eq!(parsed.payload(), Some(&b"This is the content."[..]));
    assert!(parsed.x5chain().is_empty());

    let v = verify1(&message, None, b"", &key).unwrap();
    assert_eq!(v.alg(), Algorithm::Es256);
    assert_eq!(v.payload(), Some(&b"This is the content."[..]));
    assert_eq!(v.protected().len(), 1);

    // Its external data is empty; anything else changes what was signed.
    assert_eq!(
        kind(verify1(&message, None, b"x", &key)),
        ErrorKind::AuthenticationFailed
    );
    // The same bytes untagged are the same message.
    verify1(&message[1..], None, b"", &key).unwrap();

    self_test().unwrap();
}

/// The `Sig_structure` against RFC 9052 section 4.4 written out by hand for
/// appendix C.2.1's message: `["Signature1", h'a10126', h'', payload]`.
#[test]
fn the_sig_structure_is_section_4_4s() {
    let mut want = vec![0x84, 0x6a];
    want.extend_from_slice(b"Signature1");
    want.extend_from_slice(&[0x43, 0xa1, 0x01, 0x26, 0x40, 0x54]);
    want.extend_from_slice(b"This is the content.");
    assert_eq!(
        sig_structure(&[0xa1, 0x01, 0x26], b"", b"This is the content."),
        want
    );
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

#[test]
fn every_algorithm_signs_what_it_verifies() {
    let leaf: &[u8] = b"leaf certificate";
    let ca: &[u8] = b"ca certificate";
    let chains: [&[&[u8]]; 3] = [&[], &[leaf], &[leaf, ca]];
    let mut r = rng();
    for (alg, signer) in signers() {
        let key = key_of(signer);
        for (i, chain) in chains.iter().enumerate() {
            let aad: &[u8] = if i == 1 { b"" } else { b"external" };
            for detached in [false, true] {
                let signed = if detached {
                    sign1_detached(b"payload", signer, alg, chain, aad, &mut r)
                } else {
                    sign1(b"payload", signer, alg, chain, aad, &mut r)
                }
                .unwrap();
                let carried = if detached {
                    None
                } else {
                    Some(&b"payload"[..])
                };
                let given = if detached {
                    Some(&b"payload"[..])
                } else {
                    None
                };
                let v = verify1(&signed, given, aad, &key)
                    .unwrap_or_else(|e| panic!("{}: {e:?}", alg.name()));
                assert_eq!(v.alg(), alg);
                assert_eq!(v.x5chain(), *chain);
                assert_eq!(v.x5chain_protected(), !chain.is_empty());
                assert_eq!(v.payload(), carried);
                assert!(v.message().tagged());

                // The protected header is alg, then x5chain where given.
                let p = Sign1::parse(&signed).unwrap();
                let mut want = Encoder::new();
                want.map(if chain.is_empty() { 1 } else { 2 })
                    .int(1)
                    .int(alg.value());
                let mut want = want.finish();
                match chain.len() {
                    0 => {}
                    1 => want.extend_from_slice(&[&[0x18, 0x21, 0x50][..], leaf].concat()),
                    _ => {
                        want.extend_from_slice(&[0x18, 0x21, 0x82, 0x50]);
                        want.extend_from_slice(leaf);
                        want.push(0x4e);
                        want.extend_from_slice(ca);
                    }
                }
                assert_eq!(p.protected_bytes(), want, "{}", alg.name());
                assert!(p.unprotected().is_empty());

                // ECDSA as r || s, two scalars wide: not DER.
                if let Some(n) = alg.ecdsa_scalar_len() {
                    assert_eq!(p.signature().len(), 2 * n, "{}", alg.name());
                }
                // ML-DSA as raw FIPS 204 bytes (RFC 9964).
                match alg {
                    Algorithm::MlDsa44 => {
                        assert_eq!(p.signature().len(), ic_mldsa::sign44::SIGNATURE_LEN);
                    }
                    Algorithm::MlDsa65 => {
                        assert_eq!(p.signature().len(), ic_mldsa::sign::SIGNATURE_LEN);
                    }
                    Algorithm::MlDsa87 => {
                        assert_eq!(p.signature().len(), ic_mldsa::sign87::SIGNATURE_LEN);
                    }
                    _ => {}
                }

                // A flipped signature bit, other external data, another
                // payload: each fails as a signature.
                let mut flipped = signed.clone();
                let last = flipped.len() - 1;
                flipped[last] ^= 0x01;
                assert_eq!(
                    kind(verify1(&flipped, given, aad, &key)),
                    ErrorKind::AuthenticationFailed,
                    "{}",
                    alg.name()
                );
                assert_eq!(
                    kind(verify1(&signed, given, b"other", &key)),
                    ErrorKind::AuthenticationFailed
                );
                if detached {
                    assert_eq!(
                        kind(verify1(&signed, Some(b"paylaod"), aad, &key)),
                        ErrorKind::AuthenticationFailed
                    );
                }
            }
        }
    }
}

/// Ed25519 is deterministic, so the message is fixed by its inputs: the
/// bytes here are the structure RFC 9052 and RFC 9053 give, assembled by
/// hand around the signature `ic_ec` makes over the hand-assembled
/// `Sig_structure`.
#[cfg(not(ic_approved_only))]
#[test]
fn ed25519_messages_are_deterministic_and_assembled_as_specified() {
    let seed = [9u8; 32];
    let signer = ed25519_signer(&seed);
    for alg in [Algorithm::EdDsa, Algorithm::Ed25519] {
        let signed = sign1(b"abc", &signer, alg, &[], b"", &mut rng()).unwrap();
        let protected = [
            0xa1,
            0x01,
            if alg == Algorithm::EdDsa { 0x27 } else { 0x32 },
        ];
        let mut tbs = vec![0x84, 0x6a];
        tbs.extend_from_slice(b"Signature1");
        tbs.extend_from_slice(&[0x43]);
        tbs.extend_from_slice(&protected);
        tbs.extend_from_slice(&[0x40, 0x43, b'a', b'b', b'c']);
        let mut signature = [0u8; 64];
        ic_ec::Ed25519::sign(&seed, &tbs, &mut signature).unwrap();
        let mut want = vec![0xd2, 0x84, 0x43];
        want.extend_from_slice(&protected);
        want.extend_from_slice(&[0xa0, 0x43, b'a', b'b', b'c', 0x58, 0x40]);
        want.extend_from_slice(&signature);
        assert_eq!(signed, want, "{}", alg.name());
    }
}

#[test]
fn the_builder_writes_extra_headers_in_order_and_reads_them_back() {
    // C2PA's timestamp header: {"tstTokens": [{"val": h'...'}]}.
    let mut tst = Encoder::new();
    tst.map(1)
        .text("tstTokens")
        .array(1)
        .map(1)
        .text("val")
        .bytes(b"token");
    let tst = tst.finish();
    let chain: &[&[u8]] = &[b"leaf"];
    let mut r = rng();
    for (alg, signer) in signers() {
        let key = key_of(signer);
        let signed = Sign1Builder::new(alg)
            .unprotected(Label::Text("sigTst2"), Value::Cbor(&tst))
            .unprotected(Label::Text("pad"), Value::Bytes(&[0; 4]))
            .protected(Label::Text("c2pa"), Value::Text("v"))
            .protected(Label::Int(-70000), Value::Int(-1))
            .protected(Label::Int(300), Value::Bytes(b"x"))
            .x5chain(chain)
            .kid(b"k")
            .external_aad(b"aad")
            .sign_detached(b"claim", signer, &mut r)
            .unwrap();
        let v = verify1(&signed, Some(b"claim"), b"aad", &key).unwrap();
        assert_eq!(v.alg(), alg);
        assert_eq!(v.kid(), Some(&b"k"[..]));
        assert_eq!(v.x5chain(), chain);
        assert_eq!(v.unprotected().get(Label::Text("sigTst2")), Some(&tst[..]));
        assert_eq!(
            v.unprotected().item(Label::Text("pad")),
            Some(Item::Bytes(&[0; 4]))
        );
        assert_eq!(
            v.protected()
                .item(Label::Int(-70000))
                .and_then(|i| i.as_i64()),
            Some(-1)
        );
        let labels: Vec<Label<'_>> = v.protected().iter().map(|(l, _)| *l).collect();
        // Bytewise order of the encoded labels: 1 (01), 4 (04), 33 (18 21),
        // 300 (19 01 2c), -70000 (3a 00 01 11 6f), "c2pa" (64 ...).
        assert_eq!(
            labels,
            [
                Label::Int(1),
                Label::Int(4),
                Label::Int(33),
                Label::Int(300),
                Label::Int(-70000),
                Label::Text("c2pa")
            ],
            "{}",
            alg.name()
        );
        let labels: Vec<Label<'_>> = v.unprotected().iter().map(|(l, _)| *l).collect();
        assert_eq!(
            labels,
            [Label::Text("pad"), Label::Text("sigTst2")],
            "{}",
            alg.name()
        );
    }
}

#[test]
fn the_builder_refuses_reserved_repeated_and_non_deterministic_headers() {
    let (alg, signer) = signers()[0];
    let sign = |b: Sign1Builder<'_>| b.sign(b"p", signer, &mut rng());
    for label in [ALG, CRIT, KID, X5CHAIN] {
        assert_eq!(
            kind(sign(
                Sign1Builder::new(alg).protected(Label::Int(label), Value::Int(0))
            )),
            ErrorKind::InvalidParameter
        );
        assert_eq!(
            kind(sign(
                Sign1Builder::new(alg).unprotected(Label::Int(label), Value::Int(0))
            )),
            ErrorKind::InvalidParameter
        );
    }
    // The same label twice, in one bucket or across both.
    assert_eq!(
        kind(sign(
            Sign1Builder::new(alg)
                .protected(Label::Text("a"), Value::Int(0))
                .protected(Label::Text("a"), Value::Int(1))
        )),
        ErrorKind::InvalidParameter
    );
    assert_eq!(
        kind(sign(
            Sign1Builder::new(alg)
                .protected(Label::Int(7), Value::Int(0))
                .unprotected(Label::Int(7), Value::Int(0))
        )),
        ErrorKind::InvalidParameter
    );
    // A value that is not one deterministic item.
    for bad in [
        &[0x18, 0x01][..],
        &[0xa2, 0x02, 0x00, 0x01, 0x00],
        &[0x01, 0x02],
        &[],
    ] {
        assert_eq!(
            kind(sign(
                Sign1Builder::new(alg).unprotected(Label::Int(9), Value::Cbor(bad))
            )),
            ErrorKind::MalformedEncoding
        );
    }
}

// ---------------------------------------------------------------------------
// Keys and algorithms
// ---------------------------------------------------------------------------

#[test]
fn an_algorithm_the_key_is_not_for_is_refused() {
    let all = signers();
    let mut r = rng();
    for (alg, signer) in &all {
        let signed = sign1(b"p", *signer, *alg, &[], b"", &mut r).unwrap();
        for (other, other_signer) in &all {
            let key = key_of(*other_signer);
            if key.supports(alg.signature_algorithm()) {
                continue;
            }
            assert_eq!(
                kind(verify1(&signed, None, b"", &key)),
                ErrorKind::InvalidParameter,
                "{} under a key for {}",
                alg.name(),
                other.name()
            );
            // Nor will a signer sign under an algorithm that is not its own.
            assert_eq!(
                kind(sign1(b"p", *other_signer, *alg, &[], b"", &mut r)),
                ErrorKind::InvalidParameter
            );
        }
    }
    // An Ed448 key under EdDSA, which here means Ed25519 only.
    let ed448 = PublicKey::Ed448(&[0u8; 57]);
    let (_, es256) = all[0];
    let signed = sign1(b"p", es256, Algorithm::Es256, &[], b"", &mut r).unwrap();
    let mut eddsa = signed.clone();
    // a1 01 26 -> a1 01 27: the same message claiming EdDSA.
    eddsa[5] = 0x27;
    assert_eq!(
        kind(verify1(&eddsa, None, b"", &ed448)),
        ErrorKind::InvalidParameter
    );
    // RSA under 2048 bits: RFC 8230 section 2.
    let mut small = vec![0u8; 128];
    small[0] = 0x80;
    let rsa1024 = PublicKey::Rsa {
        modulus: &small,
        exponent: 65537,
    };
    let mut ps = signed.clone();
    ps[5] = 0x38;
    ps.insert(6, 0x24); // -37
    ps[2] = 0x44; // protected bstr is a byte longer
    assert_eq!(Sign1::parse(&ps).unwrap().alg(), Algorithm::Ps256);
    assert_eq!(
        kind(verify1(&ps, None, b"", &rsa1024)),
        ErrorKind::InvalidParameter
    );
}

#[test]
fn an_unknown_algorithm_is_unsupported() {
    // {1: -9} (ESP256): a registered value this module does not implement.
    let msg = raw_message(&[0xa1, 0x01, 0x28], &[0xa0], Some(b"p"), &[0; 64]);
    assert_eq!(kind(Sign1::parse(&msg)), ErrorKind::Unsupported);
    // {1: "ES256"}: alg as text is not one of these either, and is refused.
    let mut p = Encoder::new();
    p.map(1).int(1).text("ES256");
    let msg = raw_message(&p.finish(), &[0xa0], Some(b"p"), &[0; 64]);
    assert_eq!(kind(Sign1::parse(&msg)), ErrorKind::MalformedEncoding);
}

// ---------------------------------------------------------------------------
// Structure
// ---------------------------------------------------------------------------

/// A tagged COSE_Sign1 from parts, signed or not.
fn raw_message(
    protected: &[u8],
    unprotected: &[u8],
    payload: Option<&[u8]>,
    sig: &[u8],
) -> Vec<u8> {
    let mut e = Encoder::new();
    e.tag(TAG).array(4).bytes(protected);
    let mut out = e.finish();
    out.extend_from_slice(unprotected);
    let mut e = Encoder::new();
    match payload {
        Some(p) => e.bytes(p),
        None => e.null(),
    };
    e.bytes(sig);
    out.extend_from_slice(&e.finish());
    out
}

/// [`raw_message`], validly signed by the ES256 test key: what it refuses,
/// it refuses for its headers and not its signature.
fn signed_raw(
    protected: &[u8],
    unprotected: &[u8],
    payload: &[u8],
) -> (Vec<u8>, PublicKey<'static>) {
    let (_, signer) = signers()[0];
    let tbs = sig_structure(protected, b"", payload);
    let mut der = [0u8; 72];
    let n = signer
        .sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            &tbs,
            &mut rng(),
            &mut der,
        )
        .unwrap();
    let mut sig = [0u8; 64];
    ic_pkix::ecdsa_signature::from_der(&der[..n], &mut sig).unwrap();
    (
        raw_message(protected, unprotected, Some(payload), &sig),
        key_of(signer),
    )
}

/// Something that writes one item.
type Part<'f> = &'f dyn Fn(&mut Encoder);

/// A map of the parts given, in the order given: sorting is the test's job.
fn map(entries: &[(Part<'_>, Part<'_>)]) -> Vec<u8> {
    let mut e = Encoder::new();
    e.map(entries.len());
    for (k, v) in entries {
        k(&mut e);
        v(&mut e);
    }
    e.finish()
}

#[test]
fn a_hand_built_message_verifies_so_the_refusals_below_are_about_headers() {
    let (msg, key) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa0], b"p");
    verify1(&msg, None, b"", &key).unwrap();
}

#[test]
fn crit_is_enforced() {
    let es256 = |e: &mut Encoder| {
        e.int(1);
    };
    let neg7 = |e: &mut Encoder| {
        e.int(-7);
    };
    let crit = |e: &mut Encoder| {
        e.int(2);
    };
    let text_x = |e: &mut Encoder| {
        e.text("x");
    };
    let one = |e: &mut Encoder| {
        e.int(1);
    };
    let crit_x = |e: &mut Encoder| {
        e.array(1).text("x");
    };
    let crit_kid = |e: &mut Encoder| {
        e.array(1).int(4);
    };
    let kid_label = |e: &mut Encoder| {
        e.int(4);
    };
    let kid = |e: &mut Encoder| {
        e.bytes(b"k");
    };
    let empty = |e: &mut Encoder| {
        e.array(0);
    };

    // {1: -7, 2: ["x"], "x": 1}: a critical header not understood.
    let p = map(&[(&es256, &neg7), (&crit, &crit_x), (&text_x, &one)]);
    let (msg, key) = signed_raw(&p, &[0xa0], b"p");
    assert_eq!(kind(verify1(&msg, None, b"", &key)), ErrorKind::Unsupported);
    // Understood once the caller says it is.
    let options = VerifyOptions {
        understood_critical: &[Label::Text("x")],
        ..VerifyOptions::default()
    };
    verify1_with(&msg, None, b"", &options, |_| Ok(key)).unwrap();

    // {1: -7, 2: [4], 4: h'6b'}: kid is understood here.
    let p = map(&[(&es256, &neg7), (&crit, &crit_kid), (&kid_label, &kid)]);
    let (msg, key) = signed_raw(&p, &[0xa0], b"p");
    verify1(&msg, None, b"", &key).unwrap();

    // {1: -7, 2: [4]} with kid unprotected: a critical label not in the
    // protected bucket is fatal (RFC 9052 section 3.1).
    let p = map(&[(&es256, &neg7), (&crit, &crit_kid)]);
    let u = map(&[(&kid_label, &kid)]);
    let (msg, key) = signed_raw(&p, &u, b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );

    // An empty crit.
    let p = map(&[(&es256, &neg7), (&crit, &empty)]);
    let (msg, key) = signed_raw(&p, &[0xa0], b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );

    // crit in the unprotected bucket.
    let u = map(&[(&crit, &crit_x), (&text_x, &one)]);
    let (msg, key) = signed_raw(&[0xa1, 0x01, 0x26], &u, b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
}

#[test]
fn alg_must_be_protected() {
    // alg unprotected, and absent from the protected header.
    let (msg, key) = signed_raw(&[], &[0xa1, 0x01, 0x26], b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    // An empty map serialized: still no alg.
    let (msg, key) = signed_raw(&[0xa0], &[0xa1, 0x01, 0x26], b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    // No alg anywhere.
    let (msg, key) = signed_raw(&[], &[0xa0], b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
}

#[test]
fn duplicate_labels_are_refused() {
    // {1: -7, 1: -7} protected.
    let (msg, key) = signed_raw(&[0xa2, 0x01, 0x26, 0x01, 0x26], &[0xa0], b"p");
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    // {4: 'a', 4: 'b'} unprotected.
    let (msg, key) = signed_raw(
        &[0xa1, 0x01, 0x26],
        &[0xa2, 0x04, 0x41, b'a', 0x04, 0x41, b'b'],
        b"p",
    );
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    // kid in both buckets.
    let (msg, key) = signed_raw(
        &[0xa2, 0x01, 0x26, 0x04, 0x41, b'a'],
        &[0xa1, 0x04, 0x41, b'a'],
        b"p",
    );
    assert_eq!(
        kind(verify1(&msg, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    // And the same header once is fine.
    let (msg, key) = signed_raw(&[0xa2, 0x01, 0x26, 0x04, 0x41, b'a'], &[0xa0], b"p");
    verify1(&msg, None, b"", &key).unwrap();
}

fn canonical() -> VerifyOptions<'static> {
    VerifyOptions {
        require_canonical: true,
        ..VerifyOptions::default()
    }
}

fn verify_canonical<'a>(bytes: &'a [u8], key: &PublicKey<'_>) -> Result<Verified<'a>> {
    verify1_with(bytes, None, b"", &canonical(), |_| Ok(*key))
}

/// RFC 9052 asks for no particular encoding of what is received, so another
/// implementation's message verifies however it wrote its heads and maps,
/// unless the caller asks for deterministic encoding.
#[test]
fn a_valid_message_not_in_deterministic_encoding_verifies_unless_canonical_is_required() {
    // The protected header {1: -7} with its map count and its -7 each in a
    // longer head than they need: b8 01 01 38 06, not a1 01 26. The
    // unprotected header {4: h'11', 3: 0}, its keys out of order.
    let protected = [0xb8, 0x01, 0x01, 0x38, 0x06];
    let unprotected = [0xa2, 0x04, 0x41, 0x11, 0x03, 0x00];
    let (msg, key) = signed_raw(&protected, &unprotected, b"p");
    let verified = verify1(&msg, None, b"", &key).unwrap();
    assert_eq!(verified.alg(), Algorithm::Es256);
    assert_eq!(verified.kid(), Some(&[0x11][..]));
    assert_eq!(verified.message().protected_bytes(), &protected[..]);
    assert_eq!(
        kind(verify_canonical(&msg, &key)),
        ErrorKind::MalformedEncoding
    );

    // Each departure alone, so that each is what the option refuses.
    for (protected, unprotected) in [
        (&[0xa1, 0x01, 0x38, 0x06][..], &[0xa0][..]),
        (&[0xb8, 0x01, 0x01, 0x26], &[0xa0]),
        (&[0xa2, 0x04, 0x41, b'a', 0x01, 0x26], &[0xa0]),
        (&[0xa1, 0x01, 0x26], &[0xa2, 0x04, 0x41, 0x11, 0x03, 0x00]),
        (&[0xa1, 0x01, 0x26], &[0xb8, 0x00]),
        (&[0xa1, 0x01, 0x26], &[0xa1, 0x18, 0x04, 0x41, 0x11]),
    ] {
        let (msg, key) = signed_raw(protected, unprotected, b"p");
        verify1(&msg, None, b"", &key).unwrap_or_else(|e| panic!("{protected:02x?}: {e:?}"));
        assert_eq!(
            kind(verify_canonical(&msg, &key)),
            ErrorKind::MalformedEncoding,
            "{protected:02x?} {unprotected:02x?}"
        );
    }

    // Outside the headers too: the payload's length in a longer head, 41 70
    // -> 58 01 70, and the tag in a one-byte argument, d2 -> d8 12.
    let (msg, key) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa0], b"p");
    verify_canonical(&msg, &key).unwrap();
    let at = msg.iter().position(|&b| b == 0x41).unwrap();
    let mut long = msg.clone();
    long.splice(at..at + 1, [0x58, 0x01]);
    let tag = [&[0xd8, 0x12][..], &msg[1..]].concat();
    for bytes in [&long, &tag] {
        verify1(bytes, None, b"", &key).unwrap();
        assert_eq!(
            kind(verify_canonical(bytes, &key)),
            ErrorKind::MalformedEncoding
        );
    }

    // The signature covers the protected bytes as received: the same header
    // in its deterministic form is another message, whose signature this is
    // not.
    let (msg, key) = signed_raw(&protected, &[0xa0], b"p");
    let canonical_protected = raw_message(
        &[0xa1, 0x01, 0x26],
        &[0xa0],
        Some(b"p"),
        Sign1::parse(&msg).unwrap().signature(),
    );
    assert_eq!(
        kind(verify1(&canonical_protected, None, b"", &key)),
        ErrorKind::AuthenticationFailed
    );
}

/// What is refused in either mode: what is not well-formed, what this reader
/// does not support, and a label twice however it is written.
#[test]
fn malformed_cbor_trailing_bytes_and_indefinite_lengths_are_refused_in_either_mode() {
    let (msg, key) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa0], b"p");
    verify1(&msg, None, b"", &key).unwrap();

    let refused = |bytes: &[u8], key: &PublicKey<'_>| {
        assert_eq!(
            kind(verify1(bytes, None, b"", key)),
            ErrorKind::MalformedEncoding,
            "{bytes:02x?}"
        );
        assert_eq!(
            kind(verify_canonical(bytes, key)),
            ErrorKind::MalformedEncoding,
            "{bytes:02x?}"
        );
    };
    // Trailing bytes, of any kind.
    refused(&[&msg[..], &[0x00]].concat(), &key);
    refused(&[&msg[..], &msg[..]].concat(), &key);
    // Truncated, and a length past the end.
    refused(&msg[..msg.len() - 1], &key);
    // The signature's length, 58 40, one more than there is.
    let mut past = msg.clone();
    let at = past.len() - 65;
    assert_eq!(past[at - 1..=at], [0x58, 0x40]);
    past[at] = 0x41;
    refused(&past, &key);
    // The array as indefinite-length: valid CBOR, not supported here.
    let mut indefinite = msg.clone();
    indefinite[1] = 0x9f;
    indefinite.push(0xff);
    refused(&indefinite, &key);
    // Each header map as indefinite-length.
    for (protected, unprotected) in [
        (&[0xbf, 0x01, 0x26, 0xff][..], &[0xa0][..]),
        (&[0xa1, 0x01, 0x26], &[0xbf, 0xff]),
    ] {
        let (m, k) = signed_raw(protected, unprotected, b"p");
        refused(&m, &k);
    }
    // The protected header with trailing bytes inside its string.
    let (m, k) = signed_raw(&[0xa1, 0x01, 0x26, 0x00], &[0xa0], b"p");
    refused(&m, &k);
    // A label twice in one bucket, the second time in a longer head, so
    // that its bytes differ: in the protected bucket, and in the
    // unprotected.
    let (m, k) = signed_raw(&[0xa2, 0x01, 0x26, 0x18, 0x01, 0x26], &[0xa0], b"p");
    refused(&m, &k);
    let (m, k) = signed_raw(
        &[0xa1, 0x01, 0x26],
        &[0xa2, 0x04, 0x41, 0x11, 0x18, 0x04, 0x41, 0x12],
        b"p",
    );
    refused(&m, &k);
    // And across the buckets, written differently in each.
    let (m, k) = signed_raw(
        &[0xa2, 0x01, 0x26, 0x04, 0x41, 0x11],
        &[0xa1, 0x18, 0x04, 0x41, 0x11],
        b"p",
    );
    refused(&m, &k);
    // Unprotected alg and crit, in a longer head.
    let (m, k) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa1, 0x18, 0x01, 0x26], b"p");
    refused(&m, &k);
    let (m, k) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa1, 0x18, 0x02, 0x81, 0x04], b"p");
    refused(&m, &k);
}

/// Nesting is bounded: a header value [`cbor::MAX_DEPTH`] levels down from
/// the message is read, and one more is refused, in either mode.
#[test]
fn nesting_beyond_the_depth_limit_is_refused() {
    // The message is depth 0 (tagged, the tag's content is 1), the
    // unprotected map 2, its value 3; arrays of arrays below that.
    let nested = |levels: usize| {
        let mut value = vec![0x81u8; levels];
        value.push(0x00);
        [&[0xa1, 0x3a, 0x00, 0x01, 0x00, 0x00][..], &value].concat()
    };
    let deepest = cbor::MAX_DEPTH - 3;
    let (ok, key) = signed_raw(&[0xa1, 0x01, 0x26], &nested(deepest), b"p");
    verify1(&ok, None, b"", &key).unwrap();
    verify_canonical(&ok, &key).unwrap();
    let (deep, key) = signed_raw(&[0xa1, 0x01, 0x26], &nested(deepest + 1), b"p");
    assert_eq!(
        kind(verify1(&deep, None, b"", &key)),
        ErrorKind::MalformedEncoding
    );
    assert_eq!(
        kind(verify_canonical(&deep, &key)),
        ErrorKind::MalformedEncoding
    );
}

#[test]
fn the_shape_must_be_cose_sign1() {
    let (msg, _) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa0], b"p");
    let refused = |bytes: &[u8]| {
        assert_eq!(
            kind(Sign1::parse(bytes)),
            ErrorKind::MalformedEncoding,
            "{bytes:02x?}"
        );
    };
    // Another tag: COSE_Sign (98).
    refused(&[&[0xd8, 0x62][..], &msg[1..]].concat());
    // Three fields, five fields.
    let mut three = msg.clone();
    three[1] = 0x83;
    refused(&three);
    let mut five = msg.clone();
    five[1] = 0x85;
    five.push(0xf6);
    refused(&five);
    // Not an array; an unprotected header that is not a map; a payload that
    // is text; a signature that is not a byte string.
    refused(&[0xd2, 0xa0]);
    refused(&raw_message(
        &[0xa1, 0x01, 0x26],
        &[0x80],
        Some(b"p"),
        &[0; 64],
    ));
    let mut text = msg.clone();
    let at = text.iter().position(|&b| b == 0x41).unwrap();
    text[at] = 0x61;
    refused(&text);
    let mut sig_text = msg.clone();
    let at = sig_text.len() - 65;
    assert_eq!(sig_text[at - 1], 0x58);
    sig_text[at - 1] = 0x78;
    refused(&sig_text);
    // x5chain as an array of one, or holding something that is not bytes.
    let (bad_chain, _) = signed_raw(
        &[0xa2, 0x01, 0x26, 0x18, 0x21, 0x81, 0x41, 0x00],
        &[0xa0],
        b"p",
    );
    refused(&bad_chain);
    let (bad_chain, _) = signed_raw(
        &[0xa2, 0x01, 0x26, 0x18, 0x21, 0x82, 0x41, 0x00, 0x01],
        &[0xa0],
        b"p",
    );
    refused(&bad_chain);
    // x5chain unprotected is read, and reported as such.
    let (chain, key) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa1, 0x18, 0x21, 0x41, 0x07], b"p");
    let v = verify1(&chain, None, b"", &key).unwrap();
    assert_eq!(v.x5chain(), [&[7u8][..]]);
    assert!(!v.x5chain_protected());
    // A label that is neither integer nor text: h'01'.
    let (bad_label, _) = signed_raw(&[0xa1, 0x01, 0x26], &[0xa1, 0x41, 0x01, 0x00], b"p");
    refused(&bad_label);
    verify1(&msg, None, b"", &key).unwrap();
}

#[test]
fn one_message_one_payload() {
    let mut r = rng();
    for (alg, signer) in signers() {
        let key = key_of(signer);
        let attached = sign1(b"p", signer, alg, &[], b"", &mut r).unwrap();
        let detached = sign1_detached(b"p", signer, alg, &[], b"", &mut r).unwrap();
        assert_eq!(
            kind(verify1(&attached, Some(b"p"), b"", &key)),
            ErrorKind::InvalidParameter,
            "{}",
            alg.name()
        );
        assert_eq!(
            kind(verify1(&detached, None, b"", &key)),
            ErrorKind::InvalidParameter,
            "{}",
            alg.name()
        );
        verify1(&attached, None, b"", &key).unwrap();
        verify1(&detached, Some(b"p"), b"", &key).unwrap();
    }
}

#[test]
fn a_resolver_sees_the_headers_and_its_refusal_stands() {
    let chain: &[&[u8]] = &[b"leaf", b"ca"];
    let mut r = rng();
    for (alg, signer) in signers() {
        let key = key_of(signer);
        let signed = sign1(b"p", signer, alg, chain, b"", &mut r).unwrap();
        let v = verify1_with(&signed, None, b"", &VerifyOptions::default(), |m| {
            assert_eq!(m.x5chain(), chain);
            assert_eq!(m.alg(), alg);
            Ok(key)
        })
        .unwrap();
        assert_eq!(v.x5chain(), chain);
        assert_eq!(
            kind(verify1_with(
                &signed,
                None,
                b"",
                &VerifyOptions::default(),
                |_| { Err::<PublicKey<'_>, _>(err!(Unsupported, "no trust path")) }
            )),
            ErrorKind::Unsupported,
            "{}",
            alg.name()
        );
    }
}

/// Every truncation and every single-bit change of a valid message is
/// refused, and none panics.
#[test]
fn mutations_never_verify_and_never_panic() {
    let (_, signer) = signers()[0];
    let key = key_of(signer);
    let chain: &[&[u8]] = &[b"leaf", b"ca"];
    let signed = Sign1Builder::new(Algorithm::Es256)
        .x5chain(chain)
        .unprotected(Label::Text("sigTst2"), Value::Bytes(b"t"))
        .sign(b"payload", signer, &mut rng())
        .unwrap();
    verify1(&signed, None, b"", &key).unwrap();
    for len in 0..signed.len() {
        assert!(verify1(&signed[..len], None, b"", &key).is_err());
    }
    // Bits in the unprotected header are not covered by the signature, so
    // a change there that keeps the message well formed may verify; it must
    // not change anything the signature covers.
    for i in 0..signed.len() {
        for bit in 0..8 {
            let mut m = signed.clone();
            m[i] ^= 1 << bit;
            if let Ok(v) = verify1(&m, None, b"", &key) {
                assert_eq!(v.payload(), Some(&b"payload"[..]));
                assert_eq!(v.x5chain(), chain);
                assert_eq!(
                    v.message().protected_bytes(),
                    Sign1::parse(&signed).unwrap().protected_bytes()
                );
                let _ = format!("{v:?}");
            }
        }
    }
}

#[test]
fn algorithm_values_are_the_registrys() {
    // RFC 9053 tables 1 and 2, RFC 8230 table 1, RFC 9864, RFC 9964.
    let want = [
        ("ES256", -7),
        ("ES384", -35),
        ("ES512", -36),
        ("PS256", -37),
        ("PS384", -38),
        ("PS512", -39),
        ("EdDSA", -8),
        ("Ed25519", -19),
        ("ML-DSA-44", -48),
        ("ML-DSA-65", -49),
        ("ML-DSA-87", -50),
    ];
    assert_eq!(Algorithm::ALL.len(), want.len());
    for (alg, (name, value)) in Algorithm::ALL.iter().zip(want) {
        assert_eq!(alg.name(), name);
        assert_eq!(alg.value(), value);
        assert_eq!(Algorithm::from_value(value), Some(*alg));
    }
    assert_eq!(Algorithm::DEFAULT, Algorithm::Es384);
    assert_eq!(Algorithm::from_value(-9), None);
    assert_eq!(Algorithm::from_value(-47), None);
    assert_eq!(Algorithm::from_value(-51), None);
}

/// `verify_sig_tst2` succeeds only on a message some TSA stamped, and reads
/// `sigTst2` only where C2PA 2.2 section 10.3.2.5.4 puts it: the unprotected
/// header. A time-stamp covers the signature, so the protected header, which
/// the signature covers, cannot hold one.
#[test]
fn sig_tst2_must_be_present_and_unprotected() {
    let options = crate::tsp::VerifyOptions::default();
    let mut tst = Encoder::new();
    tst.map(1)
        .text("tstTokens")
        .array(1)
        .map(1)
        .text("val")
        .bytes(b"token");
    let tst = tst.finish();
    let mut r = rng();

    for (alg, signer) in signers() {
        let sign = |b: Sign1Builder<'_>, r: &mut ic_drbg::Rng| b.sign(b"p", signer, r).unwrap();

        // None: nothing to list, and verifying is not Ok.
        let plain = sign(Sign1Builder::new(alg), &mut r);
        let plain = Sign1::parse(&plain).unwrap();
        assert!(sig_tst2_tokens(&plain).unwrap().is_empty());
        assert_eq!(
            kind(verify_sig_tst2(&plain, &options)),
            ErrorKind::InvalidParameter,
            "{}",
            alg.name()
        );

        // In the protected header: refused by both, not passed over.
        let protected = sign(
            Sign1Builder::new(alg).protected(Label::Text(SIG_TST2), Value::Cbor(&tst)),
            &mut r,
        );
        let protected = Sign1::parse(&protected).unwrap();
        assert_eq!(
            kind(sig_tst2_tokens(&protected)),
            ErrorKind::MalformedEncoding,
            "{}",
            alg.name()
        );
        assert_eq!(
            kind(verify_sig_tst2(&protected, &options)),
            ErrorKind::MalformedEncoding,
            "{}",
            alg.name()
        );

        // In the unprotected header it is read, and this one is no token.
        let unprotected = sign(
            Sign1Builder::new(alg).unprotected(Label::Text(SIG_TST2), Value::Cbor(&tst)),
            &mut r,
        );
        let unprotected = Sign1::parse(&unprotected).unwrap();
        assert_eq!(sig_tst2_tokens(&unprotected).unwrap(), [&b"token"[..]]);
        assert_eq!(
            kind(verify_sig_tst2(&unprotected, &options)),
            ErrorKind::MalformedEncoding,
            "{}",
            alg.name()
        );
    }
}

// ---------------------------------------------------------------------------
// RFC 9964: ML-DSA-44, ML-DSA-65, ML-DSA-87
// ---------------------------------------------------------------------------

/// A `Signer` that calls `ic_mldsa::*::sign_deterministic` directly with an
/// empty FIPS 204 context, for exact wire-level comparison against hand-built
/// RFC 9964 CBOR messages.
struct DeterministicMlDsaSigner {
    alg: SignatureAlgorithm,
    spki: Vec<u8>,
    sk: Vec<u8>,
}

impl DeterministicMlDsaSigner {
    fn from_seed(alg: Algorithm, seed: &[u8; 32]) -> (Self, Vec<u8>) {
        let mut spki = vec![0u8; 2700];
        let (sig_alg, cert_alg, pk, sk) = match alg {
            Algorithm::MlDsa44 => {
                let mut pk = [0u8; ic_mldsa::sign44::PUBLIC_KEY_LEN];
                let mut sk = [0u8; ic_mldsa::sign44::SECRET_KEY_LEN];
                assert!(ic_mldsa::sign44::keygen(seed, &mut pk, &mut sk));
                (
                    SignatureAlgorithm::MlDsa44,
                    CertAlgorithm::MlDsa44,
                    pk.to_vec(),
                    sk.to_vec(),
                )
            }
            Algorithm::MlDsa65 => {
                let mut pk = [0u8; ic_mldsa::sign::PUBLIC_KEY_LEN];
                let mut sk = [0u8; ic_mldsa::sign::SECRET_KEY_LEN];
                assert!(ic_mldsa::sign::keygen(seed, &mut pk, &mut sk));
                (
                    SignatureAlgorithm::MlDsa65,
                    CertAlgorithm::MlDsa65,
                    pk.to_vec(),
                    sk.to_vec(),
                )
            }
            Algorithm::MlDsa87 => {
                let mut pk = [0u8; ic_mldsa::sign87::PUBLIC_KEY_LEN];
                let mut sk = [0u8; ic_mldsa::sign87::SECRET_KEY_LEN];
                assert!(ic_mldsa::sign87::keygen(seed, &mut pk, &mut sk));
                (
                    SignatureAlgorithm::MlDsa87,
                    CertAlgorithm::MlDsa87,
                    pk.to_vec(),
                    sk.to_vec(),
                )
            }
            _ => unreachable!("not ML-DSA"),
        };
        let n = write_ml_dsa_public_key(cert_alg, &pk, &mut spki).unwrap();
        spki.truncate(n);
        (
            Self {
                alg: sig_alg,
                spki,
                sk,
            },
            pk,
        )
    }

    fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Vec<u8> {
        match self.alg {
            SignatureAlgorithm::MlDsa44 => {
                let sk: &[u8; ic_mldsa::sign44::SECRET_KEY_LEN] =
                    self.sk.as_slice().try_into().unwrap();
                let mut sig = [0u8; ic_mldsa::sign44::SIGNATURE_LEN];
                assert!(ic_mldsa::sign44::sign_deterministic(
                    sk, message, ctx, &mut sig
                ));
                sig.to_vec()
            }
            SignatureAlgorithm::MlDsa65 => {
                let sk: &[u8; ic_mldsa::sign::SECRET_KEY_LEN] =
                    self.sk.as_slice().try_into().unwrap();
                let mut sig = [0u8; ic_mldsa::sign::SIGNATURE_LEN];
                assert!(ic_mldsa::sign::sign_deterministic(
                    sk, message, ctx, &mut sig
                ));
                sig.to_vec()
            }
            SignatureAlgorithm::MlDsa87 => {
                let sk: &[u8; ic_mldsa::sign87::SECRET_KEY_LEN] =
                    self.sk.as_slice().try_into().unwrap();
                let mut sig = [0u8; ic_mldsa::sign87::SIGNATURE_LEN];
                assert!(ic_mldsa::sign87::sign_deterministic(
                    sk, message, ctx, &mut sig
                ));
                sig.to_vec()
            }
            _ => unreachable!("not ML-DSA"),
        }
    }
}

impl Signer for DeterministicMlDsaSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        core::slice::from_ref(&self.alg)
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        ensure!(
            algorithm == self.alg,
            InvalidParameter,
            "wrong ml-dsa algorithm"
        );
        let sig = self.sign_with_context(message, b"");
        ensure!(out.len() >= sig.len(), InvalidLength, "buffer too short");
        out[..sig.len()].copy_from_slice(&sig);
        Ok(sig.len())
    }
}

/// Independent wire-level RFC 9964 verification for ML-DSA-44 (-48),
/// ML-DSA-65 (-49), and ML-DSA-87 (-50):
///
/// (a) Manually assembled RFC 8949 core-deterministic CBOR `COSE_Sign1`
///     (tagged 18, protected `{1: -48/-49/-50}`) signed directly via
///     `ic_mldsa::*::sign_deterministic` with empty context verifies and
///     yields exact `alg`, `payload`, `signature`, and `protected_bytes`.
/// (b) `Sign1Builder` with a deterministic `Signer` (and `SoftwareSigner`
///     with zero hedging randomness) produces the exact same bytes.
/// (c) Signing the same `Sig_structure` with a non-empty FIPS 204 context
///     (`b"ctx"`) is rejected with `AuthenticationFailed`.
#[test]
fn rfc_9964_ml_dsa_wire_format_and_empty_context() {
    let cases: [(Algorithm, MlDsaParameterSet, [u8; 4], usize, usize, u8); 3] = [
        (
            Algorithm::MlDsa44,
            MlDsaParameterSet::MlDsa44,
            [0xa1, 0x01, 0x38, 0x2f], // {1: -48}
            ic_mldsa::sign44::PUBLIC_KEY_LEN,
            ic_mldsa::sign44::SIGNATURE_LEN,
            0x44,
        ),
        (
            Algorithm::MlDsa65,
            MlDsaParameterSet::MlDsa65,
            [0xa1, 0x01, 0x38, 0x30], // {1: -49}
            ic_mldsa::sign::PUBLIC_KEY_LEN,
            ic_mldsa::sign::SIGNATURE_LEN,
            0x65,
        ),
        (
            Algorithm::MlDsa87,
            MlDsaParameterSet::MlDsa87,
            [0xa1, 0x01, 0x38, 0x31], // {1: -50}
            ic_mldsa::sign87::PUBLIC_KEY_LEN,
            ic_mldsa::sign87::SIGNATURE_LEN,
            0x87,
        ),
    ];

    for (alg, set, protected, pk_len, sig_len, tag_byte) in cases {
        let seed = [tag_byte; 32];
        let (det_signer, pk) = DeterministicMlDsaSigner::from_seed(alg, &seed);
        assert_eq!(pk.len(), pk_len, "{}", alg.name());
        let key = match alg {
            Algorithm::MlDsa44 => PublicKey::MlDsa44(&pk),
            Algorithm::MlDsa65 => PublicKey::MlDsa65(&pk),
            Algorithm::MlDsa87 => PublicKey::MlDsa87(&pk),
            _ => unreachable!(),
        };

        // Hand-built RFC 9052 section 4.4 Sig_structure:
        // ["Signature1", h'a1 01 38 XX', h'', h'61 62 63'].
        let payload = b"abc";
        let mut tbs = vec![0x84, 0x6a];
        tbs.extend_from_slice(b"Signature1");
        tbs.push(0x44);
        tbs.extend_from_slice(&protected);
        tbs.extend_from_slice(&[0x40, 0x43]);
        tbs.extend_from_slice(payload);
        assert_eq!(sig_structure(&protected, b"", payload), tbs);

        // Sign directly via ic_mldsa::*::sign_deterministic with empty context.
        let sig = det_signer.sign_with_context(&tbs, b"");
        assert_eq!(sig.len(), sig_len, "{}", alg.name());

        // Hand-built RFC 8949 core-deterministic COSE_Sign1 tagged 18:
        // 18([h'<protected>', {}, h'abc', h'<sig>']).
        let assemble = |s: &[u8]| {
            let mut out = vec![0xd2, 0x84, 0x44];
            out.extend_from_slice(&protected);
            out.extend_from_slice(&[0xa0, 0x43]);
            out.extend_from_slice(payload);
            out.push(0x59);
            out.extend_from_slice(&u16::try_from(s.len()).unwrap().to_be_bytes());
            out.extend_from_slice(s);
            out
        };
        let hand_built = assemble(&sig);

        // (a) verify1 and canonical verification accept the hand-built bytes.
        let v = verify1(&hand_built, None, b"", &key)
            .unwrap_or_else(|e| panic!("{}: {e:?}", alg.name()));
        assert_eq!(v.alg(), alg);
        assert_eq!(v.payload(), Some(&payload[..]));
        assert_eq!(v.message().signature(), &sig[..]);
        assert_eq!(v.message().protected_bytes(), &protected[..]);
        assert!(v.message().tagged());
        verify_canonical(&hand_built, &key).unwrap();
        let untagged = verify1(&hand_built[1..], None, b"", &key).unwrap();
        assert!(!untagged.message().tagged());

        // (b) Sign1Builder + deterministic Signer produces exact same bytes,
        //     and SoftwareSigner + ZeroRng matches byte-for-byte too.
        let built_det = Sign1Builder::new(alg)
            .sign(payload, &det_signer, &mut ZeroRng)
            .unwrap();
        assert_eq!(
            built_det,
            hand_built,
            "{}: deterministic signer",
            alg.name()
        );
        let sw_signer = ml_dsa_signer(set, &seed);
        let built_sw = Sign1Builder::new(alg)
            .sign(payload, &sw_signer, &mut ZeroRng)
            .unwrap();
        assert_eq!(
            built_sw,
            hand_built,
            "{}: SoftwareSigner + ZeroRng",
            alg.name()
        );

        // (c) Signing with non-empty FIPS 204 context b"ctx" is valid ML-DSA
        //     under b"ctx", yet MUST be rejected by COSE verify1.
        let ctx_sig = det_signer.sign_with_context(&tbs, b"ctx");
        let valid_under_ctx = match alg {
            Algorithm::MlDsa44 => ic_mldsa::sign44::verify(
                pk.as_slice().try_into().unwrap(),
                &tbs,
                b"ctx",
                ctx_sig.as_slice().try_into().unwrap(),
            ),
            Algorithm::MlDsa65 => ic_mldsa::sign::verify(
                pk.as_slice().try_into().unwrap(),
                &tbs,
                b"ctx",
                ctx_sig.as_slice().try_into().unwrap(),
            ),
            Algorithm::MlDsa87 => ic_mldsa::sign87::verify(
                pk.as_slice().try_into().unwrap(),
                &tbs,
                b"ctx",
                ctx_sig.as_slice().try_into().unwrap(),
            ),
            _ => unreachable!(),
        };
        assert!(
            valid_under_ctx,
            "{}: ctx signature itself must be valid",
            alg.name()
        );
        let ctx_cose = assemble(&ctx_sig);
        assert_eq!(
            kind(verify1(&ctx_cose, None, b"", &key)),
            ErrorKind::AuthenticationFailed,
            "{}: non-empty context must be rejected",
            alg.name()
        );
    }
}

/// Cross-parameter and cross-family key rejection for ML-DSA COSE_Sign1:
/// parameter-set and family mismatches are always `InvalidParameter`.
#[test]
fn ml_dsa_cross_parameter_and_cross_family_keys_are_refused() {
    let all = signers();
    let find = |target: Algorithm| -> &'static dyn Signer {
        all.iter()
            .find(|(a, _)| *a == target)
            .map(|(_, s)| *s)
            .unwrap()
    };

    let s44 = find(Algorithm::MlDsa44);
    let s65 = find(Algorithm::MlDsa65);
    let s87 = find(Algorithm::MlDsa87);
    let ses256 = find(Algorithm::Es256);
    let ses384 = find(Algorithm::Es384);
    let sps256 = find(Algorithm::Ps256);

    let k44 = key_of(s44);
    let k65 = key_of(s65);
    let k87 = key_of(s87);
    let kes256 = key_of(ses256);
    let kes384 = key_of(ses384);
    let kps256 = key_of(sps256);

    let mut r = rng();
    let m44 = sign1(b"msg", s44, Algorithm::MlDsa44, &[], b"", &mut r).unwrap();
    let m65 = sign1(b"msg", s65, Algorithm::MlDsa65, &[], b"", &mut r).unwrap();
    let m87 = sign1(b"msg", s87, Algorithm::MlDsa87, &[], b"", &mut r).unwrap();
    let mes384 = sign1(b"msg", ses384, Algorithm::Es384, &[], b"", &mut r).unwrap();

    // MlDsa44 key under MlDsa65 / MlDsa87 / Es384.
    for (label, msg) in [("MlDsa65", &m65), ("MlDsa87", &m87), ("Es384", &mes384)] {
        assert_eq!(
            kind(verify1(msg, None, b"", &k44)),
            ErrorKind::InvalidParameter,
            "MlDsa44 key under {label}"
        );
    }
    // MlDsa65 key under MlDsa44 / MlDsa87 / Es384.
    for (label, msg) in [("MlDsa44", &m44), ("MlDsa87", &m87), ("Es384", &mes384)] {
        assert_eq!(
            kind(verify1(msg, None, b"", &k65)),
            ErrorKind::InvalidParameter,
            "MlDsa65 key under {label}"
        );
    }
    // MlDsa87 key under MlDsa44 / MlDsa65 / Es384.
    for (label, msg) in [("MlDsa44", &m44), ("MlDsa65", &m65), ("Es384", &mes384)] {
        assert_eq!(
            kind(verify1(msg, None, b"", &k87)),
            ErrorKind::InvalidParameter,
            "MlDsa87 key under {label}"
        );
    }
    // Classical keys (Es256, Es384, Ps256) under MlDsa44 / MlDsa65 / MlDsa87.
    for (klabel, key) in [("Es256", &kes256), ("Es384", &kes384), ("Ps256", &kps256)] {
        for (mlabel, msg) in [("MlDsa44", &m44), ("MlDsa65", &m65), ("MlDsa87", &m87)] {
            assert_eq!(
                kind(verify1(msg, None, b"", key)),
                ErrorKind::InvalidParameter,
                "{klabel} key under {mlabel}"
            );
        }
    }
    // Header alg swap from -48 (0x2f) to -49 (0x30) under MlDsa44 key.
    let mut swapped = m44.clone();
    assert_eq!(&swapped[3..7], &[0xa1, 0x01, 0x38, 0x2f]);
    swapped[6] = 0x30;
    assert_eq!(Sign1::parse(&swapped).unwrap().alg(), Algorithm::MlDsa65);
    assert_eq!(
        kind(verify1(&swapped, None, b"", &k44)),
        ErrorKind::InvalidParameter
    );
}

/// Signature tampering (1-bit flips at start/middle/end) and wrong lengths
/// (truncated by 1 byte, extended by 1 byte, empty) must all fail with
/// `AuthenticationFailed` for ML-DSA-44, ML-DSA-65, and ML-DSA-87.
#[test]
fn ml_dsa_signature_tampering_and_wrong_length_are_refused() {
    let all = signers();
    let mut r = rng();
    for alg in [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87] {
        let signer = all
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, s)| *s)
            .unwrap();
        let key = key_of(signer);
        let signed = sign1(b"payload", signer, alg, &[], b"", &mut r).unwrap();
        let parsed = Sign1::parse(&signed).unwrap();
        let protected = parsed.protected_bytes();
        let sig = parsed.signature();

        // 1-bit flip at start, middle, and end of the signature.
        for pos in [0, sig.len() / 2, sig.len() - 1] {
            let mut flipped = sig.to_vec();
            flipped[pos] ^= 0x01;
            let msg = raw_message(protected, &[0xa0], Some(b"payload"), &flipped);
            assert_eq!(
                kind(verify1(&msg, None, b"", &key)),
                ErrorKind::AuthenticationFailed,
                "{}: bit flip at {pos}",
                alg.name()
            );
        }

        // Truncated by 1 byte.
        let short = raw_message(protected, &[0xa0], Some(b"payload"), &sig[..sig.len() - 1]);
        assert_eq!(
            kind(verify1(&short, None, b"", &key)),
            ErrorKind::AuthenticationFailed,
            "{}: truncated by 1 byte",
            alg.name()
        );

        // Extended by 1 byte.
        let mut extended_sig = sig.to_vec();
        extended_sig.push(0x00);
        let long = raw_message(protected, &[0xa0], Some(b"payload"), &extended_sig);
        assert_eq!(
            kind(verify1(&long, None, b"", &key)),
            ErrorKind::AuthenticationFailed,
            "{}: extended by 1 byte",
            alg.name()
        );

        // Empty signature.
        let empty = raw_message(protected, &[0xa0], Some(b"payload"), &[]);
        assert_eq!(
            kind(verify1(&empty, None, b"", &key)),
            ErrorKind::AuthenticationFailed,
            "{}: empty signature",
            alg.name()
        );
    }
}

/// Header rules (`crit`, `require_canonical`, duplicate/unprotected headers)
/// exercised directly on validly signed ML-DSA-44, ML-DSA-65, and ML-DSA-87
/// messages.
#[test]
fn ml_dsa_enforces_crit_canonical_and_header_bucket_rules() {
    let all = signers();
    let cases: [(Algorithm, u8); 3] = [
        (Algorithm::MlDsa44, 0x2f),
        (Algorithm::MlDsa65, 0x30),
        (Algorithm::MlDsa87, 0x31),
    ];

    let mut r = rng();
    for (alg, neg_byte) in cases {
        let signer = all
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, s)| *s)
            .unwrap();
        let key = key_of(signer);
        let sign_raw =
            |protected: &[u8], unprotected: &[u8], payload: &[u8], r: &mut ic_drbg::Rng| {
                let tbs = sig_structure(protected, b"", payload);
                let mut sig = vec![0u8; alg.signature_algorithm().max_signature_len()];
                let n = signer
                    .sign(alg.signature_algorithm(), &tbs, r, &mut sig)
                    .unwrap();
                raw_message(protected, unprotected, Some(payload), &sig[..n])
            };

        let minimal_protected = [0xa1, 0x01, 0x38, neg_byte];

        // Non-canonical protected header: alg encoded with a 2-byte negative
        // integer head (39 00 XX instead of 38 XX), plus out-of-order
        // unprotected headers. Accepted by verify1, refused by canonical.
        let non_canonical_protected = [0xa1, 0x01, 0x39, 0x00, neg_byte];
        let out_of_order_unprotected = [0xa2, 0x04, 0x41, 0x11, 0x03, 0x00];
        let msg = sign_raw(
            &non_canonical_protected,
            &out_of_order_unprotected,
            b"p",
            &mut r,
        );
        let v = verify1(&msg, None, b"", &key).unwrap();
        assert_eq!(v.alg(), alg);
        assert_eq!(v.kid(), Some(&[0x11][..]));
        assert_eq!(
            kind(verify_canonical(&msg, &key)),
            ErrorKind::MalformedEncoding,
            "{}: non-canonical must be refused under require_canonical",
            alg.name()
        );

        // Unrecognized `crit` header is Unsupported unless understood by caller.
        let mut crit_prot = Encoder::new();
        crit_prot
            .map(3)
            .int(1)
            .int(alg.value())
            .int(2)
            .array(1)
            .text("x")
            .text("x")
            .int(1);
        let msg = sign_raw(&crit_prot.finish(), &[0xa0], b"p", &mut r);
        assert_eq!(
            kind(verify1(&msg, None, b"", &key)),
            ErrorKind::Unsupported,
            "{}",
            alg.name()
        );
        let options = VerifyOptions {
            understood_critical: &[Label::Text("x")],
            ..VerifyOptions::default()
        };
        verify1_with(&msg, None, b"", &options, |_| Ok(key)).unwrap();

        // Duplicate label across buckets (kid in protected and unprotected).
        let mut dup_prot = Encoder::new();
        dup_prot.map(2).int(1).int(alg.value()).int(4).bytes(b"a");
        let msg = sign_raw(&dup_prot.finish(), &[0xa1, 0x04, 0x41, b'a'], b"p", &mut r);
        assert_eq!(
            kind(verify1(&msg, None, b"", &key)),
            ErrorKind::MalformedEncoding,
            "{}",
            alg.name()
        );

        // Unprotected alg (with empty protected header) is refused.
        let msg = sign_raw(&[], &minimal_protected, b"p", &mut r);
        assert_eq!(
            kind(verify1(&msg, None, b"", &key)),
            ErrorKind::MalformedEncoding,
            "{}",
            alg.name()
        );
    }
}
