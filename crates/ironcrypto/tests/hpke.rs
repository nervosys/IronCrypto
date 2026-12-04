//! HPKE against `testvectors/hpke-x25519.json`, `hpke-p256.json` and
//! `hpke-p384.json`, through the in-memory receivers and through
//! `setup_receiver_with` and a recipient key held the way hardware holds one.
//!
//! The file reproduces RFC 9180 appendix A.1.1 before it writes anything, and
//! carries A.1.1's inputs through all three AEADs; `scripts/gen_hpke_vectors.py`
//! says what is published and what is the generator's own. Every setup is run
//! from both sides, every encryption is sealed by the sender at its sequence
//! number and opened by the receiver, and every export is compared.

// Every algorithm here is one approved mode does not permit.
#![cfg(not(ic_approved_only))]

use ic_vectors::{hex, hex_field, VectorFile};
use ironcrypto::hpke::{self, Aead, Context, KeyPair, TAG_LEN};

fn aead(case: &std::collections::BTreeMap<String, String>) -> Aead {
    let id = u16::from_str_radix(&case["aead_id"], 16).expect("aead id");
    Aead::from_id(id).expect("an AEAD this crate implements")
}

/// Both sides of a context, positioned at `seq`.
fn contexts_at(setup: &std::collections::BTreeMap<String, String>, seq: u64) -> (Context, Context) {
    let aead = aead(setup);
    let info = hex_field(setup, "info");
    let ephemeral = KeyPair::from_private(&hex_field(setup, "sk_em")).unwrap();
    let recipient = KeyPair::from_private(&hex_field(setup, "sk_rm")).unwrap();
    assert_eq!(
        hex(ephemeral.public()),
        hex(&hex_field(setup, "pk_em")),
        "pkEm"
    );
    assert_eq!(
        hex(recipient.public()),
        hex(&hex_field(setup, "pk_rm")),
        "pkRm"
    );
    let (enc, mut tx) =
        hpke::setup_sender_with_ephemeral(recipient.public(), &info, aead, &ephemeral).unwrap();
    assert_eq!(hex(&enc), hex(&hex_field(setup, "enc")), "enc");
    let mut rx = hpke::setup_receiver(&enc, &recipient, &info, aead).unwrap();
    // Advance both sides by sealing and opening throwaway messages, which is
    // the only way a context's sequence moves.
    for _ in 0..seq {
        let mut m = [0u8; 1];
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx.open_in_place(b"", &mut m, &tag).unwrap();
    }
    (tx, rx)
}

#[test]
fn hpke_agrees_with_the_vectors() {
    let Some(file) = VectorFile::load_or_report("hpke-x25519") else {
        return;
    };
    let setup_for = |id: &str| {
        file.cases
            .iter()
            .find(|c| c["kind"] == "setup" && c["aead_id"] == id)
            .expect("a setup case for each AEAD")
    };
    let (mut setups, mut encryptions, mut exports) = (0, 0, 0);
    for case in &file.cases {
        let setup = setup_for(&case["aead_id"]);
        match case["kind"].as_str() {
            "setup" => {
                let (tx, _) = contexts_at(setup, 0);
                assert_eq!(tx.aead(), aead(case));
                setups += 1;
            }
            "encryption" => {
                let seq: u64 = case["seq"].parse().unwrap();
                let (mut tx, mut rx) = contexts_at(setup, seq);
                let (aad, pt, want) = (
                    hex_field(case, "aad"),
                    hex_field(case, "pt"),
                    hex_field(case, "ct"),
                );
                let mut body = pt.clone();
                let mut tag = [0u8; TAG_LEN];
                tx.seal_in_place(&aad, &mut body, &mut tag).unwrap();
                let mut got = body.clone();
                got.extend_from_slice(&tag);
                assert_eq!(hex(&got), hex(&want), "{} seq {seq}", case["aead"]);
                rx.open_in_place(&aad, &mut body, &tag).unwrap();
                assert_eq!(body, pt, "{} seq {seq}: opened", case["aead"]);
                encryptions += 1;
            }
            "export" => {
                let (tx, rx) = contexts_at(setup, 0);
                let len: usize = case["length"].parse().unwrap();
                let ctx = hex_field(case, "exporter_context");
                let want = hex_field(case, "value");
                for side in [&tx, &rx] {
                    let mut out = vec![0u8; len];
                    side.export(&ctx, &mut out).unwrap();
                    assert_eq!(
                        hex(&out),
                        hex(&want),
                        "{} export {}",
                        case["aead"],
                        hex(&ctx)
                    );
                }
                exports += 1;
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    assert_eq!((setups, encryptions, exports), (3, 18, 9));
}

/// Both sides of a P-384 context, positioned at `seq`, with both keys taken
/// through `DeriveKeyPair` from the file's `ikm` and checked against it.
fn p384_contexts_at(
    setup: &std::collections::BTreeMap<String, String>,
    seq: u64,
) -> (Context, Context) {
    use hpke::p384;
    let aead = aead(setup);
    let info = hex_field(setup, "info");
    let ephemeral = p384::KeyPair::derive(&hex_field(setup, "ikm_e")).unwrap();
    let recipient = p384::KeyPair::derive(&hex_field(setup, "ikm_r")).unwrap();
    for (key, sk, pk) in [
        (&ephemeral, "sk_em", "pk_em"),
        (&recipient, "sk_rm", "pk_rm"),
    ] {
        assert_eq!(hex(key.public()), hex(&hex_field(setup, pk)), "{pk}");
        let again = p384::KeyPair::from_private(&hex_field(setup, sk)).unwrap();
        assert_eq!(again.public(), key.public(), "{sk} gives {pk}");
    }
    let (enc, mut tx) =
        p384::setup_sender_with_ephemeral(recipient.public(), &info, aead, &ephemeral).unwrap();
    assert_eq!(hex(&enc), hex(&hex_field(setup, "enc")), "enc");
    let mut rx = p384::setup_receiver(&enc, &recipient, &info, aead).unwrap();
    for _ in 0..seq {
        let mut m = [0u8; 1];
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx.open_in_place(b"", &mut m, &tag).unwrap();
    }
    (tx, rx)
}

/// DHKEM(P-384, HKDF-SHA384) against `testvectors/hpke-p384.json`. No
/// published HPKE vector uses P-384; `scripts/gen_hpke_p384_vectors.py` says
/// how these were checked before they were written.
#[test]
fn hpke_p384_agrees_with_the_vectors() {
    let Some(file) = VectorFile::load_or_report("hpke-p384") else {
        return;
    };
    let setup_for = |id: &str| {
        file.cases
            .iter()
            .find(|c| c["kind"] == "setup" && c["aead_id"] == id)
            .expect("a setup case for each AEAD")
    };
    let (mut setups, mut encryptions, mut exports) = (0, 0, 0);
    for case in &file.cases {
        let setup = setup_for(&case["aead_id"]);
        match case["kind"].as_str() {
            "setup" => {
                p384_contexts_at(setup, 0);
                setups += 1;
            }
            "encryption" => {
                let seq: u64 = case["seq"].parse().unwrap();
                let (mut tx, mut rx) = p384_contexts_at(setup, seq);
                let (aad, pt, want) = (
                    hex_field(case, "aad"),
                    hex_field(case, "pt"),
                    hex_field(case, "ct"),
                );
                let mut body = pt.clone();
                let mut tag = [0u8; TAG_LEN];
                tx.seal_in_place(&aad, &mut body, &mut tag).unwrap();
                let mut got = body.clone();
                got.extend_from_slice(&tag);
                assert_eq!(hex(&got), hex(&want), "{} seq {seq}", case["aead"]);
                rx.open_in_place(&aad, &mut body, &tag).unwrap();
                assert_eq!(body, pt);
                encryptions += 1;
            }
            "export" => {
                let (tx, rx) = p384_contexts_at(setup, 0);
                let len: usize = case["length"].parse().unwrap();
                let ctx = hex_field(case, "exporter_context");
                for side in [&tx, &rx] {
                    let mut out = vec![0u8; len];
                    side.export(&ctx, &mut out).unwrap();
                    assert_eq!(
                        hex(&out),
                        case["value"],
                        "export {}",
                        case["exporter_context"]
                    );
                }
                exports += 1;
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    assert_eq!((setups, encryptions, exports), (3, 18, 9));
}

/// A recipient key held the way a secure element or an IronKeys provider
/// holds one: a public key known only as a DER `SubjectPublicKeyInfo`, and a
/// private key used for nothing but a raw ECDH on request.
///
/// It shares no code with `ic_hpke`'s key pairs: the multiplication is
/// `ic_ec`'s directly, the public key is computed by `ic_ec` and kept as
/// `ic_pkix` DER, and `public_key` converts it to the bare point the way an
/// adapter over `ironkeys::KeyAgreement` would.
struct Hardware {
    kem: hpke::Kem,
    spki: Vec<u8>,
    private: Vec<u8>,
}

impl Hardware {
    fn new(kem: hpke::Kem, private: &[u8]) -> Self {
        use ironcrypto::core_types::traits::KeyAgreement;
        use ironcrypto::ec::{EcdhP256, EcdhP384, X25519};
        use ironcrypto::pkix::{KeyAlgorithm, PublicKeyInfo};
        let mut point = vec![0u8; kem.public_key_len()];
        let info = match kem {
            hpke::Kem::X25519Sha256 => {
                X25519::public_key(private, &mut point).unwrap();
                PublicKeyInfo::X25519(&point)
            }
            hpke::Kem::P256Sha256 => {
                EcdhP256::public_key(private, &mut point).unwrap();
                PublicKeyInfo::Ec {
                    algorithm: KeyAlgorithm::EcP256,
                    point: &point,
                }
            }
            hpke::Kem::P384Sha384 => {
                EcdhP384::public_key(private, &mut point).unwrap();
                PublicKeyInfo::Ec {
                    algorithm: KeyAlgorithm::EcP384,
                    point: &point,
                }
            }
            other => panic!("no hardware model for {other:?}"),
        };
        let mut spki = vec![0u8; 256];
        let n = info.to_der(&mut spki).unwrap();
        spki.truncate(n);
        Self {
            kem,
            spki,
            private: private.to_vec(),
        }
    }
}

impl hpke::DhPrivate for Hardware {
    fn kem(&self) -> hpke::Kem {
        self.kem
    }

    /// The DER `SubjectPublicKeyInfo` taken apart to the SEC1 point or the
    /// X25519 key: the conversion an IronKeys adapter makes.
    fn public_key(&self, out: &mut [u8]) -> ironcrypto::core_types::Result<usize> {
        use ironcrypto::pkix::PublicKeyInfo;
        let key = match PublicKeyInfo::from_der(&self.spki)? {
            PublicKeyInfo::Ec { point, .. } => point,
            PublicKeyInfo::X25519(key) => key,
            _ => panic!("not a key-agreement key"),
        };
        out[..key.len()].copy_from_slice(key);
        Ok(key.len())
    }

    /// The raw shared secret: X25519's output, or the x-coordinate.
    fn agree(&self, peer: &[u8], out: &mut [u8]) -> ironcrypto::core_types::Result<usize> {
        use ironcrypto::core_types::traits::KeyAgreement;
        use ironcrypto::ec::{EcdhP256, EcdhP384, X25519};
        let n = self.kem.dh_len();
        let out = &mut out[..n];
        match self.kem {
            hpke::Kem::X25519Sha256 => X25519::agree(&self.private, peer, out)?,
            hpke::Kem::P256Sha256 => EcdhP256::agree(&self.private, peer, out)?,
            hpke::Kem::P384Sha384 => EcdhP384::agree(&self.private, peer, out)?,
            other => panic!("no hardware model for {other:?}"),
        }
        Ok(n)
    }
}

/// One suite's vector file, walked in order: for each AEAD's setup, the
/// sender from the published ephemeral key, the in-memory receiver, and the
/// hardware-held receiver; then every encryption at its sequence number --
/// sealed and compared, opened by both receivers -- and every export from
/// all three sides.
///
/// Returns (setups, encryptions, exports).
fn walk_with_external_receiver(
    file: &VectorFile,
    kem: hpke::Kem,
    setup: impl Fn(&std::collections::BTreeMap<String, String>) -> (Vec<u8>, Context, Context),
) -> (usize, usize, usize) {
    let (mut setups, mut encryptions, mut exports) = (0, 0, 0);
    let mut sides: Option<(Context, Context, Context)> = None;
    for case in &file.cases {
        match case["kind"].as_str() {
            "setup" => {
                let (enc, tx, rx) = setup(case);
                assert_eq!(hex(&enc), case["enc"], "enc");
                let hardware = Hardware::new(kem, &hex_field(case, "sk_rm"));
                let mut pk = [0u8; hpke::MAX_PUBLIC_KEY_LEN];
                let n = hpke::DhPrivate::public_key(&hardware, &mut pk).unwrap();
                assert_eq!(hex(&pk[..n]), case["pk_rm"], "pkRm through the SPKI");
                let ext = hpke::setup_receiver_with(
                    &enc,
                    &hardware,
                    &hex_field(case, "info"),
                    aead(case),
                )
                .unwrap();
                sides = Some((tx, rx, ext));
                setups += 1;
            }
            "encryption" => {
                let (tx, rx, ext) = sides.as_mut().expect("a setup first");
                let seq: u64 = case["seq"].parse().unwrap();
                assert_eq!(tx.sequence(), seq, "the file walks the sequence in order");
                let (aad, pt) = (hex_field(case, "aad"), hex_field(case, "pt"));
                let mut body = pt.clone();
                let mut tag = [0u8; TAG_LEN];
                tx.seal_in_place(&aad, &mut body, &mut tag).unwrap();
                let mut got = body.clone();
                got.extend_from_slice(&tag);
                assert_eq!(hex(&got), case["ct"], "{} seq {seq}", case["aead"]);
                for side in [&mut *rx, &mut *ext] {
                    let mut opened = body.clone();
                    side.open_in_place(&aad, &mut opened, &tag).unwrap();
                    assert_eq!(opened, pt, "{} seq {seq}: opened", case["aead"]);
                }
                encryptions += 1;
            }
            "export" => {
                let (tx, rx, ext) = sides.as_ref().expect("a setup first");
                let len: usize = case["length"].parse().unwrap();
                let ctx = hex_field(case, "exporter_context");
                for side in [tx, rx, ext] {
                    let mut out = vec![0u8; len];
                    side.export(&ctx, &mut out).unwrap();
                    assert_eq!(
                        hex(&out),
                        case["value"],
                        "{} export {}",
                        case["aead"],
                        case["exporter_context"]
                    );
                }
                exports += 1;
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    (setups, encryptions, exports)
}

/// DHKEM(P-256, HKDF-SHA256) against `testvectors/hpke-p256.json`: the CFRG's
/// published base-mode vectors for the suite, every encryption and export of
/// AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, two of them also RFC 9180
/// appendices A.3.1 and A.5.1. Both keys come from `DeriveKeyPair`, and are
/// checked against the published private and public keys.
#[test]
fn hpke_p256_agrees_with_the_published_vectors_through_both_receivers() {
    use hpke::p256;
    let Some(file) = VectorFile::load_or_report("hpke-p256") else {
        return;
    };
    let counts = walk_with_external_receiver(&file, hpke::Kem::P256Sha256, |setup| {
        let info = hex_field(setup, "info");
        let ephemeral = p256::KeyPair::derive(&hex_field(setup, "ikm_e")).unwrap();
        let recipient = p256::KeyPair::derive(&hex_field(setup, "ikm_r")).unwrap();
        for (key, sk, pk) in [
            (&ephemeral, "sk_em", "pk_em"),
            (&recipient, "sk_rm", "pk_rm"),
        ] {
            assert_eq!(hex(key.public()), setup[pk], "{pk}");
            let again = p256::KeyPair::from_private(&hex_field(setup, sk)).unwrap();
            assert_eq!(again.public(), key.public(), "{sk} gives {pk}");
        }
        let (enc, tx) =
            p256::setup_sender_with_ephemeral(recipient.public(), &info, aead(setup), &ephemeral)
                .unwrap();
        let rx = p256::setup_receiver(&enc, &recipient, &info, aead(setup)).unwrap();
        (enc.to_vec(), tx, rx)
    });
    assert_eq!(counts, (3, 3 * 257, 3 * 3));
}

/// The X25519 file through the hardware-held receiver as well.
#[test]
fn hpke_x25519_vectors_open_through_an_external_key() {
    let Some(file) = VectorFile::load_or_report("hpke-x25519") else {
        return;
    };
    // The file skips sequence numbers (0, 1, 2, 4, 255, 256), so each
    // encryption gets a receiver of its own, moved to its sequence number.
    for case in file.cases.iter().filter(|c| c["kind"] == "encryption") {
        let setup = file
            .cases
            .iter()
            .find(|c| c["kind"] == "setup" && c["aead_id"] == case["aead_id"])
            .unwrap();
        let seq: u64 = case["seq"].parse().unwrap();
        let (_, mut rx) = contexts_at(setup, seq);
        let hardware = Hardware::new(hpke::Kem::X25519Sha256, &hex_field(setup, "sk_rm"));
        let mut ext = hpke::setup_receiver_with(
            &hex_field(setup, "enc"),
            &hardware,
            &hex_field(setup, "info"),
            aead(setup),
        )
        .unwrap();
        advance(&mut ext, seq);
        let ct = hex_field(case, "ct");
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let tag: [u8; TAG_LEN] = tag.try_into().unwrap();
        for side in [&mut rx, &mut ext] {
            let mut m = body.to_vec();
            side.open_in_place(&hex_field(case, "aad"), &mut m, &tag)
                .unwrap();
            assert_eq!(m, hex_field(case, "pt"));
        }
    }
}

/// The P-384 file through the hardware-held receiver as well.
#[test]
fn hpke_p384_vectors_open_through_an_external_key() {
    let Some(file) = VectorFile::load_or_report("hpke-p384") else {
        return;
    };
    for case in file.cases.iter().filter(|c| c["kind"] == "encryption") {
        let setup = file
            .cases
            .iter()
            .find(|c| c["kind"] == "setup" && c["aead_id"] == case["aead_id"])
            .unwrap();
        let seq: u64 = case["seq"].parse().unwrap();
        let hardware = Hardware::new(hpke::Kem::P384Sha384, &hex_field(setup, "sk_rm"));
        let mut ext = hpke::setup_receiver_with(
            &hex_field(setup, "enc"),
            &hardware,
            &hex_field(setup, "info"),
            aead(setup),
        )
        .unwrap();
        advance(&mut ext, seq);
        let ct = hex_field(case, "ct");
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        let tag: [u8; TAG_LEN] = tag.try_into().unwrap();
        let mut m = body.to_vec();
        ext.open_in_place(&hex_field(case, "aad"), &mut m, &tag)
            .unwrap();
        assert_eq!(m, hex_field(case, "pt"), "{} seq {seq}", case["aead"]);
    }
}

/// Move a context to sequence number `seq`. Sender and receiver are the
/// same type, and a seal moves the sequence as an open does, so throwaway
/// seals get there without a sender.
fn advance(rx: &mut Context, seq: u64) {
    for _ in 0..seq {
        let mut m = [0u8; 1];
        let mut tag = [0u8; TAG_LEN];
        rx.seal_in_place(b"", &mut m, &mut tag).unwrap();
    }
}
