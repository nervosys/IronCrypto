//! HPKE with post-quantum and hybrid KEMs against draft-ietf-hpke-pq-05's
//! published test vectors.
//!
//! `data/hpke-pq-05-vectors.json` holds nine of the thirteen entries of the
//! draft's `hpke-pq-test-vectors.json`, from https://github.com/hpkewg/hpke-pq
//! at tag `draft-ietf-hpke-pq-05` (commit
//! 6433c8fce0b8b749dfc86c1095081a88698ccfab; the file's SHA-256 is
//! `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`), each
//! entry copied whole and unchanged: appendix A.1 (ML-KEM-512, HKDF-SHA256,
//! AES-128-GCM), A.2 (ML-KEM-768, HKDF-SHA256, AES-128-GCM), A.3 (ML-KEM-1024,
//! HKDF-SHA384, AES-256-GCM), A.4 (MLKEM768-P256, HKDF-SHA256, AES-128-GCM),
//! A.5 (X-Wing, HKDF-SHA256, ChaCha20-Poly1305), A.6 (MLKEM1024-P384,
//! HKDF-SHA384, AES-256-GCM), A.11 (MLKEM768-P256, SHAKE128, AES-256-GCM),
//! A.12 (X-Wing, SHAKE256, ChaCha20-Poly1305), and A.13 (ML-KEM-1024,
//! TurboSHAKE256, AES-128-GCM). The draft's text and the JSON agree for every
//! vector. The draft is an Internet-Draft, not an RFC.
#![cfg(not(ic_approved_only))]

use ic_core::ErrorKind;
use ic_hpke::pq::{self, KeyPair, PqKem, Suite};
use ic_hpke::{Aead, Kdf, TAG_LEN};

fn hex(s: &str) -> Vec<u8> {
    let mut out = vec![0u8; s.len() / 2];
    ic_core::codec::hex_decode(s.as_bytes(), &mut out).expect("hex");
    out
}

struct Encryption {
    aad: Vec<u8>,
    ct: Vec<u8>,
    nonce: Vec<u8>,
    pt: Vec<u8>,
}

struct Export {
    context: Vec<u8>,
    len: usize,
    value: Vec<u8>,
}

struct Vector {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    info: Vec<u8>,
    ikm_e: Vec<u8>,
    ikm_r: Vec<u8>,
    sk_rm: Vec<u8>,
    pk_rm: Vec<u8>,
    enc: Vec<u8>,
    shared_secret: Vec<u8>,
    suite_id: Vec<u8>,
    base_nonce: Vec<u8>,
    encryptions: Vec<Encryption>,
    exports: Vec<Export>,
}

fn vectors() -> Vec<Vector> {
    let text = include_str!("data/hpke-pq-05-vectors.json");
    let json = ic_json::parse(text).expect("json");
    let field = |v: &ic_json::Json, k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    let int = |v: &ic_json::Json, k: &str| v.get(k).and_then(|x| x.as_i64()).expect(k);
    json.as_array()
        .expect("array")
        .iter()
        .map(|v| {
            assert_eq!(int(v, "mode"), 0, "base mode");
            Vector {
                kem_id: int(v, "kem_id") as u16,
                kdf_id: int(v, "kdf_id") as u16,
                aead_id: int(v, "aead_id") as u16,
                info: field(v, "info"),
                ikm_e: field(v, "ikmE"),
                ikm_r: field(v, "ikmR"),
                sk_rm: field(v, "skRm"),
                pk_rm: field(v, "pkRm"),
                enc: field(v, "enc"),
                shared_secret: field(v, "shared_secret"),
                suite_id: field(v, "suite_id"),
                base_nonce: field(v, "base_nonce"),
                encryptions: v
                    .get("encryptions")
                    .and_then(|e| e.as_array())
                    .expect("encryptions")
                    .iter()
                    .map(|e| Encryption {
                        aad: field(e, "aad"),
                        ct: field(e, "ct"),
                        nonce: field(e, "nonce"),
                        pt: field(e, "pt"),
                    })
                    .collect(),
                exports: v
                    .get("exports")
                    .and_then(|e| e.as_array())
                    .expect("exports")
                    .iter()
                    .map(|e| Export {
                        context: field(e, "exporter_context"),
                        len: int(e, "L") as usize,
                        value: field(e, "exported_value"),
                    })
                    .collect(),
            }
        })
        .collect()
}

/// The vector for one suite, by its three identifiers.
fn vector(kem: u16, kdf: u16, aead: u16) -> Vector {
    vectors()
        .into_iter()
        .find(|v| (v.kem_id, v.kdf_id, v.aead_id) == (kem, kdf, aead))
        .unwrap_or_else(|| panic!("no vector {kem:#06x} {kdf:#06x} {aead:#06x}"))
}

#[test]
fn the_file_holds_the_nine_appendix_entries() {
    let ids: Vec<_> = vectors()
        .iter()
        .map(|v| (v.kem_id, v.kdf_id, v.aead_id))
        .collect();
    assert_eq!(
        ids,
        [
            (0x0040, 0x0001, 0x0001), // A.1
            (0x0041, 0x0001, 0x0001), // A.2
            (0x0042, 0x0002, 0x0002), // A.3
            (0x0050, 0x0001, 0x0001), // A.4
            (0x647A, 0x0001, 0x0003), // A.5
            (0x0051, 0x0002, 0x0002), // A.6
            (0x0050, 0x0010, 0x0002), // A.11
            (0x647A, 0x0011, 0x0003), // A.12
            (0x0042, 0x0013, 0x0001), // A.13
        ]
    );
    for v in vectors() {
        assert_eq!(v.encryptions.len(), 10);
        assert_eq!(v.exports.len(), 5);
    }
}

/// The shared secret of the vector's `enc` under the KEM itself, outside the
/// HPKE layer, and the KEM's own encapsulation under `ikmE`.
fn kem_shared_secrets(kem: PqKem, v: &Vector) -> ([u8; 32], [u8; 32], Vec<u8>) {
    let mut sent = [0u8; 32];
    let mut got = [0u8; 32];
    let ct = match kem {
        PqKem::MlKem1024P384 => {
            use ic_hpke::mlkem1024_p384 as k;
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            k::encapsulate_derand(
                v.pk_rm.as_slice().try_into().unwrap(),
                v.ikm_e.as_slice().try_into().unwrap(),
                &mut ct,
                &mut sent,
            )
            .unwrap();
            k::decapsulate(
                v.sk_rm.as_slice().try_into().unwrap(),
                v.enc.as_slice().try_into().unwrap(),
                &mut got,
            )
            .unwrap();
            ct.to_vec()
        }
        PqKem::MlKem768P256 => {
            use ic_hpke::mlkem768_p256 as k;
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            k::encapsulate_derand(
                v.pk_rm.as_slice().try_into().unwrap(),
                v.ikm_e.as_slice().try_into().unwrap(),
                &mut ct,
                &mut sent,
            )
            .unwrap();
            k::decapsulate(
                v.sk_rm.as_slice().try_into().unwrap(),
                v.enc.as_slice().try_into().unwrap(),
                &mut got,
            )
            .unwrap();
            ct.to_vec()
        }
        PqKem::XWing => {
            use ic_hpke::xwing as k;
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            k::encapsulate_derand(
                v.pk_rm.as_slice().try_into().unwrap(),
                v.ikm_e.as_slice().try_into().unwrap(),
                &mut ct,
                &mut sent,
            )
            .unwrap();
            k::decapsulate(
                v.sk_rm.as_slice().try_into().unwrap(),
                v.enc.as_slice().try_into().unwrap(),
                &mut got,
            )
            .unwrap();
            ct.to_vec()
        }
        PqKem::MlKem1024 => {
            use ic_mlkem::kem1024 as k;
            use ic_mlkem::MlKem1024;
            let mut ek = [0u8; k::ENCAPS_KEY_LEN];
            let mut dk = [0u8; k::DECAPS_KEY_LEN];
            MlKem1024::keygen_deterministic(
                v.sk_rm[..32].try_into().unwrap(),
                v.sk_rm[32..].try_into().unwrap(),
                &mut ek,
                &mut dk,
            )
            .unwrap();
            assert_eq!(
                ek.as_slice(),
                v.pk_rm.as_slice(),
                "ML-KEM KeyGen_internal(d, z)"
            );
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            MlKem1024::encapsulate_deterministic(
                v.ikm_e.as_slice().try_into().unwrap(),
                &ek,
                &mut ct,
                &mut sent,
            )
            .unwrap();
            MlKem1024::decapsulate(&dk, v.enc.as_slice().try_into().unwrap(), &mut got).unwrap();
            ct.to_vec()
        }
        PqKem::MlKem768 => {
            use ic_mlkem::kem as k;
            use ic_mlkem::MlKem768;
            let mut ek = [0u8; k::ENCAPS_KEY_LEN];
            let mut dk = [0u8; k::DECAPS_KEY_LEN];
            MlKem768::keygen_deterministic(
                v.sk_rm[..32].try_into().unwrap(),
                v.sk_rm[32..].try_into().unwrap(),
                &mut ek,
                &mut dk,
            )
            .unwrap();
            assert_eq!(
                ek.as_slice(),
                v.pk_rm.as_slice(),
                "ML-KEM-768 KeyGen_internal(d, z)"
            );
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            MlKem768::encapsulate_deterministic(
                v.ikm_e.as_slice().try_into().unwrap(),
                &ek,
                &mut ct,
                &mut sent,
            )
            .unwrap();
            MlKem768::decapsulate(&dk, v.enc.as_slice().try_into().unwrap(), &mut got).unwrap();
            ct.to_vec()
        }
        PqKem::MlKem512 => {
            use ic_mlkem::kem512 as k;
            use ic_mlkem::MlKem512;
            let mut ek = [0u8; k::ENCAPS_KEY_LEN];
            let mut dk = [0u8; k::DECAPS_KEY_LEN];
            MlKem512::keygen_deterministic(
                v.sk_rm[..32].try_into().unwrap(),
                v.sk_rm[32..].try_into().unwrap(),
                &mut ek,
                &mut dk,
            )
            .unwrap();
            assert_eq!(
                ek.as_slice(),
                v.pk_rm.as_slice(),
                "ML-KEM-512 KeyGen_internal(d, z)"
            );
            let mut ct = [0u8; k::CIPHERTEXT_LEN];
            MlKem512::encapsulate_deterministic(
                v.ikm_e.as_slice().try_into().unwrap(),
                &ek,
                &mut ct,
                &mut sent,
            )
            .unwrap();
            MlKem512::decapsulate(&dk, v.enc.as_slice().try_into().unwrap(), &mut got).unwrap();
            ct.to_vec()
        }
        _ => unreachable!(),
    };
    (sent, got, ct)
}

/// One suite, end to end: `DeriveKeyPair(ikmR)` to `skRm` and `pkRm`; the KEM
/// under `ikmE` to `enc` and `shared_secret`; then through the HPKE layer, the
/// sender's `enc`, all ten encryptions in sequence on the sender's context
/// and opened in sequence on the receiver's, and all five exports on both.
/// Each encryption's nonce is checked to be `base_nonce` XOR its sequence
/// number, which with the ciphertext pins the key schedule's `key` and
/// `base_nonce`; the exports pin `exporter_secret`.
fn end_to_end(kem: PqKem, kdf: Kdf, aead: Aead) {
    let v = vector(kem.id(), kdf.id(), aead.id());
    let suite = Suite::new(kem, kdf, aead);
    assert_eq!(
        suite.suite_id().as_slice(),
        v.suite_id.as_slice(),
        "suite_id"
    );

    // DeriveKeyPair.
    let recipient = KeyPair::derive(kem, &v.ikm_r).unwrap();
    assert_eq!(recipient.private_key(), v.sk_rm.as_slice(), "skRm");
    assert_eq!(recipient.public(), v.pk_rm.as_slice(), "pkRm");
    let again = KeyPair::from_private(kem, &v.sk_rm).unwrap();
    assert_eq!(again.public(), v.pk_rm.as_slice(), "pkRm from skRm");

    // The KEM alone.
    let (sent, got, ct) = kem_shared_secrets(kem, &v);
    assert_eq!(ct, v.enc, "KEM ciphertext");
    assert_eq!(
        sent.as_slice(),
        v.shared_secret.as_slice(),
        "shared_secret, sender"
    );
    assert_eq!(
        got.as_slice(),
        v.shared_secret.as_slice(),
        "shared_secret, receiver"
    );

    // The HPKE layer.
    let (enc, mut sender) = pq::setup_sender_derand(suite, &v.pk_rm, &v.info, &v.ikm_e).unwrap();
    assert_eq!(enc.as_bytes(), v.enc.as_slice(), "enc");
    let mut receiver = pq::setup_receiver(suite, &v.enc, &recipient, &v.info).unwrap();
    for (i, e) in v.encryptions.iter().enumerate() {
        let mut want_nonce = v.base_nonce.clone();
        for (n, s) in want_nonce[4..].iter_mut().zip((i as u64).to_be_bytes()) {
            *n ^= s;
        }
        assert_eq!(
            e.nonce, want_nonce,
            "encryption {i}: nonce is base_nonce ^ {i}"
        );
        assert_eq!(sender.sequence(), i as u64);

        let mut body = e.pt.clone();
        let mut tag = [0u8; TAG_LEN];
        sender.seal_in_place(&e.aad, &mut body, &mut tag).unwrap();
        let (want_body, want_tag) = e.ct.split_at(e.ct.len() - TAG_LEN);
        assert_eq!(body.as_slice(), want_body, "encryption {i}: ciphertext");
        assert_eq!(tag.as_slice(), want_tag, "encryption {i}: tag");

        let mut tag_in = [0u8; TAG_LEN];
        tag_in.copy_from_slice(want_tag);
        let mut opened = want_body.to_vec();
        receiver
            .open_in_place(&e.aad, &mut opened, &tag_in)
            .unwrap();
        assert_eq!(opened, e.pt, "encryption {i}: opened");
    }
    for (i, x) in v.exports.iter().enumerate() {
        for (side, ctx) in [("sender", &sender), ("receiver", &receiver)] {
            let mut out = vec![0u8; x.len];
            ctx.export(&x.context, &mut out).unwrap();
            assert_eq!(out, x.value, "export {i}, {side}");
        }
    }
}

/// draft-ietf-hpke-pq-05 appendix A.6: MLKEM1024-P384, HKDF-SHA384,
/// AES-256-GCM, the CNSA suite.
#[test]
fn a6_mlkem1024_p384_hkdf_sha384_aes256gcm() {
    assert_eq!(
        Suite::CNSA,
        Suite::new(PqKem::MlKem1024P384, Kdf::Sha384, Aead::Aes256Gcm)
    );
    end_to_end(PqKem::MlKem1024P384, Kdf::Sha384, Aead::Aes256Gcm);
}

/// Appendix A.1: ML-KEM-512, HKDF-SHA256, AES-128-GCM.
#[test]
fn a1_mlkem512_hkdf_sha256_aes128gcm() {
    end_to_end(PqKem::MlKem512, Kdf::Sha256, Aead::Aes128Gcm);
}

/// Appendix A.2: ML-KEM-768, HKDF-SHA256, AES-128-GCM.
#[test]
fn a2_mlkem768_hkdf_sha256_aes128gcm() {
    end_to_end(PqKem::MlKem768, Kdf::Sha256, Aead::Aes128Gcm);
}

/// Appendix A.3: ML-KEM-1024, HKDF-SHA384, AES-256-GCM.
#[test]
fn a3_mlkem1024_hkdf_sha384_aes256gcm() {
    end_to_end(PqKem::MlKem1024, Kdf::Sha384, Aead::Aes256Gcm);
}

/// Appendix A.4: MLKEM768-P256, HKDF-SHA256, AES-128-GCM.
#[test]
fn a4_mlkem768_p256_hkdf_sha256_aes128gcm() {
    end_to_end(PqKem::MlKem768P256, Kdf::Sha256, Aead::Aes128Gcm);
}

/// Appendix A.5: X-Wing, HKDF-SHA256, ChaCha20-Poly1305.
#[test]
fn a5_xwing_hkdf_sha256_chacha20poly1305() {
    end_to_end(PqKem::XWing, Kdf::Sha256, Aead::ChaCha20Poly1305);
}

/// Appendix A.11: MLKEM768-P256, SHAKE128, AES-256-GCM.
#[test]
fn a11_mlkem768_p256_shake128_aes256gcm() {
    end_to_end(PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes256Gcm);
}

/// Appendix A.12: X-Wing, SHAKE256, ChaCha20-Poly1305.
#[test]
fn a12_xwing_shake256_chacha20poly1305() {
    end_to_end(PqKem::XWing, Kdf::Shake256, Aead::ChaCha20Poly1305);
}

/// Appendix A.13 uses TurboSHAKE256 (`0x0013`), which this crate does not
/// implement (along with TurboSHAKE128 `0x0012`). Its KEM half does not depend
/// on the KDF and is checked: `DeriveKeyPair`, the encapsulation and both
/// shared secrets.
#[test]
fn a13_turboshake256_kem_half_only() {
    assert_eq!(Kdf::from_id(0x0012), None, "TurboSHAKE128 unimplemented");
    assert_eq!(Kdf::from_id(0x0013), None, "TurboSHAKE256 unimplemented");
    let kem = PqKem::MlKem1024;
    let v = vector(kem.id(), 0x0013, 0x0001);
    let recipient = KeyPair::derive(kem, &v.ikm_r).unwrap();
    assert_eq!(recipient.private_key(), v.sk_rm.as_slice(), "{kem:?} skRm");
    assert_eq!(recipient.public(), v.pk_rm.as_slice(), "{kem:?} pkRm");
    let (sent, got, ct) = kem_shared_secrets(kem, &v);
    assert_eq!(ct, v.enc, "{kem:?} enc");
    assert_eq!(sent.as_slice(), v.shared_secret.as_slice());
    assert_eq!(got.as_slice(), v.shared_secret.as_slice());
}

/// The suite identifier enters `DeriveKeyPair`: one `ikm` derives different
/// seeds for two KEMs with the same `Nsk`. And `ikm` shorter than `Nsk` is
/// refused.
#[test]
fn derive_key_pair_is_bound_to_the_kem() {
    let ikm = [7u8; 64];
    let a = KeyPair::derive(PqKem::MlKem1024P384, &ikm).unwrap();
    let b = KeyPair::derive(PqKem::XWing, &ikm).unwrap();
    assert_ne!(a.private_key(), b.private_key());
    for kem in [
        PqKem::MlKem1024P384,
        PqKem::MlKem768P256,
        PqKem::MlKem1024,
        PqKem::MlKem768,
        PqKem::MlKem512,
        PqKem::XWing,
    ] {
        let n = kem.private_key_len();
        assert_eq!(
            KeyPair::derive(kem, &ikm[..n - 1]).unwrap_err().kind(),
            ErrorKind::InvalidLength,
            "{kem:?}: ikm shorter than Nsk"
        );
        KeyPair::derive(kem, &ikm[..n]).unwrap();
    }
}

struct Counter(u8);
impl ic_core::traits::RandomSource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

fn suites() -> [Suite; 8] {
    [
        Suite::CNSA,
        Suite::new(PqKem::MlKem768P256, Kdf::Sha256, Aead::Aes128Gcm),
        Suite::new(PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes256Gcm),
        Suite::new(PqKem::MlKem1024, Kdf::Sha384, Aead::Aes256Gcm),
        Suite::new(PqKem::MlKem768, Kdf::Sha256, Aead::Aes128Gcm),
        Suite::new(PqKem::MlKem512, Kdf::Sha256, Aead::Aes128Gcm),
        Suite::new(PqKem::XWing, Kdf::Sha256, Aead::ChaCha20Poly1305),
        Suite::new(PqKem::XWing, Kdf::Shake256, Aead::ChaCha20Poly1305),
    ]
}

/// Generated keys round-trip through their seed, and a context carries many
/// messages, each under the next sequence number.
#[test]
fn generated_keys_and_contexts_work() {
    let mut rng = Counter(0);
    for suite in suites() {
        let key = KeyPair::generate(suite.kem, &mut rng).unwrap();
        assert_eq!(key.kem(), suite.kem);
        assert_eq!(key.private_key().len(), suite.kem.private_key_len());
        let restored = KeyPair::from_private(suite.kem, key.private_key()).unwrap();
        assert_eq!(restored.public(), key.public());

        let (enc, mut tx) = pq::setup_sender(suite, key.public(), b"info", &mut rng).unwrap();
        assert_eq!(enc.as_bytes().len(), suite.kem.enc_len());
        let mut rx = pq::setup_receiver(suite, enc.as_ref(), &restored, b"info").unwrap();
        for i in 0..3u8 {
            let mut m = [i; 9];
            let mut tag = [0u8; TAG_LEN];
            tx.seal_in_place(&[i], &mut m, &mut tag).unwrap();
            rx.open_in_place(&[i], &mut m, &tag).unwrap();
            assert_eq!(m, [i; 9]);
        }
        // Two setups draw two encapsulations, never the same.
        let (enc2, _) = pq::setup_sender(suite, key.public(), b"info", &mut rng).unwrap();
        assert_ne!(enc.as_bytes(), enc2.as_bytes());
    }
}

/// Every length that is not the KEM's is refused, before any work.
#[test]
fn wrong_lengths_are_refused() {
    let mut rng = Counter(9);
    for suite in suites() {
        let kem = suite.kem;
        let key = KeyPair::generate(kem, &mut rng).unwrap();
        let (enc, _) = pq::setup_sender(suite, key.public(), b"", &mut rng).unwrap();
        let enc = enc.as_bytes().to_vec();
        let pk = key.public().to_vec();
        for len in [
            0,
            1,
            kem.enc_len() - 1,
            kem.enc_len() + 1,
            pq::MAX_ENC_LEN + 1,
        ] {
            let mut e = enc.clone();
            e.resize(len, 0);
            assert_eq!(
                pq::setup_receiver(suite, &e, &key, b"").unwrap_err().kind(),
                ErrorKind::InvalidLength,
                "{kem:?}: enc of {len}"
            );
        }
        for len in [0, 32, kem.public_key_len() - 1, kem.public_key_len() + 1] {
            let mut p = pk.clone();
            p.resize(len, 0);
            assert_eq!(
                pq::setup_sender(suite, &p, b"", &mut rng)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidLength,
                "{kem:?}: public key of {len}"
            );
        }
        for len in [0, kem.private_key_len() - 1, kem.private_key_len() + 1] {
            assert_eq!(
                KeyPair::from_private(kem, &vec![1u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidLength,
                "{kem:?}: private key of {len}"
            );
        }
        for len in [0, kem.randomness_len() - 1, kem.randomness_len() + 1] {
            assert_eq!(
                pq::setup_sender_derand(suite, &pk, b"", &vec![1u8; len])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidLength,
                "{kem:?}: randomness of {len}"
            );
        }
    }
}

/// A key for one KEM is refused under a suite with another, rather than
/// decapsulating under the wrong construction.
#[test]
fn a_key_for_another_kem_is_refused() {
    let mut rng = Counter(40);
    let key = KeyPair::generate(PqKem::XWing, &mut rng).unwrap();
    let enc = [0u8; 1665];
    let e = pq::setup_receiver(Suite::CNSA, &enc, &key, b"").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidParameter);
    let tag = [0u8; TAG_LEN];
    let e = pq::open_in_place(Suite::CNSA, &key, &enc, b"", b"", &mut [], &tag).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidParameter);
}

/// The single-shot functions: a sealed message opens, and every way of
/// spoiling it -- the encapsulation's length, either half of it, the
/// ciphertext, the tag, `info` or `aad` -- is the same `AuthenticationFailed`,
/// with no plaintext left behind.
#[test]
fn single_shot_open_fails_one_way() {
    let mut rng = Counter(77);
    for suite in suites() {
        let key = KeyPair::generate(suite.kem, &mut rng).unwrap();
        let mut body = *b"push token for the gateway";
        let mut tag = [0u8; TAG_LEN];
        let enc = pq::seal_in_place(
            suite,
            key.public(),
            b"i",
            b"a",
            &mut body,
            &mut tag,
            &mut rng,
        )
        .unwrap();
        let enc = enc.as_bytes().to_vec();

        let mut ok = body;
        pq::open_in_place(suite, &key, &enc, b"i", b"a", &mut ok, &tag).unwrap();
        assert_eq!(&ok, b"push token for the gateway");

        let mut bad_encs = vec![enc[..enc.len() - 1].to_vec(), [&enc[..], &[0]].concat()];
        // The ML-KEM half: implicit rejection, then the AEAD refuses.
        let mut e = enc.clone();
        e[0] ^= 1;
        bad_encs.push(e);
        // The curve half's last byte: off P-384, or a different X25519 point.
        let mut e = enc.clone();
        *e.last_mut().unwrap() ^= 1;
        bad_encs.push(e);
        for e in &bad_encs {
            let mut m = body;
            let err = pq::open_in_place(suite, &key, e, b"i", b"a", &mut m, &tag).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::AuthenticationFailed,
                "{:?}",
                suite.kem
            );
            assert_ne!(&m, b"push token for the gateway");
        }
        let mut flipped = body;
        flipped[3] ^= 0x80;
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        for (m, t, info, aad) in [
            (flipped, tag, &b"i"[..], &b"a"[..]),
            (body, bad_tag, b"i", b"a"),
            (body, tag, b"j", b"a"),
            (body, tag, b"i", b"b"),
        ] {
            let mut m = m;
            let err = pq::open_in_place(suite, &key, &enc, info, aad, &mut m, &t).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
            assert_ne!(&m, b"push token for the gateway");
        }
    }
}

#[cfg(feature = "std")]
#[test]
fn the_vec_forms_agree_with_the_in_place_ones() {
    let mut rng = Counter(5);
    let key = KeyPair::generate(PqKem::MlKem1024P384, &mut rng).unwrap();
    let (enc, sealed) = pq::seal(
        Suite::CNSA,
        key.public(),
        b"push/v1",
        b"",
        b"token",
        &mut rng,
    )
    .unwrap();
    assert_eq!(sealed.len(), 5 + TAG_LEN);
    let opened = pq::open(Suite::CNSA, &key, enc.as_bytes(), b"push/v1", b"", &sealed).unwrap();
    assert_eq!(opened, b"token");
    for short in 0..TAG_LEN {
        let e = pq::open(
            Suite::CNSA,
            &key,
            enc.as_bytes(),
            b"push/v1",
            b"",
            &sealed[..short],
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
    }
    let e = pq::open(
        Suite::CNSA,
        &key,
        &enc.as_bytes()[1..],
        b"push/v1",
        b"",
        &sealed,
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
}

/// PSK mode across all six post-quantum/hybrid KEMs: streaming setup,
/// single-shot in-place and allocating helpers, PSK/psk_id binding,
/// cross-mode separation against Base mode, and parameter validation.
#[test]
fn pq_psk_mode_round_trip_and_rules() {
    let mut rng = Counter(19);
    let psk = [0x42u8; 32];
    let psk_id = b"gateway-psk-v1";
    let bad_psk = [0x43u8; 32];

    for suite in suites() {
        let key = KeyPair::generate(suite.kem, &mut rng).unwrap();

        // Streaming PSK contexts + exports.
        let (enc, mut tx) =
            pq::setup_sender_psk(suite, key.public(), b"info", &psk, psk_id, &mut rng).unwrap();
        let mut rx =
            pq::setup_receiver_psk(suite, enc.as_bytes(), &key, b"info", &psk, psk_id).unwrap();
        for i in 0..3u8 {
            let mut m = [i ^ 0x5a; 21];
            let mut tag = [0u8; TAG_LEN];
            tx.seal_in_place(&[i], &mut m, &mut tag).unwrap();
            rx.open_in_place(&[i], &mut m, &tag).unwrap();
            assert_eq!(m, [i ^ 0x5a; 21]);
        }
        let mut exp_tx = [0u8; 32];
        let mut exp_rx = [0u8; 32];
        tx.export(b"exp", &mut exp_tx).unwrap();
        rx.export(b"exp", &mut exp_rx).unwrap();
        assert_eq!(exp_tx, exp_rx);

        // Single-shot PSK in-place.
        let mut body = *b"authenticated by pre-shared key";
        let mut tag = [0u8; TAG_LEN];
        let enc = pq::seal_psk_in_place(
            suite,
            key.public(),
            b"info",
            &psk,
            psk_id,
            b"aad",
            &mut body,
            &mut tag,
            &mut rng,
        )
        .unwrap();
        let mut opened = body;
        pq::open_psk_in_place(
            suite,
            &key,
            enc.as_bytes(),
            b"info",
            &psk,
            psk_id,
            b"aad",
            &mut opened,
            &tag,
        )
        .unwrap();
        assert_eq!(&opened, b"authenticated by pre-shared key");

        // Wrong PSK, wrong psk_id, or Base receiver on PSK ciphertext -> AuthenticationFailed.
        for (p, pid) in [(&bad_psk[..], &psk_id[..]), (&psk[..], b"gateway-psk-v2")] {
            let mut m = body;
            let err = pq::open_psk_in_place(
                suite,
                &key,
                enc.as_bytes(),
                b"info",
                p,
                pid,
                b"aad",
                &mut m,
                &tag,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);
            assert_ne!(&m, b"authenticated by pre-shared key");
        }
        let mut m = body;
        let err = pq::open_in_place(suite, &key, enc.as_bytes(), b"info", b"aad", &mut m, &tag)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);

        // Base-mode ciphertext cannot be opened under PSK mode.
        let mut base_body = *b"base ciphertext";
        let mut base_tag = [0u8; TAG_LEN];
        let base_enc = pq::seal_in_place(
            suite,
            key.public(),
            b"info",
            b"aad",
            &mut base_body,
            &mut base_tag,
            &mut rng,
        )
        .unwrap();
        let mut m = base_body;
        let err = pq::open_psk_in_place(
            suite,
            &key,
            base_enc.as_bytes(),
            b"info",
            &psk,
            psk_id,
            b"aad",
            &mut m,
            &base_tag,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthenticationFailed);

        // Parameter validation: PSK shorter than 32 bytes or empty psk_id.
        for short in [0usize, 16, 31] {
            let err = pq::setup_sender_psk(
                suite,
                key.public(),
                b"info",
                &psk[..short],
                psk_id,
                &mut rng,
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidLength);
            let err =
                pq::setup_receiver_psk(suite, enc.as_bytes(), &key, b"info", &psk[..short], psk_id)
                    .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidLength);
        }
        let err =
            pq::setup_sender_psk(suite, key.public(), b"info", &psk, b"", &mut rng).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidParameter);
        let err =
            pq::setup_receiver_psk(suite, enc.as_bytes(), &key, b"info", &psk, b"").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidParameter);

        #[cfg(feature = "std")]
        {
            let (enc_v, ct_v) = pq::seal_psk(
                suite,
                key.public(),
                b"info",
                &psk,
                psk_id,
                b"aad",
                b"vec-psk",
                &mut rng,
            )
            .unwrap();
            let pt_v = pq::open_psk(
                suite,
                &key,
                enc_v.as_bytes(),
                b"info",
                &psk,
                psk_id,
                b"aad",
                &ct_v,
            )
            .unwrap();
            assert_eq!(pt_v, b"vec-psk");
        }
    }
}

/// Independent transcription of RFC 9180 §5.1 PSK key schedule on top of
/// MLKEM768-P256 + HKDF-SHA256 + AES-128-GCM, pinning mode byte `0x01`,
/// `psk_id_hash`, and `secret = LabeledExtract(shared_secret, "secret", psk)`.
#[test]
fn pq_psk_mode_matches_rfc9180_transcription() {
    use ic_core::traits::{Aead as AeadTrait, Mac};
    use ic_mac::HmacSha256;

    let hmac = |key: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = HmacSha256::new(key).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().unwrap().to_vec()
    };
    let suite_id = *b"HPKE\x00\x50\x00\x01\x00\x01";
    let labeled_extract = |salt: &[u8], label: &[u8], ikm: &[u8]| -> Vec<u8> {
        let zeros = [0u8; 32];
        let s = if salt.is_empty() { &zeros[..] } else { salt };
        hmac(s, &[b"HPKE-v1", &suite_id, label, ikm])
    };
    let labeled_expand = |prk: &[u8], label: &[u8], info: &[u8], len: usize| -> Vec<u8> {
        let mut inp = (len as u16).to_be_bytes().to_vec();
        inp.extend_from_slice(b"HPKE-v1");
        inp.extend_from_slice(&suite_id);
        inp.extend_from_slice(label);
        inp.extend_from_slice(info);
        let mut out = Vec::new();
        let mut prev = Vec::new();
        for c in 1u8.. {
            if out.len() >= len {
                break;
            }
            prev = hmac(prk, &[&prev, &inp, &[c]]);
            out.extend_from_slice(&prev);
        }
        out.truncate(len);
        out
    };

    let seed = [0x17u8; 32];
    let eseed = [0x29u8; 160];
    let info = b"pq-psk-transcription";
    let psk = [0x9du8; 32];
    let psk_id = b"id-alpha";
    let aad = b"hdr";
    let pt = b"check mode 0x01 and psk binding";

    let kp = KeyPair::from_private(PqKem::MlKem768P256, &seed).unwrap();
    let mut ct_kem = [0u8; ic_hpke::mlkem768_p256::CIPHERTEXT_LEN];
    let mut shared = [0u8; 32];
    ic_hpke::mlkem768_p256::encapsulate_derand(
        kp.public().try_into().unwrap(),
        &eseed,
        &mut ct_kem,
        &mut shared,
    )
    .unwrap();

    let mut ksc = vec![0x01u8]; // mode_psk
    ksc.extend_from_slice(&labeled_extract(b"", b"psk_id_hash", psk_id));
    ksc.extend_from_slice(&labeled_extract(b"", b"info_hash", info));
    let secret = labeled_extract(&shared, b"secret", &psk);
    let key = labeled_expand(&secret, b"key", &ksc, 16);
    let base_nonce = labeled_expand(&secret, b"base_nonce", &ksc, 12);
    let exporter_secret = labeled_expand(&secret, b"exp", &ksc, 32);

    let suite = Suite::new(PqKem::MlKem768P256, Kdf::Sha256, Aead::Aes128Gcm);
    let (enc, mut tx) =
        pq::setup_sender_psk_derand(suite, kp.public(), info, &psk, psk_id, &eseed).unwrap();
    assert_eq!(enc.as_bytes(), &ct_kem[..]);
    let mut body = pt.to_vec();
    let mut tag = [0u8; TAG_LEN];
    tx.seal_in_place(aad, &mut body, &mut tag).unwrap();

    let mut want_body = pt.to_vec();
    let mut want_tag = [0u8; TAG_LEN];
    ic_cipher::Aes128Gcm::new(&key)
        .unwrap()
        .seal_detached(&base_nonce, aad, &mut want_body, &mut want_tag)
        .unwrap();
    assert_eq!(body, want_body);
    assert_eq!(tag, want_tag);

    let mut exp = [0u8; 32];
    tx.export(b"ctx", &mut exp).unwrap();
    assert_eq!(
        exp.as_slice(),
        labeled_expand(&exporter_secret, b"sec", b"ctx", 32).as_slice()
    );
}

/// Independent transcription of `draft-ietf-hpke-hpke-06` §§4.4, 5.1 and 5.3
/// (`LabeledDerive`, `CombineSecrets_OneStage`, `Export`) in PSK mode for both
/// `Kdf::Shake128` (`0x0010`) and `Kdf::Shake256` (`0x0011`).
///
/// Asserts byte-identical ciphertexts, tags and exports, and verifies that
/// flipping `psk`, `psk_id`, `info`, `mode`, or shifting a byte across the
/// `lengthPrefixed(psk_id) || lengthPrefixed(info)` boundary changes outputs
/// and fails opening.
#[test]
fn pq_psk_one_stage_shake_matches_draft06_transcription() {
    use ic_core::traits::{Aead as AeadTrait, Xof};

    fn length_prefixed(x: &[u8]) -> Vec<u8> {
        let mut out = (x.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }

    fn lderive(
        kdf: Kdf,
        suite_id: &[u8],
        ikm: &[u8],
        label: &[u8],
        ctx: &[u8],
        l: usize,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(ikm);
        msg.extend_from_slice(b"HPKE-v1");
        msg.extend_from_slice(suite_id);
        msg.extend_from_slice(&(label.len() as u16).to_be_bytes());
        msg.extend_from_slice(label);
        msg.extend_from_slice(&(l as u16).to_be_bytes());
        msg.extend_from_slice(ctx);
        let mut out = vec![0u8; l];
        match kdf {
            Kdf::Shake128 => {
                let mut x = ic_hash::Shake128::default();
                x.update(&msg);
                x.finalize_xof(&mut out).unwrap();
            }
            Kdf::Shake256 => {
                let mut x = ic_hash::Shake256::default();
                x.update(&msg);
                x.finalize_xof(&mut out).unwrap();
            }
            _ => unreachable!(),
        }
        out
    }

    fn seal_ref(
        aead: Aead,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> (Vec<u8>, [u8; TAG_LEN]) {
        let mut body = pt.to_vec();
        let mut tag = [0u8; TAG_LEN];
        match aead {
            Aead::Aes128Gcm => ic_cipher::Aes128Gcm::new(key)
                .unwrap()
                .seal_detached(nonce, aad, &mut body, &mut tag)
                .unwrap(),
            Aead::Aes256Gcm => ic_cipher::Aes256Gcm::new(key)
                .unwrap()
                .seal_detached(nonce, aad, &mut body, &mut tag)
                .unwrap(),
            Aead::ChaCha20Poly1305 => ic_cipher::ChaCha20Poly1305::new(key)
                .unwrap()
                .seal_detached(nonce, aad, &mut body, &mut tag)
                .unwrap(),
            Aead::ExportOnly | _ => unreachable!(),
        }
        (body, tag)
    }

    let cases = [
        (PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes256Gcm),
        (PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes128Gcm),
        (PqKem::XWing, Kdf::Shake256, Aead::ChaCha20Poly1305),
        (PqKem::XWing, Kdf::Shake256, Aead::Aes256Gcm),
    ];

    let seed = [0x1du8; 32];
    let info = b"draft06-one-stage-psk-info";
    let psk = [0xa7u8; 32];
    let psk_id = b"one-stage-psk-id";
    let aad = b"header";
    let pt = b"one-stage SHAKE PSK plaintext";

    for (kem, kdf, aead) in cases {
        let suite = Suite::new(kem, kdf, aead);
        let suite_id = suite.suite_id();
        let kp = KeyPair::from_private(kem, &seed).unwrap();
        let eseed = vec![0x3bu8; kem.randomness_len()];

        let mut shared = [0u8; 32];
        let ct_kem = match kem {
            PqKem::MlKem768P256 => {
                let mut ct = [0u8; ic_hpke::mlkem768_p256::CIPHERTEXT_LEN];
                ic_hpke::mlkem768_p256::encapsulate_derand(
                    kp.public().try_into().unwrap(),
                    eseed.as_slice().try_into().unwrap(),
                    &mut ct,
                    &mut shared,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::XWing => {
                let mut ct = [0u8; ic_hpke::xwing::CIPHERTEXT_LEN];
                ic_hpke::xwing::encapsulate_derand(
                    kp.public().try_into().unwrap(),
                    eseed.as_slice().try_into().unwrap(),
                    &mut ct,
                    &mut shared,
                )
                .unwrap();
                ct.to_vec()
            }
            _ => unreachable!(),
        };

        // Transcribed CombineSecrets_OneStage(mode_psk = 0x01, shared, info, psk, psk_id).
        let mut secrets = length_prefixed(&psk);
        secrets.extend_from_slice(&length_prefixed(&shared));
        let mut ctx = vec![0x01u8];
        ctx.extend_from_slice(&length_prefixed(psk_id));
        ctx.extend_from_slice(&length_prefixed(info));
        let nk = aead.key_len();
        let nn = ic_hpke::NONCE_LEN;
        let nh = kdf.nh();
        let secret = lderive(kdf, &suite_id, &secrets, b"secret", &ctx, nk + nn + nh);
        let key = &secret[..nk];
        let base_nonce = &secret[nk..nk + nn];
        let exporter_secret = &secret[nk + nn..];

        let (enc, mut tx) =
            pq::setup_sender_psk_derand(suite, kp.public(), info, &psk, psk_id, &eseed).unwrap();
        assert_eq!(enc.as_bytes(), ct_kem.as_slice());
        let mut rx =
            pq::setup_receiver_psk(suite, enc.as_bytes(), &kp, info, &psk, psk_id).unwrap();

        let mut body = pt.to_vec();
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(aad, &mut body, &mut tag).unwrap();
        let (want_body, want_tag) = seal_ref(aead, key, base_nonce, aad, pt);
        assert_eq!(body, want_body, "{suite:?}: ciphertext");
        assert_eq!(tag, want_tag, "{suite:?}: tag");

        let mut opened = body.clone();
        rx.open_in_place(aad, &mut opened, &tag).unwrap();
        assert_eq!(opened.as_slice(), pt);

        for (ec, len) in [
            (&b""[..], 0usize),
            (&b""[..], 32),
            (&b"export-ctx"[..], 64),
            (&b"long"[..], 100),
        ] {
            let want_exp = lderive(kdf, &suite_id, exporter_secret, b"sec", ec, len);
            let mut tx_exp = vec![0u8; len];
            let mut rx_exp = vec![0u8; len];
            tx.export(ec, &mut tx_exp).unwrap();
            rx.export(ec, &mut rx_exp).unwrap();
            assert_eq!(tx_exp, want_exp, "{suite:?}: tx export len {len}");
            assert_eq!(rx_exp, want_exp, "{suite:?}: rx export len {len}");
        }

        // Flipping psk, psk_id, info, or mode changes ciphertext/tag and exports
        // and causes opening under original parameters to fail.
        let mut psk_flip = psk;
        psk_flip[0] ^= 0x01;
        let mut psk_id_flip = psk_id.to_vec();
        psk_id_flip[0] ^= 0x01;
        let mut info_flip = info.to_vec();
        info_flip[0] ^= 0x01;

        let mut ref_exp = [0u8; 32];
        tx.export(b"probe", &mut ref_exp).unwrap();

        type PskVariant<'a> = (&'static str, Option<(&'a [u8], &'a [u8])>, &'a [u8]);
        let variants: [PskVariant<'_>; 4] = [
            ("psk", Some((&psk_flip, psk_id)), info),
            ("psk_id", Some((&psk, &psk_id_flip)), info),
            ("info", Some((&psk, psk_id)), &info_flip),
            ("mode", None, info),
        ];
        for (label, psk_pair, alt_info) in variants {
            let (alt_enc, mut alt_tx) = match psk_pair {
                Some((p, pid)) => {
                    pq::setup_sender_psk_derand(suite, kp.public(), alt_info, p, pid, &eseed)
                        .unwrap()
                }
                None => pq::setup_sender_derand(suite, kp.public(), alt_info, &eseed).unwrap(),
            };
            let mut alt_body = pt.to_vec();
            let mut alt_tag = [0u8; TAG_LEN];
            alt_tx
                .seal_in_place(aad, &mut alt_body, &mut alt_tag)
                .unwrap();
            assert_ne!(
                (alt_body.as_slice(), alt_tag),
                (body.as_slice(), tag),
                "{suite:?} flip {label}"
            );

            let mut alt_exp = [0u8; 32];
            alt_tx.export(b"probe", &mut alt_exp).unwrap();
            assert_ne!(alt_exp, ref_exp, "{suite:?} export flip {label}");

            let mut orig_rx =
                pq::setup_receiver_psk(suite, alt_enc.as_bytes(), &kp, info, &psk, psk_id).unwrap();
            let err = orig_rx
                .open_in_place(aad, &mut alt_body, &alt_tag)
                .unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::AuthenticationFailed,
                "{suite:?} open flip {label}"
            );
        }

        // Shifting a byte across the psk_id/info boundary must produce distinct
        // outputs (proving lengthPrefixed is applied to both fields).
        let (enc_ab, mut tx_ab) =
            pq::setup_sender_psk_derand(suite, kp.public(), b"cd", &psk, b"ab", &eseed).unwrap();
        let (_, mut tx_a) =
            pq::setup_sender_psk_derand(suite, kp.public(), b"bcd", &psk, b"a", &eseed).unwrap();
        let mut ct_ab = pt.to_vec();
        let mut tag_ab = [0u8; TAG_LEN];
        tx_ab.seal_in_place(aad, &mut ct_ab, &mut tag_ab).unwrap();
        let mut ct_a = pt.to_vec();
        let mut tag_a = [0u8; TAG_LEN];
        tx_a.seal_in_place(aad, &mut ct_a, &mut tag_a).unwrap();
        assert_ne!((ct_ab.as_slice(), tag_ab), (ct_a.as_slice(), tag_a));
        let mut exp_ab = [0u8; 32];
        let mut exp_a = [0u8; 32];
        tx_ab.export(b"b", &mut exp_ab).unwrap();
        tx_a.export(b"b", &mut exp_a).unwrap();
        assert_ne!(exp_ab, exp_a);
        let mut rx_a =
            pq::setup_receiver_psk(suite, enc_ab.as_bytes(), &kp, b"bcd", &psk, b"a").unwrap();
        assert_eq!(
            rx_a.open_in_place(aad, &mut ct_ab, &tag_ab)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );
    }
}

/// Exact length boundaries for one-stage SHAKE inputs (`info`, `psk`, `psk_id`
/// capped at `u16::MAX = 65_535`) and `Context::export` across all four KDFs
/// (`255 * Nh` for HKDF-SHA256/SHA384; `65_535` for SHAKE128/SHAKE256).
#[test]
fn export_and_one_stage_input_length_boundaries() {
    let mut rng = Counter(91);

    // One-stage KDFs: 65_535 succeeds, 65_536 fails with InvalidLength.
    let ok_max = vec![0x42u8; u16::MAX as usize];
    let too_long = vec![0x42u8; u16::MAX as usize + 1];
    let psk32 = [0x11u8; 32];

    for (kem, kdf, aead) in [
        (PqKem::MlKem768P256, Kdf::Shake128, Aead::Aes256Gcm),
        (PqKem::XWing, Kdf::Shake256, Aead::ChaCha20Poly1305),
    ] {
        let suite = Suite::new(kem, kdf, aead);
        let kp = KeyPair::generate(kem, &mut rng).unwrap();
        let eseed = vec![0x55u8; kem.randomness_len()];

        // Max-length info (65_535) succeeds; 65_536 refused on sender and receiver.
        let (enc_info, mut tx_info) =
            pq::setup_sender_derand(suite, kp.public(), &ok_max, &eseed).unwrap();
        let mut rx_info = pq::setup_receiver(suite, enc_info.as_bytes(), &kp, &ok_max).unwrap();
        let mut m = *b"max info";
        let mut tag = [0u8; TAG_LEN];
        tx_info.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx_info.open_in_place(b"", &mut m, &tag).unwrap();
        assert_eq!(&m, b"max info");

        assert_eq!(
            pq::setup_sender_derand(suite, kp.public(), &too_long, &eseed)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: info 65_536 sender"
        );
        assert_eq!(
            pq::setup_receiver(suite, enc_info.as_bytes(), &kp, &too_long)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: info 65_536 receiver"
        );

        // Max-length psk (65_535) succeeds; 65_536 refused on sender and receiver.
        let (enc_psk, mut tx_psk) =
            pq::setup_sender_psk_derand(suite, kp.public(), b"", &ok_max, b"id", &eseed).unwrap();
        let mut rx_psk =
            pq::setup_receiver_psk(suite, enc_psk.as_bytes(), &kp, b"", &ok_max, b"id").unwrap();
        let mut m = *b"max psk";
        tx_psk.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx_psk.open_in_place(b"", &mut m, &tag).unwrap();
        assert_eq!(&m, b"max psk");

        assert_eq!(
            pq::setup_sender_psk_derand(suite, kp.public(), b"", &too_long, b"id", &eseed)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: psk 65_536 sender"
        );
        assert_eq!(
            pq::setup_receiver_psk(suite, enc_psk.as_bytes(), &kp, b"", &too_long, b"id")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: psk 65_536 receiver"
        );

        // Max-length psk_id (65_535) succeeds; 65_536 refused on sender and receiver.
        let (enc_pid, mut tx_pid) =
            pq::setup_sender_psk_derand(suite, kp.public(), b"", &psk32, &ok_max, &eseed).unwrap();
        let mut rx_pid =
            pq::setup_receiver_psk(suite, enc_pid.as_bytes(), &kp, b"", &psk32, &ok_max).unwrap();
        let mut m = *b"max pid";
        tx_pid.seal_in_place(b"", &mut m, &mut tag).unwrap();
        rx_pid.open_in_place(b"", &mut m, &tag).unwrap();
        assert_eq!(&m, b"max pid");

        assert_eq!(
            pq::setup_sender_psk_derand(suite, kp.public(), b"", &psk32, &too_long, &eseed)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: psk_id 65_536 sender"
        );
        assert_eq!(
            pq::setup_receiver_psk(suite, enc_pid.as_bytes(), &kp, b"", &psk32, &too_long)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: psk_id 65_536 receiver"
        );

        // Export at 0 and 65_535 bytes succeeds; 65_536 fails with InvalidLength.
        tx_info.export(b"empty", &mut []).unwrap();
        let mut tx_out = vec![0u8; kdf.max_export_len()];
        let mut rx_out = vec![0u8; kdf.max_export_len()];
        tx_info.export(b"max", &mut tx_out).unwrap();
        rx_info.export(b"max", &mut rx_out).unwrap();
        assert_eq!(tx_out, rx_out);
        let mut over = vec![0u8; kdf.max_export_len() + 1];
        assert_eq!(
            tx_info.export(b"max", &mut over).unwrap_err().kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: export 65_536"
        );
    }

    // Two-stage KDFs: 255 * Nh succeeds, 255 * Nh + 1 fails with InvalidLength.
    for (kem, kdf, aead) in [
        (PqKem::MlKem768P256, Kdf::Sha256, Aead::Aes128Gcm),
        (PqKem::MlKem1024P384, Kdf::Sha384, Aead::Aes256Gcm),
        (PqKem::MlKem1024P384, Kdf::Sha512, Aead::Aes256Gcm),
        (PqKem::XWing, Kdf::Sha512, Aead::ExportOnly),
    ] {
        let suite = Suite::new(kem, kdf, aead);
        let kp = KeyPair::generate(kem, &mut rng).unwrap();
        let (enc, tx) = pq::setup_sender(suite, kp.public(), b"", &mut rng).unwrap();
        let rx = pq::setup_receiver(suite, enc.as_bytes(), &kp, b"").unwrap();
        let max = 255 * kdf.nh();
        assert_eq!(max, kdf.max_export_len());
        let mut tx_out = vec![0u8; max];
        let mut rx_out = vec![0u8; max];
        tx.export(b"max", &mut tx_out).unwrap();
        rx.export(b"max", &mut rx_out).unwrap();
        assert_eq!(tx_out, rx_out);
        let mut over = vec![0u8; max + 1];
        assert_eq!(
            tx.export(b"max", &mut over).unwrap_err().kind(),
            ErrorKind::InvalidLength,
            "{kdf:?}: export 255 * Nh + 1"
        );
    }
}

/// Independent transcription of RFC 9180 §5.1 & §5.3 for `Kdf::Sha512`
/// (`0x0003`, `Nh = 64`) in Base and PSK modes with both `Aead::Aes256Gcm` and
/// `Aead::ExportOnly`, checking ciphertexts, tags, exports, and the exact
/// `255 * 64 = 16_320` export length boundary.
#[test]
fn pq_sha512_matches_rfc9180_transcription() {
    use ic_core::traits::{Aead as AeadTrait, Mac};
    use ic_mac::HmacSha512;

    let hmac = |key: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = HmacSha512::new(key).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().unwrap().to_vec()
    };
    let labeled_extract = |suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| -> Vec<u8> {
        let zeros = [0u8; 64];
        let s = if salt.is_empty() { &zeros[..] } else { salt };
        hmac(s, &[b"HPKE-v1", suite, label, ikm])
    };
    let labeled_expand =
        |suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: usize| -> Vec<u8> {
            let mut inp = (len as u16).to_be_bytes().to_vec();
            inp.extend_from_slice(b"HPKE-v1");
            inp.extend_from_slice(suite);
            inp.extend_from_slice(label);
            inp.extend_from_slice(info);
            let mut out = Vec::new();
            let mut prev = Vec::new();
            for c in 1u8.. {
                if out.len() >= len {
                    break;
                }
                prev = hmac(prk, &[&prev, &inp, &[c]]);
                out.extend_from_slice(&prev);
            }
            out.truncate(len);
            out
        };

    let seed = [0x33u8; 32];
    let info = b"pq-sha512-transcription-info";
    let psk = [0x8au8; 32];
    let psk_id = b"pq-sha512-psk-id";
    let aad = b"sha512-aad";
    let pt = b"HKDF-SHA512 HPKE payload";

    for kem in [PqKem::MlKem1024P384, PqKem::XWing] {
        let kp = KeyPair::from_private(kem, &seed).unwrap();
        let eseed = vec![0x47u8; kem.randomness_len()];
        let mut shared = [0u8; 32];
        let ct_kem = match kem {
            PqKem::MlKem1024P384 => {
                let mut ct = [0u8; ic_hpke::mlkem1024_p384::CIPHERTEXT_LEN];
                ic_hpke::mlkem1024_p384::encapsulate_derand(
                    kp.public().try_into().unwrap(),
                    eseed.as_slice().try_into().unwrap(),
                    &mut ct,
                    &mut shared,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::XWing => {
                let mut ct = [0u8; ic_hpke::xwing::CIPHERTEXT_LEN];
                ic_hpke::xwing::encapsulate_derand(
                    kp.public().try_into().unwrap(),
                    eseed.as_slice().try_into().unwrap(),
                    &mut ct,
                    &mut shared,
                )
                .unwrap();
                ct.to_vec()
            }
            _ => unreachable!(),
        };

        for aead in [Aead::Aes256Gcm, Aead::ExportOnly] {
            let suite = Suite::new(kem, Kdf::Sha512, aead);
            let suite_id = suite.suite_id();
            assert_eq!(&suite_id[6..8], &0x0003u16.to_be_bytes());
            assert_eq!(&suite_id[8..10], &aead.id().to_be_bytes());

            for (mode, p, pid) in [(0u8, &b""[..], &b""[..]), (1u8, &psk[..], &psk_id[..])] {
                let mut ksc = vec![mode];
                ksc.extend_from_slice(&labeled_extract(&suite_id, b"", b"psk_id_hash", pid));
                ksc.extend_from_slice(&labeled_extract(&suite_id, b"", b"info_hash", info));
                let secret = labeled_extract(&suite_id, &shared, b"secret", p);
                let exporter_secret = labeled_expand(&suite_id, &secret, b"exp", &ksc, 64);

                let (enc, mut tx, mut rx) = if mode == 0 {
                    let (enc, tx) =
                        pq::setup_sender_derand(suite, kp.public(), info, &eseed).unwrap();
                    let rx = pq::setup_receiver(suite, enc.as_bytes(), &kp, info).unwrap();
                    (enc, tx, rx)
                } else {
                    let (enc, tx) =
                        pq::setup_sender_psk_derand(suite, kp.public(), info, p, pid, &eseed)
                            .unwrap();
                    let rx =
                        pq::setup_receiver_psk(suite, enc.as_bytes(), &kp, info, p, pid).unwrap();
                    (enc, tx, rx)
                };
                assert_eq!(enc.as_bytes(), ct_kem.as_slice());

                if !aead.is_export_only() {
                    let key = labeled_expand(&suite_id, &secret, b"key", &ksc, 32);
                    let base_nonce = labeled_expand(&suite_id, &secret, b"base_nonce", &ksc, 12);
                    for seq in 0u64..3 {
                        let mut nonce = base_nonce.clone();
                        for (n, s) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
                            *n ^= s;
                        }
                        let mut body = pt.to_vec();
                        let mut tag = [0u8; TAG_LEN];
                        tx.seal_in_place(aad, &mut body, &mut tag).unwrap();

                        let mut want_body = pt.to_vec();
                        let mut want_tag = [0u8; TAG_LEN];
                        ic_cipher::Aes256Gcm::new(&key)
                            .unwrap()
                            .seal_detached(&nonce, aad, &mut want_body, &mut want_tag)
                            .unwrap();
                        assert_eq!(body, want_body, "{suite:?} mode={mode} seq={seq}: ct");
                        assert_eq!(tag, want_tag, "{suite:?} mode={mode} seq={seq}: tag");

                        rx.open_in_place(aad, &mut body, &tag).unwrap();
                        assert_eq!(body.as_slice(), pt);
                    }
                }

                for (ec, len) in [
                    (&b""[..], 0usize),
                    (&b""[..], 32),
                    (&b"sha512-exp"[..], 64),
                    (&b"sha512-long"[..], 192),
                ] {
                    let want = labeled_expand(&suite_id, &exporter_secret, b"sec", ec, len);
                    let mut tx_exp = vec![0u8; len];
                    let mut rx_exp = vec![0u8; len];
                    tx.export(ec, &mut tx_exp).unwrap();
                    rx.export(ec, &mut rx_exp).unwrap();
                    assert_eq!(tx_exp, want, "{suite:?} mode={mode} export len={len}");
                    assert_eq!(rx_exp, want, "{suite:?} mode={mode} export len={len}");
                }

                assert_eq!(Kdf::Sha512.max_export_len(), 16_320);
                let mut exact_max = vec![0u8; 16_320];
                tx.export(b"boundary", &mut exact_max).unwrap();
                let mut rx_max = vec![0u8; 16_320];
                rx.export(b"boundary", &mut rx_max).unwrap();
                assert_eq!(exact_max, rx_max);
                let mut over = vec![0u8; 16_321];
                assert_eq!(
                    tx.export(b"boundary", &mut over).unwrap_err().kind(),
                    ErrorKind::InvalidLength
                );
            }
        }
    }
}

/// Independent transcription of RFC 9180 §5.1/§5.3 (two-stage) and
/// `draft-ietf-hpke-hpke-06` §5.1 (one-stage) for `Aead::ExportOnly` (`0xFFFF`)
/// across all six PQ KEMs and all five KDFs (`Sha256`, `Sha384`, `Sha512`,
/// `Shake128`, `Shake256`) in Base and PSK modes, plus domain-separation checks
/// against all concrete AEADs and against the one-stage `Nk + Nn + Nh` slice.
#[test]
fn pq_export_only_matches_spec_across_all_kems_and_kdfs() {
    use ic_core::traits::{Mac, Xof};
    use ic_mac::{HmacSha256, HmacSha384, HmacSha512};

    fn hmac(kdf: Kdf, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match kdf {
            Kdf::Sha256 => {
                let mut m = HmacSha256::new(key).unwrap();
                for p in parts {
                    m.update(p);
                }
                m.finalize().unwrap().to_vec()
            }
            Kdf::Sha384 => {
                let mut m = HmacSha384::new(key).unwrap();
                for p in parts {
                    m.update(p);
                }
                m.finalize().unwrap().to_vec()
            }
            Kdf::Sha512 => {
                let mut m = HmacSha512::new(key).unwrap();
                for p in parts {
                    m.update(p);
                }
                m.finalize().unwrap().to_vec()
            }
            _ => unreachable!(),
        }
    }

    fn lextract(kdf: Kdf, suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zeros = [0u8; 64];
        let s = if salt.is_empty() {
            &zeros[..kdf.nh()]
        } else {
            salt
        };
        hmac(kdf, s, &[b"HPKE-v1", suite, label, ikm])
    }

    fn lexpand(
        kdf: Kdf,
        suite: &[u8],
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let mut inp = (len as u16).to_be_bytes().to_vec();
        inp.extend_from_slice(b"HPKE-v1");
        inp.extend_from_slice(suite);
        inp.extend_from_slice(label);
        inp.extend_from_slice(info);
        let mut out = Vec::new();
        let mut prev = Vec::new();
        for c in 1u8.. {
            if out.len() >= len {
                break;
            }
            prev = hmac(kdf, prk, &[&prev, &inp, &[c]]);
            out.extend_from_slice(&prev);
        }
        out.truncate(len);
        out
    }

    fn lp(x: &[u8]) -> Vec<u8> {
        let mut out = (x.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }

    fn lderive(kdf: Kdf, suite: &[u8], ikm: &[u8], label: &[u8], ctx: &[u8], l: usize) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(ikm);
        msg.extend_from_slice(b"HPKE-v1");
        msg.extend_from_slice(suite);
        msg.extend_from_slice(&(label.len() as u16).to_be_bytes());
        msg.extend_from_slice(label);
        msg.extend_from_slice(&(l as u16).to_be_bytes());
        msg.extend_from_slice(ctx);
        let mut out = vec![0u8; l];
        match kdf {
            Kdf::Shake128 => {
                let mut x = ic_hash::Shake128::default();
                x.update(&msg);
                x.finalize_xof(&mut out).unwrap();
            }
            Kdf::Shake256 => {
                let mut x = ic_hash::Shake256::default();
                x.update(&msg);
                x.finalize_xof(&mut out).unwrap();
            }
            _ => unreachable!(),
        }
        out
    }

    fn raw_encap(kem: PqKem, pk: &[u8], eseed: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let mut ss = [0u8; 32];
        let ct = match kem {
            PqKem::MlKem1024P384 => {
                let mut ct = [0u8; ic_hpke::mlkem1024_p384::CIPHERTEXT_LEN];
                ic_hpke::mlkem1024_p384::encapsulate_derand(
                    pk.try_into().unwrap(),
                    eseed.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::MlKem768P256 => {
                let mut ct = [0u8; ic_hpke::mlkem768_p256::CIPHERTEXT_LEN];
                ic_hpke::mlkem768_p256::encapsulate_derand(
                    pk.try_into().unwrap(),
                    eseed.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::XWing => {
                let mut ct = [0u8; ic_hpke::xwing::CIPHERTEXT_LEN];
                ic_hpke::xwing::encapsulate_derand(
                    pk.try_into().unwrap(),
                    eseed.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::MlKem1024 => {
                let mut ct = [0u8; ic_mlkem::kem1024::CIPHERTEXT_LEN];
                ic_mlkem::MlKem1024::encapsulate_deterministic(
                    eseed.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::MlKem768 => {
                let mut ct = [0u8; ic_mlkem::kem::CIPHERTEXT_LEN];
                ic_mlkem::MlKem768::encapsulate_deterministic(
                    eseed.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            PqKem::MlKem512 => {
                let mut ct = [0u8; ic_mlkem::kem512::CIPHERTEXT_LEN];
                ic_mlkem::MlKem512::encapsulate_deterministic(
                    eseed.try_into().unwrap(),
                    pk.try_into().unwrap(),
                    &mut ct,
                    &mut ss,
                )
                .unwrap();
                ct.to_vec()
            }
            _ => unreachable!(),
        };
        (ct, ss)
    }

    let info = b"pq-export-only-info";
    let psk = [0x5cu8; 32];
    let psk_id = b"pq-export-only-psk";

    let all_kems = [
        PqKem::MlKem1024P384,
        PqKem::MlKem768P256,
        PqKem::XWing,
        PqKem::MlKem1024,
        PqKem::MlKem768,
        PqKem::MlKem512,
    ];
    let all_kdfs = [
        Kdf::Sha256,
        Kdf::Sha384,
        Kdf::Sha512,
        Kdf::Shake128,
        Kdf::Shake256,
    ];

    for kem in all_kems {
        let seed = vec![0x24u8; kem.private_key_len()];
        let eseed = vec![0x63u8; kem.randomness_len()];
        let kp = KeyPair::from_private(kem, &seed).unwrap();
        let (want_enc, shared) = raw_encap(kem, kp.public(), &eseed);

        for kdf in all_kdfs {
            let suite = Suite::new(kem, kdf, Aead::ExportOnly);
            let suite_id = suite.suite_id();
            assert_eq!(&suite_id[8..10], &[0xFF, 0xFF]);

            for (mode, p, pid) in [(0u8, &b""[..], &b""[..]), (1u8, &psk[..], &psk_id[..])] {
                let (enc, tx, rx) = if mode == 0 {
                    let (enc, tx) =
                        pq::setup_sender_derand(suite, kp.public(), info, &eseed).unwrap();
                    let rx = pq::setup_receiver(suite, enc.as_bytes(), &kp, info).unwrap();
                    (enc, tx, rx)
                } else {
                    let (enc, tx) =
                        pq::setup_sender_psk_derand(suite, kp.public(), info, p, pid, &eseed)
                            .unwrap();
                    let rx =
                        pq::setup_receiver_psk(suite, enc.as_bytes(), &kp, info, p, pid).unwrap();
                    (enc, tx, rx)
                };
                assert_eq!(enc.as_bytes(), want_enc.as_slice());
                assert_eq!(tx.aead(), Aead::ExportOnly);
                assert_eq!(rx.aead(), Aead::ExportOnly);

                let exporter_secret = if kdf.is_one_stage() {
                    let mut secrets = lp(p);
                    secrets.extend_from_slice(&lp(&shared));
                    let mut ctx = vec![mode];
                    ctx.extend_from_slice(&lp(pid));
                    ctx.extend_from_slice(&lp(info));
                    let exp_sec = lderive(kdf, &suite_id, &secrets, b"secret", &ctx, kdf.nh());
                    // Confirm L = Nh differs from taking the suffix of L = 32 + 12 + Nh.
                    let wrong_full = lderive(
                        kdf,
                        &suite_id,
                        &secrets,
                        b"secret",
                        &ctx,
                        32 + ic_hpke::NONCE_LEN + kdf.nh(),
                    );
                    assert_ne!(
                        exp_sec.as_slice(),
                        &wrong_full[32 + ic_hpke::NONCE_LEN..],
                        "{suite:?} mode={mode}: one-stage L=Nh must differ from Nk+Nn+Nh slice"
                    );
                    exp_sec
                } else {
                    let mut ksc = vec![mode];
                    ksc.extend_from_slice(&lextract(kdf, &suite_id, b"", b"psk_id_hash", pid));
                    ksc.extend_from_slice(&lextract(kdf, &suite_id, b"", b"info_hash", info));
                    let secret = lextract(kdf, &suite_id, &shared, b"secret", p);
                    lexpand(kdf, &suite_id, &secret, b"exp", &ksc, kdf.nh())
                };

                for (ec, len) in [(&b""[..], 0usize), (&b"ctx"[..], 32), (&b"wide"[..], 96)] {
                    let want = if kdf.is_one_stage() {
                        lderive(kdf, &suite_id, &exporter_secret, b"sec", ec, len)
                    } else {
                        lexpand(kdf, &suite_id, &exporter_secret, b"sec", ec, len)
                    };
                    let mut got_tx = vec![0u8; len];
                    let mut got_rx = vec![0u8; len];
                    tx.export(ec, &mut got_tx).unwrap();
                    rx.export(ec, &mut got_rx).unwrap();
                    assert_eq!(got_tx, want, "{suite:?} mode={mode} len={len} tx");
                    assert_eq!(got_rx, want, "{suite:?} mode={mode} len={len} rx");
                }

                // Domain separation: ExportOnly (0xFFFF) differs from concrete AEADs.
                let mut exp_only = [0u8; 32];
                tx.export(b"sep", &mut exp_only).unwrap();
                for other_aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
                    let other_suite = Suite::new(kem, kdf, other_aead);
                    let (_, other_tx) = if mode == 0 {
                        pq::setup_sender_derand(other_suite, kp.public(), info, &eseed).unwrap()
                    } else {
                        pq::setup_sender_psk_derand(other_suite, kp.public(), info, p, pid, &eseed)
                            .unwrap()
                    };
                    let mut other_val = [0u8; 32];
                    other_tx.export(b"sep", &mut other_val).unwrap();
                    assert_ne!(
                        exp_only, other_val,
                        "{suite:?} mode={mode}: ExportOnly must differ from {other_aead:?}"
                    );
                }
            }
        }
    }
}

/// Every `pq::seal*` and `pq::open*` single-shot helper refuses
/// `Aead::ExportOnly` upfront with `InvalidParameter` before drawing randomness
/// or running KEM work, and wipes `in_out` on `open*_in_place`. Context-level
/// `seal*` and `open*` also refuse `ExportOnly` without advancing `sequence`.
#[test]
fn pq_export_only_refuses_seal_and_open_before_rng_or_kem() {
    struct PanicRng;
    impl ic_core::traits::RandomSource for PanicRng {
        fn fill(&mut self, _out: &mut [u8]) -> ic_core::Result<()> {
            panic!("RNG must not be called for ExportOnly seal");
        }
    }

    let mut rng = Counter(31);
    let key = KeyPair::generate(PqKem::MlKem1024P384, &mut rng).unwrap();
    let other_key = KeyPair::generate(PqKem::XWing, &mut rng).unwrap();
    let psk = [0x99u8; 32];
    let psk_id = b"export-only-psk-id";

    for (kem, kdf) in [
        (PqKem::MlKem1024P384, Kdf::Sha512),
        (PqKem::MlKem768P256, Kdf::Shake128),
        (PqKem::XWing, Kdf::Shake256),
    ] {
        let suite = Suite::new(kem, kdf, Aead::ExportOnly);
        let mut panic_rng = PanicRng;

        // Single-shot seal_in_place and seal_psk_in_place refuse BEFORE RNG or
        // KEM validation (even with empty public key).
        let mut body = [0xCCu8; 20];
        let mut tag = [0x33u8; TAG_LEN];
        assert_eq!(
            pq::seal_in_place(
                suite,
                b"",
                b"info",
                b"aad",
                &mut body,
                &mut tag,
                &mut panic_rng
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidParameter,
            "{suite:?}: seal_in_place"
        );
        assert_eq!(
            pq::seal_psk_in_place(
                suite,
                b"",
                b"info",
                &psk,
                psk_id,
                b"aad",
                &mut body,
                &mut tag,
                &mut panic_rng
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidParameter,
            "{suite:?}: seal_psk_in_place"
        );

        // Single-shot open_in_place and open_psk_in_place refuse with
        // InvalidParameter (NOT AuthenticationFailed) and wipe `in_out`, even
        // with empty `enc` and a mismatched key.
        let mut buf = [0xEEu8; 20];
        assert_eq!(
            pq::open_in_place(suite, &other_key, b"", b"info", b"aad", &mut buf, &tag)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter,
            "{suite:?}: open_in_place"
        );
        assert!(
            buf.iter().all(|&b| b == 0),
            "{suite:?}: open_in_place must wipe in_out"
        );

        let mut buf_psk = [0xDDu8; 20];
        assert_eq!(
            pq::open_psk_in_place(
                suite,
                &other_key,
                b"",
                b"info",
                &psk,
                psk_id,
                b"aad",
                &mut buf_psk,
                &tag
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidParameter,
            "{suite:?}: open_psk_in_place"
        );
        assert!(
            buf_psk.iter().all(|&b| b == 0),
            "{suite:?}: open_psk_in_place must wipe in_out"
        );

        #[cfg(feature = "std")]
        {
            assert_eq!(
                pq::seal(suite, b"", b"info", b"aad", b"pt", &mut panic_rng)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidParameter,
                "{suite:?}: seal"
            );
            assert_eq!(
                pq::seal_psk(
                    suite,
                    b"",
                    b"info",
                    &psk,
                    psk_id,
                    b"aad",
                    b"pt",
                    &mut panic_rng
                )
                .unwrap_err()
                .kind(),
                ErrorKind::InvalidParameter,
                "{suite:?}: seal_psk"
            );
            // Both empty (< TAG_LEN) and full (>= TAG_LEN) ciphertexts report InvalidParameter.
            for ct in [&b""[..], &[0x44u8; 32][..]] {
                assert_eq!(
                    pq::open(suite, &other_key, b"", b"info", b"aad", ct)
                        .unwrap_err()
                        .kind(),
                    ErrorKind::InvalidParameter,
                    "{suite:?}: open len={}",
                    ct.len()
                );
                assert_eq!(
                    pq::open_psk(suite, &other_key, b"", b"info", &psk, psk_id, b"aad", ct)
                        .unwrap_err()
                        .kind(),
                    ErrorKind::InvalidParameter,
                    "{suite:?}: open_psk len={}",
                    ct.len()
                );
            }
        }
    }

    // Context-level seal/open refusals on PQ ExportOnly contexts (two-stage + one-stage).
    for (kem, kdf, kp) in [
        (PqKem::MlKem1024P384, Kdf::Sha512, &key),
        (PqKem::XWing, Kdf::Shake256, &other_key),
    ] {
        let suite = Suite::new(kem, kdf, Aead::ExportOnly);
        let (enc, mut tx) = pq::setup_sender(suite, kp.public(), b"i", &mut rng).unwrap();
        let mut rx = pq::setup_receiver(suite, enc.as_bytes(), kp, b"i").unwrap();
        for ctx in [&mut tx, &mut rx] {
            let mut m = [0xABu8; 16];
            let mut tag = [0u8; TAG_LEN];
            assert_eq!(
                ctx.seal_in_place(b"a", &mut m, &mut tag)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidParameter
            );
            assert_eq!(ctx.sequence(), 0);
            assert_eq!(
                ctx.open_in_place(b"a", &mut m, &tag).unwrap_err().kind(),
                ErrorKind::InvalidParameter
            );
            assert!(m.iter().all(|&b| b == 0));
            assert_eq!(ctx.sequence(), 0);
            #[cfg(feature = "std")]
            {
                assert_eq!(
                    ctx.seal(b"a", b"pt").unwrap_err().kind(),
                    ErrorKind::InvalidParameter
                );
                assert_eq!(
                    ctx.open(b"a", b"").unwrap_err().kind(),
                    ErrorKind::InvalidParameter
                );
                assert_eq!(
                    ctx.open(b"a", &[0u8; 32]).unwrap_err().kind(),
                    ErrorKind::InvalidParameter
                );
                assert_eq!(ctx.sequence(), 0);
            }
        }
    }
}
