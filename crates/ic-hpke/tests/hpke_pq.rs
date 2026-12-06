//! HPKE with post-quantum and hybrid KEMs against draft-ietf-hpke-pq-05's
//! published test vectors.
//!
//! `data/hpke-pq-05-vectors.json` holds four of the thirteen entries of the
//! draft's `hpke-pq-test-vectors.json`, from https://github.com/hpkewg/hpke-pq
//! at tag `draft-ietf-hpke-pq-05` (commit
//! 6433c8fce0b8b749dfc86c1095081a88698ccfab; the file's SHA-256 is
//! `35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c`), each
//! entry copied whole and unchanged: appendix A.3 (ML-KEM-1024, HKDF-SHA384,
//! AES-256-GCM), A.5 (X-Wing, HKDF-SHA256, ChaCha20-Poly1305), A.6
//! (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) and A.13 (ML-KEM-1024,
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
fn the_file_holds_the_four_appendix_entries() {
    let ids: Vec<_> = vectors()
        .iter()
        .map(|v| (v.kem_id, v.kdf_id, v.aead_id))
        .collect();
    assert_eq!(
        ids,
        [
            (0x0042, 0x0002, 0x0002), // A.3
            (0x647A, 0x0001, 0x0003), // A.5
            (0x0051, 0x0002, 0x0002), // A.6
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

/// Appendix A.3: ML-KEM-1024, HKDF-SHA384, AES-256-GCM.
#[test]
fn a3_mlkem1024_hkdf_sha384_aes256gcm() {
    end_to_end(PqKem::MlKem1024, Kdf::Sha384, Aead::Aes256Gcm);
}

/// Appendix A.5: X-Wing, HKDF-SHA256, ChaCha20-Poly1305.
#[test]
fn a5_xwing_hkdf_sha256_chacha20poly1305() {
    end_to_end(PqKem::XWing, Kdf::Sha256, Aead::ChaCha20Poly1305);
}

/// Appendix A.13: ML-KEM-1024 with TurboSHAKE256 (`0x0013`), which this
/// crate does not implement. Its KEM half does not depend on the KDF and is
/// checked: `DeriveKeyPair`, the encapsulation and both shared secrets.
#[test]
fn a13_kem_half_only() {
    let v = vector(0x0042, 0x0013, 0x0001);
    assert_eq!(
        Kdf::from_id(0x0013),
        None,
        "TurboSHAKE256 is not implemented"
    );
    let recipient = KeyPair::derive(PqKem::MlKem1024, &v.ikm_r).unwrap();
    assert_eq!(recipient.private_key(), v.sk_rm.as_slice(), "skRm");
    assert_eq!(recipient.public(), v.pk_rm.as_slice(), "pkRm");
    let (sent, got, ct) = kem_shared_secrets(PqKem::MlKem1024, &v);
    assert_eq!(ct, v.enc, "enc");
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
    for kem in [PqKem::MlKem1024P384, PqKem::MlKem1024, PqKem::XWing] {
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

fn suites() -> [Suite; 3] {
    [
        Suite::CNSA,
        Suite::new(PqKem::MlKem1024, Kdf::Sha384, Aead::Aes256Gcm),
        Suite::new(PqKem::XWing, Kdf::Sha256, Aead::ChaCha20Poly1305),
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
