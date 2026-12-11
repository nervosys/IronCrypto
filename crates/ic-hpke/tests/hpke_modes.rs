//! RFC 9180 PSK, Auth and AuthPSK modes across DHKEM(X25519), DHKEM(P-256)
//! and DHKEM(P-384).
//!
//! `data/rfc9180-modes-vectors.json` holds all 18 mode 1 (PSK), mode 2 (Auth)
//! and mode 3 (AuthPSK) entries for KEMs `0x0010` (P-256) and `0x0020`
//! (X25519) with KDF `0x0001` (HKDF-SHA256) across all three AEADs
//! (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305) from the official CFRG
//! `test-vectors.json` (SHA-256
//! `61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6`), of
//! which 12 also appear verbatim in RFC 9180 Appendix A (`rfc9180.txt`,
//! SHA-256 `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`).
//! Each entry keeps its first four encryptions and all three exports.
//!
//! No published RFC 9180 or CFRG vector uses P-384, so P-384's PSK, Auth and
//! AuthPSK modes are checked against an independent in-test transcription of
//! RFC 9180 §4.1 (`AuthEncap`) and §5.1 (`KeySchedule`) over `ic_ec::p384`,
//! `ic_mac::HmacSha384` and `ic_cipher::Aes256Gcm`, plus round-trip and rule
//! checks through both in-memory keys and external `DhPrivate` adapters.
#![cfg(not(ic_approved_only))]

use ic_core::traits::{Aead as AeadTrait, KeyAgreement, Mac};
use ic_core::ErrorKind;
use ic_hpke::{self as hpke, p256, p384, Aead, Context, DhPrivate, Kem, TAG_LEN};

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
    mode: u8,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    info: Vec<u8>,
    ikm_r: Vec<u8>,
    ikm_e: Vec<u8>,
    ikm_s: Option<Vec<u8>>,
    sk_rm: Vec<u8>,
    sk_em: Vec<u8>,
    sk_sm: Option<Vec<u8>>,
    pk_rm: Vec<u8>,
    pk_em: Vec<u8>,
    pk_sm: Option<Vec<u8>>,
    psk: Option<Vec<u8>>,
    psk_id: Option<Vec<u8>>,
    enc: Vec<u8>,
    base_nonce: Vec<u8>,
    encryptions: Vec<Encryption>,
    exports: Vec<Export>,
}

fn vectors() -> Vec<Vector> {
    let text = include_str!("data/rfc9180-modes-vectors.json");
    let json = ic_json::parse(text).expect("json");
    let field = |v: &ic_json::Json, k: &str| hex(v.get(k).and_then(|x| x.as_str()).expect(k));
    let opt_field = |v: &ic_json::Json, k: &str| v.get(k).and_then(|x| x.as_str()).map(hex);
    let int = |v: &ic_json::Json, k: &str| v.get(k).and_then(|x| x.as_i64()).expect(k);

    json.as_array()
        .expect("array")
        .iter()
        .map(|v| Vector {
            mode: int(v, "mode") as u8,
            kem_id: int(v, "kem_id") as u16,
            kdf_id: int(v, "kdf_id") as u16,
            aead_id: int(v, "aead_id") as u16,
            info: field(v, "info"),
            ikm_r: field(v, "ikmR"),
            ikm_e: field(v, "ikmE"),
            ikm_s: opt_field(v, "ikmS"),
            sk_rm: field(v, "skRm"),
            sk_em: field(v, "skEm"),
            sk_sm: opt_field(v, "skSm"),
            pk_rm: field(v, "pkRm"),
            pk_em: field(v, "pkEm"),
            pk_sm: opt_field(v, "pkSm"),
            psk: opt_field(v, "psk"),
            psk_id: opt_field(v, "psk_id"),
            enc: field(v, "enc"),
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
        })
        .collect()
}

/// An external `DhPrivate` adapter that talks straight to `ic_ec`, sharing
/// nothing with `ic_hpke`'s `KeyPair` types, to exercise the hardware-key path
/// (`setup_receiver_*_with`).
struct ExternalDh {
    kem: Kem,
    private: Vec<u8>,
    public: Vec<u8>,
}

impl ExternalDh {
    fn new(kem: Kem, private: &[u8]) -> Self {
        let mut public = vec![0u8; kem.public_key_len()];
        match kem {
            Kem::X25519Sha256 => ic_ec::X25519::public_key(private, &mut public).unwrap(),
            Kem::P256Sha256 => ic_ec::p256::EcdhP256::public_key(private, &mut public).unwrap(),
            Kem::P384Sha384 => ic_ec::p384::EcdhP384::public_key(private, &mut public).unwrap(),
            other => panic!("unexpected kem {other:?}"),
        }
        Self {
            kem,
            private: private.to_vec(),
            public,
        }
    }
}

impl DhPrivate for ExternalDh {
    fn kem(&self) -> Kem {
        self.kem
    }

    fn public_key(&self, out: &mut [u8]) -> ic_core::Result<usize> {
        out[..self.public.len()].copy_from_slice(&self.public);
        Ok(self.public.len())
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> ic_core::Result<usize> {
        let n = self.kem.dh_len();
        match self.kem {
            Kem::X25519Sha256 => ic_ec::X25519::agree(&self.private, peer_public, &mut out[..n])?,
            Kem::P256Sha256 => {
                ic_ec::p256::EcdhP256::agree(&self.private, peer_public, &mut out[..n])?
            }
            Kem::P384Sha384 => {
                ic_ec::p384::EcdhP384::agree(&self.private, peer_public, &mut out[..n])?
            }
            other => panic!("unexpected kem {other:?}"),
        }
        Ok(n)
    }
}

fn check_contexts(v: &Vector, mut tx: Context, mut rx: Context, mut ext: Context) {
    let label = format!(
        "kem={:#06x} aead={:#06x} mode={}",
        v.kem_id, v.aead_id, v.mode
    );
    for (i, e) in v.encryptions.iter().enumerate() {
        let mut want_nonce = v.base_nonce.clone();
        for (n, s) in want_nonce[4..].iter_mut().zip((i as u64).to_be_bytes()) {
            *n ^= s;
        }
        assert_eq!(e.nonce, want_nonce, "{label} seq {i}: nonce");
        assert_eq!(tx.sequence(), i as u64);

        let mut body = e.pt.clone();
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(&e.aad, &mut body, &mut tag).unwrap();
        let (want_body, want_tag) = e.ct.split_at(e.ct.len() - TAG_LEN);
        assert_eq!(body.as_slice(), want_body, "{label} seq {i}: ciphertext");
        assert_eq!(tag.as_slice(), want_tag, "{label} seq {i}: tag");

        for (side, ctx) in [("in-memory", &mut rx), ("DhPrivate", &mut ext)] {
            let mut opened = body.clone();
            ctx.open_in_place(&e.aad, &mut opened, &tag).unwrap();
            assert_eq!(opened, e.pt, "{label} seq {i}: opened ({side})");
        }
    }
    for (i, x) in v.exports.iter().enumerate() {
        for (side, ctx) in [("sender", &tx), ("in-memory", &rx), ("DhPrivate", &ext)] {
            let mut out = vec![0u8; x.len];
            ctx.export(&x.context, &mut out).unwrap();
            assert_eq!(out, x.value, "{label} export {i} ({side})");
        }
    }
}

/// Every CFRG mode 1/2/3 vector for X25519 (0x0020) and P-256 (0x0010) across
/// AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305: 18 vectors in all.
#[test]
fn cfrg_rfc9180_modes_vectors_hold() {
    let all = vectors();
    assert_eq!(all.len(), 18, "2 KEMs x 3 AEADs x 3 modes");
    let mut x25519_count = 0;
    let mut p256_count = 0;

    for v in &all {
        assert_eq!(v.kdf_id, 0x0001);
        let aead = Aead::from_id(v.aead_id).expect("aead");
        match v.kem_id {
            0x0020 => {
                x25519_count += 1;
                let recipient = hpke::KeyPair::derive(&v.ikm_r).unwrap();
                let ephemeral = hpke::KeyPair::derive(&v.ikm_e).unwrap();
                assert_eq!(recipient.public(), v.pk_rm.as_slice());
                assert_eq!(ephemeral.public(), v.pk_em.as_slice());
                assert_eq!(
                    hpke::KeyPair::from_private(&v.sk_rm).unwrap().public(),
                    v.pk_rm.as_slice()
                );
                assert_eq!(
                    hpke::KeyPair::from_private(&v.sk_em).unwrap().public(),
                    v.pk_em.as_slice()
                );
                let ext_key = ExternalDh::new(Kem::X25519Sha256, &v.sk_rm);
                let (enc, tx, rx, ext) = match v.mode {
                    1 => {
                        let psk = v.psk.as_deref().unwrap();
                        let psk_id = v.psk_id.as_deref().unwrap();
                        let (enc, tx) = hpke::setup_sender_psk_with_ephemeral(
                            &v.pk_rm, &v.info, psk, psk_id, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx =
                            hpke::setup_receiver_psk(&enc, &recipient, &v.info, psk, psk_id, aead)
                                .unwrap();
                        let ext = hpke::setup_receiver_psk_with(
                            &enc, &ext_key, &v.info, psk, psk_id, aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    2 => {
                        let sender = hpke::KeyPair::derive(v.ikm_s.as_deref().unwrap()).unwrap();
                        assert_eq!(sender.public(), v.pk_sm.as_deref().unwrap());
                        assert_eq!(
                            hpke::KeyPair::from_private(v.sk_sm.as_deref().unwrap())
                                .unwrap()
                                .public(),
                            v.pk_sm.as_deref().unwrap()
                        );
                        let (enc, tx) = hpke::setup_sender_auth_with_ephemeral(
                            &v.pk_rm, &v.info, &sender, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx = hpke::setup_receiver_auth(
                            &enc,
                            &recipient,
                            &v.info,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        let ext = hpke::setup_receiver_auth_with(
                            &enc,
                            &ext_key,
                            &v.info,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    3 => {
                        let psk = v.psk.as_deref().unwrap();
                        let psk_id = v.psk_id.as_deref().unwrap();
                        let sender = hpke::KeyPair::derive(v.ikm_s.as_deref().unwrap()).unwrap();
                        assert_eq!(sender.public(), v.pk_sm.as_deref().unwrap());
                        assert_eq!(
                            hpke::KeyPair::from_private(v.sk_sm.as_deref().unwrap())
                                .unwrap()
                                .public(),
                            v.pk_sm.as_deref().unwrap()
                        );
                        let (enc, tx) = hpke::setup_sender_auth_psk_with_ephemeral(
                            &v.pk_rm, &v.info, psk, psk_id, &sender, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx = hpke::setup_receiver_auth_psk(
                            &enc,
                            &recipient,
                            &v.info,
                            psk,
                            psk_id,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        let ext = hpke::setup_receiver_auth_psk_with(
                            &enc,
                            &ext_key,
                            &v.info,
                            psk,
                            psk_id,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    other => panic!("unexpected mode {other}"),
                };
                assert_eq!(enc.as_slice(), v.enc.as_slice());
                check_contexts(v, tx, rx, ext);
            }
            0x0010 => {
                p256_count += 1;
                let recipient = p256::KeyPair::derive(&v.ikm_r).unwrap();
                let ephemeral = p256::KeyPair::derive(&v.ikm_e).unwrap();
                assert_eq!(recipient.public(), v.pk_rm.as_slice());
                assert_eq!(ephemeral.public(), v.pk_em.as_slice());
                assert_eq!(
                    p256::KeyPair::from_private(&v.sk_rm).unwrap().public(),
                    v.pk_rm.as_slice()
                );
                assert_eq!(
                    p256::KeyPair::from_private(&v.sk_em).unwrap().public(),
                    v.pk_em.as_slice()
                );
                let ext_key = ExternalDh::new(Kem::P256Sha256, &v.sk_rm);
                let (enc, tx, rx, ext) = match v.mode {
                    1 => {
                        let psk = v.psk.as_deref().unwrap();
                        let psk_id = v.psk_id.as_deref().unwrap();
                        let (enc, tx) = p256::setup_sender_psk_with_ephemeral(
                            &v.pk_rm, &v.info, psk, psk_id, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx =
                            p256::setup_receiver_psk(&enc, &recipient, &v.info, psk, psk_id, aead)
                                .unwrap();
                        let ext = hpke::setup_receiver_psk_with(
                            &enc, &ext_key, &v.info, psk, psk_id, aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    2 => {
                        let sender = p256::KeyPair::derive(v.ikm_s.as_deref().unwrap()).unwrap();
                        assert_eq!(sender.public(), v.pk_sm.as_deref().unwrap());
                        assert_eq!(
                            p256::KeyPair::from_private(v.sk_sm.as_deref().unwrap())
                                .unwrap()
                                .public(),
                            v.pk_sm.as_deref().unwrap()
                        );
                        let (enc, tx) = p256::setup_sender_auth_with_ephemeral(
                            &v.pk_rm, &v.info, &sender, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx = p256::setup_receiver_auth(
                            &enc,
                            &recipient,
                            &v.info,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        let ext = hpke::setup_receiver_auth_with(
                            &enc,
                            &ext_key,
                            &v.info,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    3 => {
                        let psk = v.psk.as_deref().unwrap();
                        let psk_id = v.psk_id.as_deref().unwrap();
                        let sender = p256::KeyPair::derive(v.ikm_s.as_deref().unwrap()).unwrap();
                        assert_eq!(sender.public(), v.pk_sm.as_deref().unwrap());
                        assert_eq!(
                            p256::KeyPair::from_private(v.sk_sm.as_deref().unwrap())
                                .unwrap()
                                .public(),
                            v.pk_sm.as_deref().unwrap()
                        );
                        let (enc, tx) = p256::setup_sender_auth_psk_with_ephemeral(
                            &v.pk_rm, &v.info, psk, psk_id, &sender, aead, &ephemeral,
                        )
                        .unwrap();
                        let rx = p256::setup_receiver_auth_psk(
                            &enc,
                            &recipient,
                            &v.info,
                            psk,
                            psk_id,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        let ext = hpke::setup_receiver_auth_psk_with(
                            &enc,
                            &ext_key,
                            &v.info,
                            psk,
                            psk_id,
                            sender.public(),
                            aead,
                        )
                        .unwrap();
                        (enc, tx, rx, ext)
                    }
                    other => panic!("unexpected mode {other}"),
                };
                assert_eq!(enc.as_slice(), v.enc.as_slice());
                check_contexts(v, tx, rx, ext);
            }
            other => panic!("unexpected kem_id {other:#06x}"),
        }
    }
    assert_eq!((x25519_count, p256_count), (9, 9));
}

/// Independent transcription of RFC 9180 §4.1 and §5.1 for DHKEM(P-384,
/// HKDF-SHA384) + HKDF-SHA384 + AES-256-GCM across PSK, Auth and AuthPSK
/// modes (no published RFC 9180 vector uses P-384).
#[test]
fn p384_modes_match_rfc9180_transcription_and_external_dh() {
    use ic_mac::HmacSha384;

    let hmac = |key: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = HmacSha384::new(key).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().unwrap().to_vec()
    };
    let labeled_extract = |suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| -> Vec<u8> {
        let zeros = [0u8; 48];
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

    let sk_r = [0x11u8; 48];
    let sk_e = [0x22u8; 48];
    let sk_s = [0x33u8; 48];
    let recipient = p384::KeyPair::from_private(&sk_r).unwrap();
    let ephemeral = p384::KeyPair::from_private(&sk_e).unwrap();
    let sender = p384::KeyPair::from_private(&sk_s).unwrap();
    let ext_r = ExternalDh::new(Kem::P384Sha384, &sk_r);

    let info = b"p384-modes-info";
    let psk = [0x5bu8; 32];
    let psk_id = b"p384-psk-id";
    let aad = b"p384-aad";
    let pt = b"P-384 modes transcription payload";

    let mut dh_e = [0u8; 48];
    let mut dh_s = [0u8; 48];
    ic_ec::p384::EcdhP384::agree(&sk_e, recipient.public(), &mut dh_e).unwrap();
    ic_ec::p384::EcdhP384::agree(&sk_s, recipient.public(), &mut dh_s).unwrap();

    let kem_suite = *b"KEM\x00\x11";
    let hpke_suite = *b"HPKE\x00\x11\x00\x02\x00\x02";

    let mut encap_ctx = Vec::new();
    encap_ctx.extend_from_slice(ephemeral.public());
    encap_ctx.extend_from_slice(recipient.public());
    let ss_base = labeled_expand(
        &kem_suite,
        &labeled_extract(&kem_suite, b"", b"eae_prk", &dh_e),
        b"shared_secret",
        &encap_ctx,
        48,
    );

    let mut dh_auth = Vec::new();
    dh_auth.extend_from_slice(&dh_e);
    dh_auth.extend_from_slice(&dh_s);
    let mut auth_ctx = encap_ctx.clone();
    auth_ctx.extend_from_slice(sender.public());
    let ss_auth = labeled_expand(
        &kem_suite,
        &labeled_extract(&kem_suite, b"", b"eae_prk", &dh_auth),
        b"shared_secret",
        &auth_ctx,
        48,
    );

    for mode in [1u8, 2, 3] {
        let (use_psk, use_auth) = (mode == 1 || mode == 3, mode == 2 || mode == 3);
        let ss = if use_auth { &ss_auth } else { &ss_base };
        let (p, pid) = if use_psk {
            (&psk[..], &psk_id[..])
        } else {
            (&[][..], &[][..])
        };

        let mut ksc = vec![mode];
        ksc.extend_from_slice(&labeled_extract(&hpke_suite, b"", b"psk_id_hash", pid));
        ksc.extend_from_slice(&labeled_extract(&hpke_suite, b"", b"info_hash", info));
        let secret = labeled_extract(&hpke_suite, ss, b"secret", p);
        let key = labeled_expand(&hpke_suite, &secret, b"key", &ksc, 32);
        let base_nonce = labeled_expand(&hpke_suite, &secret, b"base_nonce", &ksc, 12);
        let exporter = labeled_expand(&hpke_suite, &secret, b"exp", &ksc, 48);

        let (enc, mut tx, mut rx, mut ext) = match mode {
            1 => {
                let (enc, tx) = p384::setup_sender_psk_with_ephemeral(
                    recipient.public(),
                    info,
                    &psk,
                    psk_id,
                    Aead::Aes256Gcm,
                    &ephemeral,
                )
                .unwrap();
                let rx =
                    p384::setup_receiver_psk(&enc, &recipient, info, &psk, psk_id, Aead::Aes256Gcm)
                        .unwrap();
                let ext = hpke::setup_receiver_psk_with(
                    &enc,
                    &ext_r,
                    info,
                    &psk,
                    psk_id,
                    Aead::Aes256Gcm,
                )
                .unwrap();
                (enc, tx, rx, ext)
            }
            2 => {
                let (enc, tx) = p384::setup_sender_auth_with_ephemeral(
                    recipient.public(),
                    info,
                    &sender,
                    Aead::Aes256Gcm,
                    &ephemeral,
                )
                .unwrap();
                let rx = p384::setup_receiver_auth(
                    &enc,
                    &recipient,
                    info,
                    sender.public(),
                    Aead::Aes256Gcm,
                )
                .unwrap();
                let ext = hpke::setup_receiver_auth_with(
                    &enc,
                    &ext_r,
                    info,
                    sender.public(),
                    Aead::Aes256Gcm,
                )
                .unwrap();
                (enc, tx, rx, ext)
            }
            3 => {
                let (enc, tx) = p384::setup_sender_auth_psk_with_ephemeral(
                    recipient.public(),
                    info,
                    &psk,
                    psk_id,
                    &sender,
                    Aead::Aes256Gcm,
                    &ephemeral,
                )
                .unwrap();
                let rx = p384::setup_receiver_auth_psk(
                    &enc,
                    &recipient,
                    info,
                    &psk,
                    psk_id,
                    sender.public(),
                    Aead::Aes256Gcm,
                )
                .unwrap();
                let ext = hpke::setup_receiver_auth_psk_with(
                    &enc,
                    &ext_r,
                    info,
                    &psk,
                    psk_id,
                    sender.public(),
                    Aead::Aes256Gcm,
                )
                .unwrap();
                (enc, tx, rx, ext)
            }
            _ => unreachable!(),
        };
        assert_eq!(enc.as_slice(), ephemeral.public());

        let mut body = pt.to_vec();
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(aad, &mut body, &mut tag).unwrap();

        let mut want_body = pt.to_vec();
        let mut want_tag = [0u8; TAG_LEN];
        ic_cipher::Aes256Gcm::new(&key)
            .unwrap()
            .seal_detached(&base_nonce, aad, &mut want_body, &mut want_tag)
            .unwrap();
        assert_eq!(body, want_body, "p384 mode {mode}: ct");
        assert_eq!(tag, want_tag, "p384 mode {mode}: tag");

        for ctx in [&mut rx, &mut ext] {
            let mut opened = body.clone();
            ctx.open_in_place(aad, &mut opened, &tag).unwrap();
            assert_eq!(opened.as_slice(), pt);
        }

        let want_exp = labeled_expand(&hpke_suite, &exporter, b"sec", b"ctx", 32);
        for ctx in [&tx, &rx, &ext] {
            let mut out = [0u8; 32];
            ctx.export(b"ctx", &mut out).unwrap();
            assert_eq!(
                out.as_slice(),
                want_exp.as_slice(),
                "p384 mode {mode}: export"
            );
        }
    }
}

/// Rules and negative cases for PSK, Auth and AuthPSK across X25519, P-256 and
/// P-384: PSK length floor, non-empty `psk_id`, wrong sender key, cross-mode
/// refusal, invalid `sender_public` refused before calling `DhPrivate::agree`,
/// and all-zero X25519 `dh_s` refused.
#[test]
fn mode_rules_and_negative_cases() {
    let mut rng = ic_drbg::Rng::from_entropy(&[0x44u8; 48], b"hpke-modes-neg").unwrap();
    let psk = [0x88u8; 32];
    let psk_id = b"psk-id-1";

    // X25519 Auth/AuthPSK/PSK negative checks.
    {
        let r = hpke::KeyPair::generate(&mut rng).unwrap();
        let s = hpke::KeyPair::generate(&mut rng).unwrap();
        let wrong_s = hpke::KeyPair::generate(&mut rng).unwrap();

        let (enc, mut tx) =
            hpke::setup_sender_auth(r.public(), b"info", &s, Aead::Aes128Gcm, &mut rng).unwrap();
        let mut msg = *b"from s to r";
        let mut tag = [0u8; TAG_LEN];
        tx.seal_in_place(b"a", &mut msg, &mut tag).unwrap();

        // Wrong sender public key fails authentication.
        let mut rx_wrong =
            hpke::setup_receiver_auth(&enc, &r, b"info", wrong_s.public(), Aead::Aes128Gcm)
                .unwrap();
        let mut m = msg;
        assert_eq!(
            rx_wrong
                .open_in_place(b"a", &mut m, &tag)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );

        // Base receiver fails on Auth ciphertext.
        let mut rx_base = hpke::setup_receiver(&enc, &r, b"info", Aead::Aes128Gcm).unwrap();
        let mut m = msg;
        assert_eq!(
            rx_base
                .open_in_place(b"a", &mut m, &tag)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );

        // AuthPSK: wrong PSK, wrong psk_id, wrong sender_public, or Auth-only receiver all fail.
        let (enc_ap, mut tx_ap) = hpke::setup_sender_auth_psk(
            r.public(),
            b"info",
            &psk,
            psk_id,
            &s,
            Aead::ChaCha20Poly1305,
            &mut rng,
        )
        .unwrap();
        let mut msg_ap = *b"auth + psk";
        let mut tag_ap = [0u8; TAG_LEN];
        tx_ap.seal_in_place(b"a", &mut msg_ap, &mut tag_ap).unwrap();

        let mut rx_ok = hpke::setup_receiver_auth_psk(
            &enc_ap,
            &r,
            b"info",
            &psk,
            psk_id,
            s.public(),
            Aead::ChaCha20Poly1305,
        )
        .unwrap();
        let mut m = msg_ap;
        rx_ok.open_in_place(b"a", &mut m, &tag_ap).unwrap();
        assert_eq!(&m, b"auth + psk");

        let bad_psk = [0x89u8; 32];
        for mut rx_bad in [
            hpke::setup_receiver_auth_psk(
                &enc_ap,
                &r,
                b"info",
                &bad_psk,
                psk_id,
                s.public(),
                Aead::ChaCha20Poly1305,
            )
            .unwrap(),
            hpke::setup_receiver_auth_psk(
                &enc_ap,
                &r,
                b"info",
                &psk,
                b"other",
                s.public(),
                Aead::ChaCha20Poly1305,
            )
            .unwrap(),
            hpke::setup_receiver_auth_psk(
                &enc_ap,
                &r,
                b"info",
                &psk,
                psk_id,
                wrong_s.public(),
                Aead::ChaCha20Poly1305,
            )
            .unwrap(),
            hpke::setup_receiver_auth(&enc_ap, &r, b"info", s.public(), Aead::ChaCha20Poly1305)
                .unwrap(),
            hpke::setup_receiver_psk(&enc_ap, &r, b"info", &psk, psk_id, Aead::ChaCha20Poly1305)
                .unwrap(),
        ] {
            let mut m = msg_ap;
            assert_eq!(
                rx_bad
                    .open_in_place(b"a", &mut m, &tag_ap)
                    .unwrap_err()
                    .kind(),
                ErrorKind::AuthenticationFailed
            );
        }

        // Low-order sender_public (all zeros) refused by X25519 Auth receiver.
        assert_eq!(
            hpke::setup_receiver_auth(&enc, &r, b"info", &[0u8; 32], Aead::Aes128Gcm)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );

        // Short PSK and empty psk_id refused.
        assert_eq!(
            hpke::setup_sender_psk(
                r.public(),
                b"info",
                &[0u8; 31],
                psk_id,
                Aead::Aes128Gcm,
                &mut rng
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(
            hpke::setup_sender_auth_psk(
                r.public(),
                b"info",
                &psk,
                b"",
                &s,
                Aead::Aes128Gcm,
                &mut rng
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidParameter
        );
    }

    // External DhPrivate: bad sender_public (off-curve P-256, compressed P-256,
    // wrong length) is refused BEFORE `agree` is ever called.
    {
        struct MustNotAgree {
            kem: Kem,
            public: Vec<u8>,
        }
        impl DhPrivate for MustNotAgree {
            fn kem(&self) -> Kem {
                self.kem
            }
            fn public_key(&self, out: &mut [u8]) -> ic_core::Result<usize> {
                out[..self.public.len()].copy_from_slice(&self.public);
                Ok(self.public.len())
            }
            fn agree(&self, _peer_public: &[u8], _out: &mut [u8]) -> ic_core::Result<usize> {
                panic!("agree must not be called for an invalid sender_public")
            }
        }

        let r256 = p256::KeyPair::generate(&mut rng).unwrap();
        let (enc, _) = p256::setup_sender(r256.public(), b"", Aead::Aes128Gcm, &mut rng).unwrap();
        let guard = MustNotAgree {
            kem: Kem::P256Sha256,
            public: r256.public().to_vec(),
        };
        let mut off_curve = *r256.public();
        off_curve[64] ^= 1;
        assert_eq!(
            hpke::setup_receiver_auth_with(&enc, &guard, b"", &off_curve, Aead::Aes128Gcm)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
        let mut compressed = [0u8; 33];
        compressed[0] = 0x02;
        assert_eq!(
            hpke::setup_receiver_auth_with(&enc, &guard, b"", &compressed, Aead::Aes128Gcm)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );
    }

    // Misbehaving X25519 DhPrivate returning all-zero dh_s is refused.
    {
        struct ZeroSecondAgree {
            inner: hpke::KeyPair,
            calls: core::cell::Cell<usize>,
        }
        impl DhPrivate for ZeroSecondAgree {
            fn kem(&self) -> Kem {
                Kem::X25519Sha256
            }
            fn public_key(&self, out: &mut [u8]) -> ic_core::Result<usize> {
                self.inner.public_key(out)
            }
            fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> ic_core::Result<usize> {
                let n = self.calls.get();
                self.calls.set(n + 1);
                if n == 0 {
                    self.inner.agree(peer_public, out)
                } else {
                    out[..32].fill(0);
                    Ok(32)
                }
            }
        }

        let r = hpke::KeyPair::generate(&mut rng).unwrap();
        let s = hpke::KeyPair::generate(&mut rng).unwrap();
        let (enc, _) =
            hpke::setup_sender_auth(r.public(), b"", &s, Aead::Aes128Gcm, &mut rng).unwrap();
        let bad = ZeroSecondAgree {
            inner: r,
            calls: core::cell::Cell::new(0),
        };
        assert_eq!(
            hpke::setup_receiver_auth_with(&enc, &bad, b"", s.public(), Aead::Aes128Gcm)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
    }

    // P-384 randomized setup_sender_{psk,auth,auth_psk} round-trip.
    {
        let r = p384::KeyPair::generate(&mut rng).unwrap();
        let s = p384::KeyPair::generate(&mut rng).unwrap();

        let (enc, mut tx) =
            p384::setup_sender_psk(r.public(), b"i", &psk, psk_id, Aead::Aes256Gcm, &mut rng)
                .unwrap();
        let mut rx =
            p384::setup_receiver_psk(&enc, &r, b"i", &psk, psk_id, Aead::Aes256Gcm).unwrap();
        let mut m = *b"p384-psk";
        let mut t = [0u8; TAG_LEN];
        tx.seal_in_place(b"", &mut m, &mut t).unwrap();
        rx.open_in_place(b"", &mut m, &t).unwrap();
        assert_eq!(&m, b"p384-psk");

        let (enc, mut tx) =
            p384::setup_sender_auth(r.public(), b"i", &s, Aead::Aes256Gcm, &mut rng).unwrap();
        let mut rx =
            p384::setup_receiver_auth(&enc, &r, b"i", s.public(), Aead::Aes256Gcm).unwrap();
        let mut m = *b"p384-auth";
        tx.seal_in_place(b"", &mut m, &mut t).unwrap();
        rx.open_in_place(b"", &mut m, &t).unwrap();
        assert_eq!(&m, b"p384-auth");

        let (enc, mut tx) = p384::setup_sender_auth_psk(
            r.public(),
            b"i",
            &psk,
            psk_id,
            &s,
            Aead::Aes256Gcm,
            &mut rng,
        )
        .unwrap();
        let mut rx = p384::setup_receiver_auth_psk(
            &enc,
            &r,
            b"i",
            &psk,
            psk_id,
            s.public(),
            Aead::Aes256Gcm,
        )
        .unwrap();
        let mut m = *b"p384-auth-psk";
        tx.seal_in_place(b"", &mut m, &mut t).unwrap();
        rx.open_in_place(b"", &mut m, &t).unwrap();
        assert_eq!(&m, b"p384-auth-psk");
    }
}

/// Independent transcription of RFC 9180 §4.1, §5.1 and §5.3 for
/// `Aead::ExportOnly` (`0xFFFF`) across all three DHKEMs (X25519, P-256,
/// P-384) and all four modes (Base, PSK, Auth, AuthPSK), through both
/// in-memory keys and external `DhPrivate` adapters (`setup_receiver*_with`).
///
/// Verifies byte-exact exports, domain separation against all three concrete
/// AEADs, and refusal of `seal_in_place`, `open_in_place` (wiping `in_out`),
/// `seal`, and `open` with `InvalidParameter` without advancing `sequence`.
#[test]
fn dhkem_export_only_matches_rfc9180_transcription_all_modes() {
    use ic_mac::{HmacSha256, HmacSha384};

    fn hmac(use_sha384: bool, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        if use_sha384 {
            let mut m = HmacSha384::new(key).unwrap();
            for p in parts {
                m.update(p);
            }
            m.finalize().unwrap().to_vec()
        } else {
            let mut m = HmacSha256::new(key).unwrap();
            for p in parts {
                m.update(p);
            }
            m.finalize().unwrap().to_vec()
        }
    }

    fn labeled_extract(
        use_sha384: bool,
        suite: &[u8],
        salt: &[u8],
        label: &[u8],
        ikm: &[u8],
    ) -> Vec<u8> {
        let zeros = [0u8; 48];
        let nh = if use_sha384 { 48 } else { 32 };
        let s = if salt.is_empty() { &zeros[..nh] } else { salt };
        hmac(use_sha384, s, &[b"HPKE-v1", suite, label, ikm])
    }

    fn labeled_expand(
        use_sha384: bool,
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
            prev = hmac(use_sha384, prk, &[&prev, &inp, &[c]]);
            out.extend_from_slice(&prev);
        }
        out.truncate(len);
        out
    }

    fn assert_refuses_seal_open(ctx: &mut Context) {
        assert_eq!(ctx.aead(), Aead::ExportOnly);
        assert_eq!(ctx.sequence(), 0);

        let mut buf = [0xA5u8; 24];
        let mut tag = [0x5Au8; TAG_LEN];
        assert_eq!(
            ctx.seal_in_place(b"aad", &mut buf, &mut tag)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert_eq!(ctx.sequence(), 0);

        let mut in_out = [0xD3u8; 24];
        assert_eq!(
            ctx.open_in_place(b"aad", &mut in_out, &tag)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert!(
            in_out.iter().all(|&b| b == 0),
            "open_in_place must wipe in_out on ExportOnly refusal"
        );
        assert_eq!(ctx.sequence(), 0);

        #[cfg(feature = "std")]
        {
            assert_eq!(
                ctx.seal(b"aad", b"plaintext").unwrap_err().kind(),
                ErrorKind::InvalidParameter
            );
            assert_eq!(ctx.sequence(), 0);
            // Both short (< TAG_LEN) and full (>= TAG_LEN) ciphertexts must
            // report InvalidParameter, not AuthenticationFailed.
            assert_eq!(
                ctx.open(b"aad", b"").unwrap_err().kind(),
                ErrorKind::InvalidParameter
            );
            assert_eq!(
                ctx.open(b"aad", &[0x11u8; 32]).unwrap_err().kind(),
                ErrorKind::InvalidParameter
            );
            assert_eq!(ctx.sequence(), 0);
        }
    }

    let info = b"dhkem-export-only-info";
    let psk = [0x6eu8; 32];
    let psk_id = b"dhkem-export-only-psk-id";

    for kem in [Kem::X25519Sha256, Kem::P256Sha256, Kem::P384Sha384] {
        let use_sha384 = kem == Kem::P384Sha384;
        let nh = if use_sha384 { 48 } else { 32 };
        let kdf_id: u16 = if use_sha384 { 0x0002 } else { 0x0001 };

        let mut kem_suite = [0u8; 5];
        kem_suite[..3].copy_from_slice(b"KEM");
        kem_suite[3..5].copy_from_slice(&kem.id().to_be_bytes());

        let mut hpke_suite = [0u8; 10];
        hpke_suite[..4].copy_from_slice(b"HPKE");
        hpke_suite[4..6].copy_from_slice(&kem.id().to_be_bytes());
        hpke_suite[6..8].copy_from_slice(&kdf_id.to_be_bytes());
        hpke_suite[8..10].copy_from_slice(&0xFFFFu16.to_be_bytes());

        let sk_len = kem.dh_len();
        let sk_r = vec![0x11u8; sk_len];
        let sk_e = vec![0x22u8; sk_len];
        let sk_s = vec![0x33u8; sk_len];
        let ext_r = ExternalDh::new(kem, &sk_r);

        let (pk_r, pk_e, pk_s) = match kem {
            Kem::X25519Sha256 => (
                hpke::KeyPair::from_private(&sk_r)
                    .unwrap()
                    .public()
                    .to_vec(),
                hpke::KeyPair::from_private(&sk_e)
                    .unwrap()
                    .public()
                    .to_vec(),
                hpke::KeyPair::from_private(&sk_s)
                    .unwrap()
                    .public()
                    .to_vec(),
            ),
            Kem::P256Sha256 => (
                p256::KeyPair::from_private(&sk_r)
                    .unwrap()
                    .public()
                    .to_vec(),
                p256::KeyPair::from_private(&sk_e)
                    .unwrap()
                    .public()
                    .to_vec(),
                p256::KeyPair::from_private(&sk_s)
                    .unwrap()
                    .public()
                    .to_vec(),
            ),
            Kem::P384Sha384 => (
                p384::KeyPair::from_private(&sk_r)
                    .unwrap()
                    .public()
                    .to_vec(),
                p384::KeyPair::from_private(&sk_e)
                    .unwrap()
                    .public()
                    .to_vec(),
                p384::KeyPair::from_private(&sk_s)
                    .unwrap()
                    .public()
                    .to_vec(),
            ),
            other => panic!("unexpected kem {other:?}"),
        };

        let mut dh_e = vec![0u8; sk_len];
        let mut dh_s = vec![0u8; sk_len];
        match kem {
            Kem::X25519Sha256 => {
                ic_ec::X25519::agree(&sk_e, &pk_r, &mut dh_e).unwrap();
                ic_ec::X25519::agree(&sk_s, &pk_r, &mut dh_s).unwrap();
            }
            Kem::P256Sha256 => {
                ic_ec::p256::EcdhP256::agree(&sk_e, &pk_r, &mut dh_e).unwrap();
                ic_ec::p256::EcdhP256::agree(&sk_s, &pk_r, &mut dh_s).unwrap();
            }
            Kem::P384Sha384 => {
                ic_ec::p384::EcdhP384::agree(&sk_e, &pk_r, &mut dh_e).unwrap();
                ic_ec::p384::EcdhP384::agree(&sk_s, &pk_r, &mut dh_s).unwrap();
            }
            other => panic!("unexpected kem {other:?}"),
        }

        let mut kem_ctx_base = Vec::new();
        kem_ctx_base.extend_from_slice(&pk_e);
        kem_ctx_base.extend_from_slice(&pk_r);
        let ss_base = labeled_expand(
            use_sha384,
            &kem_suite,
            &labeled_extract(use_sha384, &kem_suite, b"", b"eae_prk", &dh_e),
            b"shared_secret",
            &kem_ctx_base,
            nh,
        );

        let mut dh_auth = dh_e.clone();
        dh_auth.extend_from_slice(&dh_s);
        let mut kem_ctx_auth = kem_ctx_base.clone();
        kem_ctx_auth.extend_from_slice(&pk_s);
        let ss_auth = labeled_expand(
            use_sha384,
            &kem_suite,
            &labeled_extract(use_sha384, &kem_suite, b"", b"eae_prk", &dh_auth),
            b"shared_secret",
            &kem_ctx_auth,
            nh,
        );

        let setup_all = |mode: u8, aead: Aead| -> (Vec<u8>, Context, Context, Context) {
            match kem {
                Kem::X25519Sha256 => {
                    let r = hpke::KeyPair::from_private(&sk_r).unwrap();
                    let e = hpke::KeyPair::from_private(&sk_e).unwrap();
                    let s = hpke::KeyPair::from_private(&sk_s).unwrap();
                    match mode {
                        0 => {
                            let (enc, tx) =
                                hpke::setup_sender_with_ephemeral(r.public(), info, aead, &e)
                                    .unwrap();
                            let rx = hpke::setup_receiver(&enc, &r, info, aead).unwrap();
                            let ext = hpke::setup_receiver_with(&enc, &ext_r, info, aead).unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        1 => {
                            let (enc, tx) = hpke::setup_sender_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = hpke::setup_receiver_psk(&enc, &r, info, &psk, psk_id, aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_psk_with(
                                &enc, &ext_r, info, &psk, psk_id, aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        2 => {
                            let (enc, tx) = hpke::setup_sender_auth_with_ephemeral(
                                r.public(),
                                info,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = hpke::setup_receiver_auth(&enc, &r, info, s.public(), aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_auth_with(
                                &enc,
                                &ext_r,
                                info,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        3 => {
                            let (enc, tx) = hpke::setup_sender_auth_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = hpke::setup_receiver_auth_psk(
                                &enc,
                                &r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            let ext = hpke::setup_receiver_auth_psk_with(
                                &enc,
                                &ext_r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        _ => unreachable!(),
                    }
                }
                Kem::P256Sha256 => {
                    let r = p256::KeyPair::from_private(&sk_r).unwrap();
                    let e = p256::KeyPair::from_private(&sk_e).unwrap();
                    let s = p256::KeyPair::from_private(&sk_s).unwrap();
                    match mode {
                        0 => {
                            let (enc, tx) =
                                p256::setup_sender_with_ephemeral(r.public(), info, aead, &e)
                                    .unwrap();
                            let rx = p256::setup_receiver(&enc, &r, info, aead).unwrap();
                            let ext = hpke::setup_receiver_with(&enc, &ext_r, info, aead).unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        1 => {
                            let (enc, tx) = p256::setup_sender_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p256::setup_receiver_psk(&enc, &r, info, &psk, psk_id, aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_psk_with(
                                &enc, &ext_r, info, &psk, psk_id, aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        2 => {
                            let (enc, tx) = p256::setup_sender_auth_with_ephemeral(
                                r.public(),
                                info,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p256::setup_receiver_auth(&enc, &r, info, s.public(), aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_auth_with(
                                &enc,
                                &ext_r,
                                info,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        3 => {
                            let (enc, tx) = p256::setup_sender_auth_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p256::setup_receiver_auth_psk(
                                &enc,
                                &r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            let ext = hpke::setup_receiver_auth_psk_with(
                                &enc,
                                &ext_r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        _ => unreachable!(),
                    }
                }
                Kem::P384Sha384 => {
                    let r = p384::KeyPair::from_private(&sk_r).unwrap();
                    let e = p384::KeyPair::from_private(&sk_e).unwrap();
                    let s = p384::KeyPair::from_private(&sk_s).unwrap();
                    match mode {
                        0 => {
                            let (enc, tx) =
                                p384::setup_sender_with_ephemeral(r.public(), info, aead, &e)
                                    .unwrap();
                            let rx = p384::setup_receiver(&enc, &r, info, aead).unwrap();
                            let ext = hpke::setup_receiver_with(&enc, &ext_r, info, aead).unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        1 => {
                            let (enc, tx) = p384::setup_sender_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p384::setup_receiver_psk(&enc, &r, info, &psk, psk_id, aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_psk_with(
                                &enc, &ext_r, info, &psk, psk_id, aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        2 => {
                            let (enc, tx) = p384::setup_sender_auth_with_ephemeral(
                                r.public(),
                                info,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p384::setup_receiver_auth(&enc, &r, info, s.public(), aead)
                                .unwrap();
                            let ext = hpke::setup_receiver_auth_with(
                                &enc,
                                &ext_r,
                                info,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        3 => {
                            let (enc, tx) = p384::setup_sender_auth_psk_with_ephemeral(
                                r.public(),
                                info,
                                &psk,
                                psk_id,
                                &s,
                                aead,
                                &e,
                            )
                            .unwrap();
                            let rx = p384::setup_receiver_auth_psk(
                                &enc,
                                &r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            let ext = hpke::setup_receiver_auth_psk_with(
                                &enc,
                                &ext_r,
                                info,
                                &psk,
                                psk_id,
                                s.public(),
                                aead,
                            )
                            .unwrap();
                            (enc.to_vec(), tx, rx, ext)
                        }
                        _ => unreachable!(),
                    }
                }
                other => panic!("unexpected kem {other:?}"),
            }
        };

        for mode in 0..=3u8 {
            let (use_psk, use_auth) = (mode == 1 || mode == 3, mode == 2 || mode == 3);
            let ss = if use_auth { &ss_auth } else { &ss_base };
            let (p, pid) = if use_psk {
                (&psk[..], &psk_id[..])
            } else {
                (&[][..], &[][..])
            };

            let mut ksc = vec![mode];
            ksc.extend_from_slice(&labeled_extract(
                use_sha384,
                &hpke_suite,
                b"",
                b"psk_id_hash",
                pid,
            ));
            ksc.extend_from_slice(&labeled_extract(
                use_sha384,
                &hpke_suite,
                b"",
                b"info_hash",
                info,
            ));
            let secret = labeled_extract(use_sha384, &hpke_suite, ss, b"secret", p);
            let exporter_secret =
                labeled_expand(use_sha384, &hpke_suite, &secret, b"exp", &ksc, nh);

            let (enc, mut tx, mut rx, mut ext) = setup_all(mode, Aead::ExportOnly);
            assert_eq!(enc, pk_e);

            assert_refuses_seal_open(&mut tx);
            assert_refuses_seal_open(&mut rx);
            assert_refuses_seal_open(&mut ext);

            for (ec, len) in [
                (&b""[..], 0usize),
                (&b""[..], 32),
                (&b"app-exporter"[..], 64),
            ] {
                let want =
                    labeled_expand(use_sha384, &hpke_suite, &exporter_secret, b"sec", ec, len);
                for (side, ctx) in [("sender", &tx), ("receiver", &rx), ("DhPrivate", &ext)] {
                    let mut out = vec![0u8; len];
                    ctx.export(ec, &mut out).unwrap();
                    assert_eq!(out, want, "{kem:?} mode={mode} len={len} ({side})");
                }
            }

            // Domain separation: ExportOnly (0xFFFF) differs from all concrete AEADs.
            let mut exp_only_val = [0u8; 32];
            tx.export(b"domain-sep", &mut exp_only_val).unwrap();
            for other_aead in [Aead::Aes128Gcm, Aead::Aes256Gcm, Aead::ChaCha20Poly1305] {
                let (_, other_tx, _, _) = setup_all(mode, other_aead);
                let mut other_val = [0u8; 32];
                other_tx.export(b"domain-sep", &mut other_val).unwrap();
                assert_ne!(
                    exp_only_val, other_val,
                    "{kem:?} mode={mode}: ExportOnly must differ from {other_aead:?}"
                );
            }
        }
    }
}
