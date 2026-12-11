//! Without `std`, nothing scrubs the stack after the post-quantum HPKE
//! one-shots, so what their frames hold when they die is what stays. This
//! checks that the key schedule's outputs are not among it: after
//! `pq::setup_sender_derand` (its context dropped in place),
//! `pq::seal_in_place` and `pq::open_in_place` under `Suite::CNSA`, no
//! eight-byte run of the AEAD key, the base nonce, the exporter secret, or
//! the key schedule's `secret` (as bytes, as HMAC-SHA-384 schedule words, or
//! XOR either HMAC pad) is left in the painted stack below the caller
//! (docs/CONSTANT_TIME.md, "Keyed in place"). And that `pq::KeyPair`'s
//! constructors leave no run of the ML-KEM decapsulation key it holds.
//!
//! Until 2026-12-06 the key schedule built the context in its own frame and
//! returned it, the AEAD returned its round keys and hash-key table by
//! value, and HMAC returned its keyed states by value: each move left a
//! copy, and these secrets were found 20 to 120 times each.
//!
//! Until the next change AES-GCM loaded the first message's nonce, the base
//! nonce, once and kept it in a callee-saved register across the calls
//! that followed, and each callee saved it in a frame nothing wiped: one
//! eight-byte run of it was left. `ic-kdf`'s `gcm_nonce_residue.rs` checks
//! AES-GCM alone, with and without `std`, optimised only; this test likewise
//! checks `base_nonce` only in optimised builds because `ic-hpke`'s
//! `dev-dependencies` pull in `ic-cipher/std`, whose unoptimised `gcm_x86`
//! helpers (`load`, `Counter::after`) spill `J0` and `Counter` to unnamed
//! stack slots (the same reason `gcm_nonce_residue.rs` and `ic-cipher`'s
//! `no_path_leaves_the_nonce_in_dead_stack` are `#[cfg(not(debug_assertions))]`).
//!
//! The KEMs' and the field arithmetic's temporaries depend on the secrets
//! too, and stay; none is a run of a named secret. With `std` the
//! operations scrub 32 KiB below themselves; `stack_scrub.rs` checks that.

#![cfg(all(not(feature = "std"), not(miri), not(ic_approved_only)))]

use ic_core::traits::{Aead, Mac, RandomSource, Xof};
use ic_hpke::mlkem1024_p384 as hybrid;
use ic_hpke::pq::{self, KeyPair, PqKem, Suite};
use ic_hpke::{Aead as HpkeAead, Kdf};
use ic_mac::{HmacSha384, HmacSha512};
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than the one-shots'
/// frames (36 KiB in a release build).
const REGION: usize = 96 * 1024;
const PAINT: u8 = 0xA5;
const INFO: &[u8] = b"no_std residue info";
const AAD: &[u8] = b"no_std residue aad";
const PSK: [u8; 32] = [
    0x13, 0x37, 0x51, 0x73, 0x95, 0xb7, 0xd9, 0xfb, 0x24, 0x46, 0x68, 0x8a, 0xac, 0xce, 0xf0, 0x12,
    0x35, 0x57, 0x79, 0x9b, 0xbd, 0xdf, 0xe1, 0x03, 0x26, 0x48, 0x6a, 0x8c, 0xae, 0xd0, 0xf2, 0x14,
];
const PSK_ID: &[u8] = b"no_std residue psk id";

#[inline(never)]
fn paint() {
    let mut buf = [PAINT; REGION + 4096];
    black_box(&mut buf);
}

#[inline(never)]
fn here() -> usize {
    let marker = 0u8;
    black_box(&marker) as *const u8 as usize
}

#[inline(never)]
fn call(f: &mut dyn FnMut()) {
    f();
}

/// Paint, call `f`, and read back the `REGION` bytes below this frame.
#[inline(never)]
fn image(f: &mut dyn FnMut()) -> Vec<u8> {
    let mut out = vec![0u8; REGION];
    let top = here();
    paint();
    call(f);
    let base = top - REGION;
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: the address lies in this thread's stack, below the current
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
        // mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    out
}

/// A source that gives the same byte every time: the encapsulation
/// randomness is that byte, eighty times.
struct Fixed(u8);

impl RandomSource for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        out.fill(self.0);
        Ok(())
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = HmacSha384::new(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().unwrap().to_vec()
}

/// RFC 9180's `LabeledExtract` and `LabeledExpand` over HKDF-SHA384, by hand.
fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros = [0u8; 48];
    let salt = if salt.is_empty() { &zeros[..] } else { salt };
    hmac(salt, &[b"HPKE-v1", suite, label, ikm])
}

fn labeled_expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut i = (len as u16).to_be_bytes().to_vec();
    i.extend_from_slice(b"HPKE-v1");
    i.extend_from_slice(suite);
    i.extend_from_slice(label);
    i.extend_from_slice(info);
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1u8.. {
        if out.len() >= len {
            break;
        }
        prev = hmac(prk, &[&prev, &i, &[counter]]);
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

/// The key schedule's secrets for one exchange under `Suite::CNSA`, by hand
/// from the hybrid KEM's shared secret, and checked against the library: the
/// key and base nonce by sealing with them directly, the exporter secret
/// through `export`. `base_nonce` is included in optimised builds only (see
/// the top of this file).
fn secrets(kp: &KeyPair, byte: u8) -> Vec<(String, Vec<u8>)> {
    secrets_for(kp, byte, false)
}

fn secrets_for(kp: &KeyPair, byte: u8, with_psk: bool) -> Vec<(String, Vec<u8>)> {
    let eseed = [byte; hybrid::ENCAPS_RANDOMNESS_LEN];
    let mut ct = [0u8; hybrid::CIPHERTEXT_LEN];
    let mut shared = [0u8; 32];
    hybrid::encapsulate_derand(
        kp.public().try_into().unwrap(),
        &eseed,
        &mut ct,
        &mut shared,
    )
    .unwrap();
    let suite = Suite::CNSA.suite_id();
    let (mode, psk, psk_id): (u8, &[u8], &[u8]) = if with_psk {
        (1, &PSK[..], PSK_ID)
    } else {
        (0, b"", b"")
    };
    let mut ksc = vec![mode];
    ksc.extend_from_slice(&labeled_extract(&suite, b"", b"psk_id_hash", psk_id));
    ksc.extend_from_slice(&labeled_extract(&suite, b"", b"info_hash", INFO));
    let secret = labeled_extract(&suite, &shared, b"secret", psk);
    let key = labeled_expand(&suite, &secret, b"key", &ksc, 32);
    let base_nonce = labeled_expand(&suite, &secret, b"base_nonce", &ksc, 12);
    let exporter = labeled_expand(&suite, &secret, b"exp", &ksc, 48);

    let mut a = [0x77u8; 64];
    let mut ta = [0u8; 16];
    let enc = if with_psk {
        pq::seal_psk_in_place(
            Suite::CNSA,
            kp.public(),
            INFO,
            psk,
            psk_id,
            AAD,
            &mut a,
            &mut ta,
            &mut Fixed(byte),
        )
        .unwrap()
    } else {
        pq::seal_in_place(
            Suite::CNSA,
            kp.public(),
            INFO,
            AAD,
            &mut a,
            &mut ta,
            &mut Fixed(byte),
        )
        .unwrap()
    };
    assert_eq!(enc.as_bytes(), &ct[..], "encapsulation by hand");
    let mut b = [0x77u8; 64];
    let mut tb = [0u8; 16];
    ic_cipher::Aes256Gcm::new(&key)
        .unwrap()
        .seal_detached(&base_nonce, AAD, &mut b, &mut tb)
        .unwrap();
    assert_eq!((a, ta), (b, tb), "key schedule by hand");
    let (_, ctx) = if with_psk {
        pq::setup_sender_psk_derand(Suite::CNSA, kp.public(), INFO, psk, psk_id, &eseed).unwrap()
    } else {
        pq::setup_sender_derand(Suite::CNSA, kp.public(), INFO, &eseed).unwrap()
    };
    let mut x = [0u8; 32];
    ctx.export(b"ctx", &mut x).unwrap();
    assert_eq!(
        x.to_vec(),
        labeled_expand(&suite, &exporter, b"sec", b"ctx", 32),
        "exporter by hand"
    );

    let pads = |v: &[u8], p: u8| v.iter().map(|b| b ^ p).collect::<Vec<u8>>();
    let mut out = vec![
        ("secret^ipad".into(), pads(&secret, 0x36)),
        ("secret^opad".into(), pads(&secret, 0x5c)),
        ("secret".into(), secret),
        ("key".into(), key),
        ("exporter".into(), exporter),
    ];
    // `base_nonce` is checked in optimised builds only: this test's
    // dev-dependency on `ic-drbg/std` turns on `ic-cipher/std`, so AES-256-GCM
    // runs `gcm_x86`, where unoptimised builds spill `load(j0)` and
    // `Counter::after` to unnamed stack slots (`ic-kdf/tests/gcm_nonce_residue.rs`
    // and `ic-cipher`'s `no_path_leaves_the_nonce_in_dead_stack` gate on
    // `not(debug_assertions)` for the same reason). `scripts/check.sh` runs
    // this test with `--release`, where `base_nonce` must leave zero runs.
    if !cfg!(debug_assertions) {
        out.push(("base_nonce".into(), base_nonce));
    }
    if with_psk {
        out.push(("psk".into(), PSK.to_vec()));
    }
    out
}

/// Each secret as bytes, and as the big-endian words a SHA-2 message
/// schedule holds (`word` bytes, stored little-endian).
fn forms(name: &str, value: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![(name.to_string(), value.to_vec())];
    for word in [4usize, 8] {
        let swapped: Vec<u8> = value
            .chunks(word)
            .flat_map(|c| c.iter().rev().copied())
            .collect();
        out.push((format!("{name}/w{word}"), swapped));
    }
    out
}

/// The forms of the secrets any eight-byte run of which is in `img`.
fn found(img: &[u8], secrets: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut hits = Vec::new();
    for (name, value) in secrets {
        for (form, bytes) in forms(name, value) {
            let hit = bytes.windows(8).any(|run| {
                // A run of fewer than four distinct bytes could be anything.
                let mut d = run.to_vec();
                d.sort_unstable();
                d.dedup();
                d.len() >= 4 && img.windows(8).any(|w| w == run)
            });
            if hit {
                hits.push(form);
            }
        }
    }
    hits
}

fn run() -> Vec<String> {
    let mut failures = Vec::new();
    for (seed, byte) in [(0x31u8, 0x5au8), (0xc4, 0xa3)] {
        let kp = KeyPair::from_private(PqKem::MlKem1024P384, &[seed; 32]).unwrap();
        let secrets = secrets(&kp, byte);

        // A setup, its context dropped where it lies: `drop` would move it,
        // and the copy would be the caller's. Optimised builds only:
        // unoptimised, moving the context out of its slot into the return
        // value is a chain of calls, each with a copy, and without `std`
        // nothing scrubs them.
        let eseed = [byte; hybrid::ENCAPS_RANDOMNESS_LEN];
        let mut setup = || {
            let got = pq::setup_sender_derand(Suite::CNSA, black_box(kp.public()), INFO, &eseed);
            black_box(&got);
        };
        setup();
        let img = image(&mut setup);
        let hits = found(&img, &secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!("setup_sender_derand, key {seed:#x}: {hits:?}"));
        }

        let mut message = [0u8; 64];
        let mut tag = [0u8; 16];
        let mut enc = None;
        let mut seal = || {
            message = [0x77; 64];
            let got = pq::seal_in_place(
                Suite::CNSA,
                black_box(kp.public()),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc = Some(got.unwrap());
        };
        seal();
        let img = image(&mut seal);
        let hits = found(&img, &secrets);
        if !hits.is_empty() {
            failures.push(format!("seal_in_place, key {seed:#x}: {hits:?}"));
        }

        let enc = enc.unwrap();
        let sealed = message;
        let mut open = || {
            message = sealed;
            pq::open_in_place(
                Suite::CNSA,
                &kp,
                black_box(enc.as_bytes()),
                INFO,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open();
        let img = image(&mut open);
        assert_eq!(message, [0x77; 64], "open");
        let hits = found(&img, &secrets);
        if !hits.is_empty() {
            failures.push(format!("open_in_place, key {seed:#x}: {hits:?}"));
        }

        // PSK mode one-shots and setup: neither the PSK nor any derived
        // key-schedule output remains in dead stack frames.
        let psk_secrets = secrets_for(&kp, byte, true);
        let mut setup_psk = || {
            let got = pq::setup_sender_psk_derand(
                Suite::CNSA,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                &eseed,
            );
            black_box(&got);
        };
        setup_psk();
        let img = image(&mut setup_psk);
        let hits = found(&img, &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!("setup_sender_psk_derand, key {seed:#x}: {hits:?}"));
        }

        let mut enc_psk = None;
        let mut seal_psk = || {
            message = [0x77; 64];
            let got = pq::seal_psk_in_place(
                Suite::CNSA,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc_psk = Some(got.unwrap());
        };
        seal_psk();
        let img = image(&mut seal_psk);
        let hits = found(&img, &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!("seal_psk_in_place, key {seed:#x}: {hits:?}"));
        }

        let enc_psk = enc_psk.unwrap();
        let sealed_psk = message;
        let mut open_psk = || {
            message = sealed_psk;
            pq::open_psk_in_place(
                Suite::CNSA,
                &kp,
                black_box(enc_psk.as_bytes()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open_psk();
        let img = image(&mut open_psk);
        assert_eq!(message, [0x77; 64], "open_psk");
        let hits = found(&img, &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!("open_psk_in_place, key {seed:#x}: {hits:?}"));
        }
    }

    // One-stage SHAKE128 (MLKEM768-P256 + AES-256-GCM) and SHAKE256
    // (X-Wing + ChaCha20-Poly1305) suites in Base and PSK modes.
    for (label, suite) in [
        (
            "shake128",
            Suite::new(PqKem::MlKem768P256, Kdf::Shake128, HpkeAead::Aes256Gcm),
        ),
        (
            "shake256",
            Suite::new(PqKem::XWing, Kdf::Shake256, HpkeAead::ChaCha20Poly1305),
        ),
    ] {
        check_one_stage_residue(label, suite, &mut failures);
    }

    // Two-stage HKDF-SHA512 (MLKEM1024-P384 + AES-256-GCM) in Base and PSK modes.
    check_sha512_residue(&mut failures);

    // Export-only (0xFFFF) suites with two-stage (HKDF-SHA512) and one-stage
    // (SHAKE128, SHAKE256) KDFs in Base and PSK modes.
    check_export_only_sha512_residue(&mut failures);
    for (label, suite) in [
        (
            "export-only shake128",
            Suite::new(PqKem::MlKem768P256, Kdf::Shake128, HpkeAead::ExportOnly),
        ),
        (
            "export-only shake256",
            Suite::new(PqKem::XWing, Kdf::Shake256, HpkeAead::ExportOnly),
        ),
    ] {
        check_export_only_one_stage_residue(label, suite, &mut failures);
    }
    failures
}

fn length_prefixed(x: &[u8]) -> Vec<u8> {
    let mut out = (x.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(x);
    out
}

fn one_stage_labeled_derive(
    kdf: Kdf,
    suite: &[u8],
    ikm: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(ikm);
    msg.extend_from_slice(b"HPKE-v1");
    msg.extend_from_slice(suite);
    msg.extend_from_slice(&(label.len() as u16).to_be_bytes());
    msg.extend_from_slice(label);
    msg.extend_from_slice(&(len as u16).to_be_bytes());
    msg.extend_from_slice(context);
    let mut out = vec![0u8; len];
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

#[inline(never)]
fn one_stage_secrets(
    suite: Suite,
    kp: &KeyPair,
    byte: u8,
    with_psk: bool,
) -> Vec<(String, Vec<u8>)> {
    let eseed = vec![byte; suite.kem.randomness_len()];
    let mut shared = [0u8; 32];
    let ct = match suite.kem {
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
    let suite_id = suite.suite_id();
    let (mode, psk, psk_id): (u8, &[u8], &[u8]) = if with_psk {
        (1, &PSK[..], PSK_ID)
    } else {
        (0, b"", b"")
    };
    let mut secrets = length_prefixed(psk);
    secrets.extend_from_slice(&length_prefixed(&shared));
    let mut ctx_bytes = vec![mode];
    ctx_bytes.extend_from_slice(&length_prefixed(psk_id));
    ctx_bytes.extend_from_slice(&length_prefixed(INFO));
    let nk = suite.aead.key_len();
    let nh = suite.kdf.nh();
    let derived = one_stage_labeled_derive(
        suite.kdf,
        &suite_id,
        &secrets,
        b"secret",
        &ctx_bytes,
        nk + 12 + nh,
    );
    let key = derived[..nk].to_vec();
    let base_nonce = derived[nk..nk + 12].to_vec();
    let exporter = derived[nk + 12..].to_vec();

    // Cross-check the hand-derived values against the library.
    let mut a = [0x77u8; 64];
    let mut ta = [0u8; 16];
    let enc = if with_psk {
        pq::seal_psk_in_place(
            suite,
            kp.public(),
            INFO,
            psk,
            psk_id,
            AAD,
            &mut a,
            &mut ta,
            &mut Fixed(byte),
        )
        .unwrap()
    } else {
        pq::seal_in_place(
            suite,
            kp.public(),
            INFO,
            AAD,
            &mut a,
            &mut ta,
            &mut Fixed(byte),
        )
        .unwrap()
    };
    assert_eq!(enc.as_bytes(), ct.as_slice(), "one-stage enc by hand");
    let mut b = [0x77u8; 64];
    let mut tb = [0u8; 16];
    match suite.aead {
        HpkeAead::Aes256Gcm => ic_cipher::Aes256Gcm::new(&key)
            .unwrap()
            .seal_detached(&base_nonce, AAD, &mut b, &mut tb)
            .unwrap(),
        HpkeAead::ChaCha20Poly1305 => ic_cipher::ChaCha20Poly1305::new(&key)
            .unwrap()
            .seal_detached(&base_nonce, AAD, &mut b, &mut tb)
            .unwrap(),
        HpkeAead::Aes128Gcm => ic_cipher::Aes128Gcm::new(&key)
            .unwrap()
            .seal_detached(&base_nonce, AAD, &mut b, &mut tb)
            .unwrap(),
        HpkeAead::ExportOnly | _ => unreachable!(),
    }
    assert_eq!((a, ta), (b, tb), "one-stage key schedule by hand");
    let (_, ctx) = if with_psk {
        pq::setup_sender_psk_derand(suite, kp.public(), INFO, psk, psk_id, &eseed).unwrap()
    } else {
        pq::setup_sender_derand(suite, kp.public(), INFO, &eseed).unwrap()
    };
    let mut x = [0u8; 32];
    ctx.export(b"ctx", &mut x).unwrap();
    assert_eq!(
        x.to_vec(),
        one_stage_labeled_derive(suite.kdf, &suite_id, &exporter, b"sec", b"ctx", 32),
        "one-stage exporter by hand"
    );

    let mut out = vec![("key".into(), key), ("exporter".into(), exporter)];
    if !cfg!(debug_assertions) {
        out.push(("base_nonce".into(), base_nonce));
    }
    if with_psk {
        out.push(("psk".into(), PSK.to_vec()));
    }
    out
}

fn check_one_stage_residue(label: &str, suite: Suite, failures: &mut Vec<String>) {
    for (seed, byte) in [(0x31u8, 0x5au8), (0xc4, 0xa3)] {
        let kp = KeyPair::from_private(suite.kem, &[seed; 32]).unwrap();
        let eseed = vec![byte; suite.kem.randomness_len()];

        let base_secrets = one_stage_secrets(suite, &kp, byte, false);
        let mut setup = || {
            let got = pq::setup_sender_derand(suite, black_box(kp.public()), INFO, &eseed);
            black_box(&got);
        };
        setup();
        let hits = found(&image(&mut setup), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_derand ({label}), key {seed:#x}: {hits:?}"
            ));
        }

        let mut message = [0u8; 64];
        let mut tag = [0u8; 16];
        let mut enc = None;
        let mut seal = || {
            message = [0x77; 64];
            let got = pq::seal_in_place(
                suite,
                black_box(kp.public()),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc = Some(got.unwrap());
        };
        seal();
        let hits = found(&image(&mut seal), &base_secrets);
        if !hits.is_empty() {
            failures.push(format!("seal_in_place ({label}), key {seed:#x}: {hits:?}"));
        }

        let enc = enc.unwrap();
        let sealed = message;
        let mut open = || {
            message = sealed;
            pq::open_in_place(
                suite,
                &kp,
                black_box(enc.as_bytes()),
                INFO,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open();
        let img = image(&mut open);
        assert_eq!(message, [0x77; 64], "open ({label})");
        let hits = found(&img, &base_secrets);
        if !hits.is_empty() {
            failures.push(format!("open_in_place ({label}), key {seed:#x}: {hits:?}"));
        }

        let psk_secrets = one_stage_secrets(suite, &kp, byte, true);
        let mut setup_psk = || {
            let got = pq::setup_sender_psk_derand(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                &eseed,
            );
            black_box(&got);
        };
        setup_psk();
        let hits = found(&image(&mut setup_psk), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_psk_derand ({label}), key {seed:#x}: {hits:?}"
            ));
        }

        let mut enc_psk = None;
        let mut seal_psk = || {
            message = [0x77; 64];
            let got = pq::seal_psk_in_place(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc_psk = Some(got.unwrap());
        };
        seal_psk();
        let hits = found(&image(&mut seal_psk), &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!(
                "seal_psk_in_place ({label}), key {seed:#x}: {hits:?}"
            ));
        }

        let enc_psk = enc_psk.unwrap();
        let sealed_psk = message;
        let mut open_psk = || {
            message = sealed_psk;
            pq::open_psk_in_place(
                suite,
                &kp,
                black_box(enc_psk.as_bytes()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open_psk();
        let img = image(&mut open_psk);
        assert_eq!(message, [0x77; 64], "open_psk ({label})");
        let hits = found(&img, &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!(
                "open_psk_in_place ({label}), key {seed:#x}: {hits:?}"
            ));
        }
    }
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = HmacSha512::new(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().unwrap().to_vec()
}

fn labeled_extract512(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Vec<u8> {
    let zeros = [0u8; 64];
    let salt = if salt.is_empty() { &zeros[..] } else { salt };
    hmac512(salt, &[b"HPKE-v1", suite, label, ikm])
}

fn labeled_expand512(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut i = (len as u16).to_be_bytes().to_vec();
    i.extend_from_slice(b"HPKE-v1");
    i.extend_from_slice(suite);
    i.extend_from_slice(label);
    i.extend_from_slice(info);
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1u8.. {
        if out.len() >= len {
            break;
        }
        prev = hmac512(prk, &[&prev, &i, &[counter]]);
        out.extend_from_slice(&prev);
    }
    out.truncate(len);
    out
}

#[inline(never)]
fn sha512_secrets(
    suite: Suite,
    kp: &KeyPair,
    byte: u8,
    with_psk: bool,
) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let eseed = [byte; hybrid::ENCAPS_RANDOMNESS_LEN];
    let mut ct = [0u8; hybrid::CIPHERTEXT_LEN];
    let mut shared = [0u8; 32];
    hybrid::encapsulate_derand(
        kp.public().try_into().unwrap(),
        &eseed,
        &mut ct,
        &mut shared,
    )
    .unwrap();
    let suite_id = suite.suite_id();
    let (mode, psk, psk_id): (u8, &[u8], &[u8]) = if with_psk {
        (1, &PSK[..], PSK_ID)
    } else {
        (0, b"", b"")
    };
    let mut ksc = vec![mode];
    ksc.extend_from_slice(&labeled_extract512(&suite_id, b"", b"psk_id_hash", psk_id));
    ksc.extend_from_slice(&labeled_extract512(&suite_id, b"", b"info_hash", INFO));
    let secret = labeled_extract512(&suite_id, &shared, b"secret", psk);
    let exporter = labeled_expand512(&suite_id, &secret, b"exp", &ksc, 64);

    let (enc, ctx) = if with_psk {
        pq::setup_sender_psk_derand(suite, kp.public(), INFO, psk, psk_id, &eseed).unwrap()
    } else {
        pq::setup_sender_derand(suite, kp.public(), INFO, &eseed).unwrap()
    };
    assert_eq!(enc.as_bytes(), &ct[..], "sha512 enc by hand");
    let mut x = [0u8; 32];
    ctx.export(b"ctx", &mut x).unwrap();
    assert_eq!(
        x.to_vec(),
        labeled_expand512(&suite_id, &exporter, b"sec", b"ctx", 32),
        "sha512 exporter by hand"
    );

    let pads = |v: &[u8], p: u8| v.iter().map(|b| b ^ p).collect::<Vec<u8>>();
    let mut out = vec![
        ("secret^ipad".into(), pads(&secret, 0x36)),
        ("secret^opad".into(), pads(&secret, 0x5c)),
        ("secret".into(), secret.clone()),
        ("exporter".into(), exporter),
    ];
    if !suite.aead.is_export_only() {
        let key = labeled_expand512(&suite_id, &secret, b"key", &ksc, 32);
        let base_nonce = labeled_expand512(&suite_id, &secret, b"base_nonce", &ksc, 12);
        let mut a = [0x77u8; 64];
        let mut ta = [0u8; 16];
        if with_psk {
            pq::seal_psk_in_place(
                suite,
                kp.public(),
                INFO,
                psk,
                psk_id,
                AAD,
                &mut a,
                &mut ta,
                &mut Fixed(byte),
            )
            .unwrap();
        } else {
            pq::seal_in_place(
                suite,
                kp.public(),
                INFO,
                AAD,
                &mut a,
                &mut ta,
                &mut Fixed(byte),
            )
            .unwrap();
        }
        let mut b = [0x77u8; 64];
        let mut tb = [0u8; 16];
        ic_cipher::Aes256Gcm::new(&key)
            .unwrap()
            .seal_detached(&base_nonce, AAD, &mut b, &mut tb)
            .unwrap();
        assert_eq!((a, ta), (b, tb), "sha512 key schedule by hand");
        out.push(("key".into(), key));
        if !cfg!(debug_assertions) {
            out.push(("base_nonce".into(), base_nonce));
        }
    }
    if with_psk {
        out.push(("psk".into(), PSK.to_vec()));
    }
    (ct.to_vec(), out)
}

fn check_sha512_residue(failures: &mut Vec<String>) {
    let suite = Suite::new(PqKem::MlKem1024P384, Kdf::Sha512, HpkeAead::Aes256Gcm);
    for (seed, byte) in [(0x31u8, 0x5au8), (0xc4, 0xa3)] {
        let kp = KeyPair::from_private(PqKem::MlKem1024P384, &[seed; 32]).unwrap();
        let eseed = [byte; hybrid::ENCAPS_RANDOMNESS_LEN];

        let (_, base_secrets) = sha512_secrets(suite, &kp, byte, false);
        let mut setup = || {
            let got = pq::setup_sender_derand(suite, black_box(kp.public()), INFO, &eseed);
            black_box(&got);
        };
        setup();
        let hits = found(&image(&mut setup), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_derand (sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let mut message = [0u8; 64];
        let mut tag = [0u8; 16];
        let mut enc = None;
        let mut seal = || {
            message = [0x77; 64];
            let got = pq::seal_in_place(
                suite,
                black_box(kp.public()),
                INFO,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc = Some(got.unwrap());
        };
        seal();
        let hits = found(&image(&mut seal), &base_secrets);
        if !hits.is_empty() {
            failures.push(format!("seal_in_place (sha512), key {seed:#x}: {hits:?}"));
        }

        let enc = enc.unwrap();
        let sealed = message;
        let mut open = || {
            message = sealed;
            pq::open_in_place(
                suite,
                &kp,
                black_box(enc.as_bytes()),
                INFO,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open();
        let img = image(&mut open);
        assert_eq!(message, [0x77; 64], "open (sha512)");
        let hits = found(&img, &base_secrets);
        if !hits.is_empty() {
            failures.push(format!("open_in_place (sha512), key {seed:#x}: {hits:?}"));
        }

        let (_, psk_secrets) = sha512_secrets(suite, &kp, byte, true);
        let mut setup_psk = || {
            let got = pq::setup_sender_psk_derand(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                &eseed,
            );
            black_box(&got);
        };
        setup_psk();
        let hits = found(&image(&mut setup_psk), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_psk_derand (sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let mut enc_psk = None;
        let mut seal_psk = || {
            message = [0x77; 64];
            let got = pq::seal_psk_in_place(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &mut tag,
                &mut Fixed(byte),
            );
            enc_psk = Some(got.unwrap());
        };
        seal_psk();
        let hits = found(&image(&mut seal_psk), &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!(
                "seal_psk_in_place (sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let enc_psk = enc_psk.unwrap();
        let sealed_psk = message;
        let mut open_psk = || {
            message = sealed_psk;
            pq::open_psk_in_place(
                suite,
                &kp,
                black_box(enc_psk.as_bytes()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                AAD,
                &mut message,
                &tag,
            )
            .unwrap();
        };
        open_psk();
        let img = image(&mut open_psk);
        assert_eq!(message, [0x77; 64], "open_psk (sha512)");
        let hits = found(&img, &psk_secrets);
        if !hits.is_empty() {
            failures.push(format!(
                "open_psk_in_place (sha512), key {seed:#x}: {hits:?}"
            ));
        }
    }
}

fn check_export_only_sha512_residue(failures: &mut Vec<String>) {
    let suite = Suite::new(PqKem::MlKem1024P384, Kdf::Sha512, HpkeAead::ExportOnly);
    for (seed, byte) in [(0x31u8, 0x5au8), (0xc4, 0xa3)] {
        let kp = KeyPair::from_private(PqKem::MlKem1024P384, &[seed; 32]).unwrap();
        let eseed = [byte; hybrid::ENCAPS_RANDOMNESS_LEN];

        let (ct, base_secrets) = sha512_secrets(suite, &kp, byte, false);
        let mut setup_s = || {
            let got = pq::setup_sender_derand(suite, black_box(kp.public()), INFO, &eseed);
            black_box(&got);
        };
        setup_s();
        let hits = found(&image(&mut setup_s), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_derand (export-only sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let mut setup_r = || {
            let got = pq::setup_receiver(suite, black_box(&ct), &kp, INFO);
            black_box(&got);
        };
        setup_r();
        let hits = found(&image(&mut setup_r), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_receiver (export-only sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let (ct_psk, psk_secrets) = sha512_secrets(suite, &kp, byte, true);
        let mut setup_sp = || {
            let got = pq::setup_sender_psk_derand(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                &eseed,
            );
            black_box(&got);
        };
        setup_sp();
        let hits = found(&image(&mut setup_sp), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_psk_derand (export-only sha512), key {seed:#x}: {hits:?}"
            ));
        }

        let mut setup_rp = || {
            let got = pq::setup_receiver_psk(
                suite,
                black_box(&ct_psk),
                &kp,
                INFO,
                black_box(&PSK),
                PSK_ID,
            );
            black_box(&got);
        };
        setup_rp();
        let hits = found(&image(&mut setup_rp), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_receiver_psk (export-only sha512), key {seed:#x}: {hits:?}"
            ));
        }
    }
}

#[inline(never)]
fn one_stage_export_only_secrets(
    suite: Suite,
    kp: &KeyPair,
    byte: u8,
    with_psk: bool,
) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let eseed = vec![byte; suite.kem.randomness_len()];
    let mut shared = [0u8; 32];
    let ct = match suite.kem {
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
    let suite_id = suite.suite_id();
    let (mode, psk, psk_id): (u8, &[u8], &[u8]) = if with_psk {
        (1, &PSK[..], PSK_ID)
    } else {
        (0, b"", b"")
    };
    let mut secrets = length_prefixed(psk);
    secrets.extend_from_slice(&length_prefixed(&shared));
    let mut ctx_bytes = vec![mode];
    ctx_bytes.extend_from_slice(&length_prefixed(psk_id));
    ctx_bytes.extend_from_slice(&length_prefixed(INFO));
    let exporter = one_stage_labeled_derive(
        suite.kdf,
        &suite_id,
        &secrets,
        b"secret",
        &ctx_bytes,
        suite.kdf.nh(),
    );

    let (enc, ctx) = if with_psk {
        pq::setup_sender_psk_derand(suite, kp.public(), INFO, psk, psk_id, &eseed).unwrap()
    } else {
        pq::setup_sender_derand(suite, kp.public(), INFO, &eseed).unwrap()
    };
    assert_eq!(enc.as_bytes(), ct.as_slice(), "one-stage export-only enc");
    let mut x = [0u8; 32];
    ctx.export(b"ctx", &mut x).unwrap();
    assert_eq!(
        x.to_vec(),
        one_stage_labeled_derive(suite.kdf, &suite_id, &exporter, b"sec", b"ctx", 32),
        "one-stage export-only exporter by hand"
    );

    let mut out = vec![("exporter".into(), exporter)];
    if with_psk {
        out.push(("psk".into(), PSK.to_vec()));
    }
    (ct, out)
}

fn check_export_only_one_stage_residue(label: &str, suite: Suite, failures: &mut Vec<String>) {
    for (seed, byte) in [(0x31u8, 0x5au8), (0xc4, 0xa3)] {
        let kp = KeyPair::from_private(suite.kem, &[seed; 32]).unwrap();
        let eseed = vec![byte; suite.kem.randomness_len()];

        let (ct, base_secrets) = one_stage_export_only_secrets(suite, &kp, byte, false);
        let mut setup_s = || {
            let got = pq::setup_sender_derand(suite, black_box(kp.public()), INFO, &eseed);
            black_box(&got);
        };
        setup_s();
        let hits = found(&image(&mut setup_s), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_derand ({label}), key {seed:#x}: {hits:?}"
            ));
        }

        let mut setup_r = || {
            let got = pq::setup_receiver(suite, black_box(&ct), &kp, INFO);
            black_box(&got);
        };
        setup_r();
        let hits = found(&image(&mut setup_r), &base_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!("setup_receiver ({label}), key {seed:#x}: {hits:?}"));
        }

        let (ct_psk, psk_secrets) = one_stage_export_only_secrets(suite, &kp, byte, true);
        let mut setup_sp = || {
            let got = pq::setup_sender_psk_derand(
                suite,
                black_box(kp.public()),
                INFO,
                black_box(&PSK),
                PSK_ID,
                &eseed,
            );
            black_box(&got);
        };
        setup_sp();
        let hits = found(&image(&mut setup_sp), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_sender_psk_derand ({label}), key {seed:#x}: {hits:?}"
            ));
        }

        let mut setup_rp = || {
            let got = pq::setup_receiver_psk(
                suite,
                black_box(&ct_psk),
                &kp,
                INFO,
                black_box(&PSK),
                PSK_ID,
            );
            black_box(&got);
        };
        setup_rp();
        let hits = found(&image(&mut setup_rp), &psk_secrets);
        if !hits.is_empty() && !cfg!(debug_assertions) {
            failures.push(format!(
                "setup_receiver_psk ({label}), key {seed:#x}: {hits:?}"
            ));
        }
    }
}

#[test]
fn pq_one_shots_leave_no_key_schedule_output() {
    // A thread of its own, so that the stack is large enough whatever the
    // test runner's default.
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:#?}");
}

/// A key pair holds its seed expanded, ML-KEM-1024's decapsulation key
/// among it. Built in a local and returned from there, that key was left
/// whole in the frame that built it; built in a wiped slot, it is not.
/// The pair is dropped where it lies, so that the only copies are the
/// library's. Looks for any eight-byte run of the key's secret part, the
/// encoded `s` (its first 1536 bytes), after `from_private` and `generate`.
/// Optimised builds only, as for the setup above: unoptimised, moving the
/// pair out of its slot is a chain of calls, each with a copy.
fn key_pairs() -> Vec<String> {
    let mut failures = Vec::new();
    let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    let wide = hybrid::expand_seed(&seed);
    let mut ek = [0u8; ic_mlkem::kem1024::ENCAPS_KEY_LEN];
    let mut dk = [0u8; ic_mlkem::kem1024::DECAPS_KEY_LEN];
    ic_mlkem::MlKem1024::keygen_deterministic(
        wide[..32].try_into().unwrap(),
        wide[32..64].try_into().unwrap(),
        &mut ek,
        &mut dk,
    )
    .unwrap();
    let secrets = vec![
        ("s".to_string(), dk[..1536].to_vec()),
        ("dk_t_p384".to_string(), wide[64..112].to_vec()),
    ];

    let mut from_private = || {
        let kp = KeyPair::from_private(PqKem::MlKem1024P384, black_box(&seed));
        black_box(&kp);
    };
    from_private();
    let hits = found(&image(&mut from_private), &secrets);
    if !hits.is_empty() && !cfg!(debug_assertions) {
        failures.push(format!("from_private: {hits:?}"));
    }

    /// The seed, then the pairwise consistency test's randomness.
    struct Seeded([u8; 32]);
    impl RandomSource for Seeded {
        fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
            for (o, s) in out.iter_mut().zip(self.0.iter().cycle()) {
                *o = *s;
            }
            Ok(())
        }
    }
    let mut generate = || {
        let kp = KeyPair::generate(PqKem::MlKem1024P384, &mut Seeded(black_box(seed)));
        black_box(&kp);
    };
    generate();
    let hits = found(&image(&mut generate), &secrets);
    if !hits.is_empty() && !cfg!(debug_assertions) {
        failures.push(format!("generate: {hits:?}"));
    }

    // MLKEM768-P256 key pair: no run of its ML-KEM-768 secret `s` (1152 bytes)
    // or P-256 scalar remains after `from_private` or `generate`.
    let wide768 = ic_hpke::mlkem768_p256::expand_seed(&seed);
    let mut ek768 = [0u8; ic_mlkem::kem::ENCAPS_KEY_LEN];
    let mut dk768 = [0u8; ic_mlkem::kem::DECAPS_KEY_LEN];
    ic_mlkem::MlKem768::keygen_deterministic(
        wide768[..32].try_into().unwrap(),
        wide768[32..64].try_into().unwrap(),
        &mut ek768,
        &mut dk768,
    )
    .unwrap();
    let secrets768 = vec![
        ("s768".to_string(), dk768[..1152].to_vec()),
        ("dk_t_p256".to_string(), wide768[64..96].to_vec()),
    ];
    let mut from_private_768 = || {
        let kp = KeyPair::from_private(PqKem::MlKem768P256, black_box(&seed));
        black_box(&kp);
    };
    from_private_768();
    let hits = found(&image(&mut from_private_768), &secrets768);
    if !hits.is_empty() && !cfg!(debug_assertions) {
        failures.push(format!("from_private (mlkem768-p256): {hits:?}"));
    }
    failures
}

#[test]
fn key_pairs_leave_no_expanded_key() {
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(key_pairs)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:#?}");
}
