//! Without `std`, nothing scrubs the stack after HKDF, so what its frames
//! hold when they die is what stays. This checks the named secrets are not
//! among it: after `Hkdf::derive` with HMAC-SHA-256 and HMAC-SHA-384, no
//! eight-byte run of the input keying material or of any block of output
//! `T(i)` is left in the painted stack below the caller, in the byte order
//! it has as bytes or as the hash's message-schedule words; for SHA-256, nor
//! of the PRK (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue").
//!
//! Before 2026-12-06 SHA-2's finalization took its state by value and
//! returned the chaining value by value, HMAC's took the `Hmac` by value and
//! each hash's state with it, and HKDF kept each `T(i)` in a local it did
//! not wipe: the input keying material and two blocks of output were left.
//!
//! What it does not check, because it is still there: `Mac::new` returns
//! the keyed `Hmac` by value, and a SHA-384 state carries the message
//! schedule of the last block it compressed, here the PRK XOR the pads, so
//! the moved-from copy of that one key setup keeps the PRK in that form.
//! The compressions' own temporaries depend on the key too, and stay.

#![cfg(all(not(feature = "std"), not(miri)))]

use ic_core::traits::{Kdf, Mac};
use ic_kdf::Hkdf;
use ic_mac::{HmacSha256, HmacSha384};
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than HKDF's frames
/// (9 KiB in a release build before the change).
const REGION: usize = 64 * 1024;
const PAINT: u8 = 0xA5;
const SALT: &[u8] = b"no_std residue salt";
const INFO: &[u8] = b"no_std residue info";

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

/// RFC 5869 by hand, through the public HMAC: the PRK and every `T(i)`
/// covering `len` bytes.
fn reference<M: Mac>(ikm: &[u8], len: usize) -> Vec<(String, Vec<u8>)> {
    let prk = M::mac(SALT, ikm).unwrap().as_ref().to_vec();
    let mut out = vec![
        ("ikm".to_string(), ikm.to_vec()),
        ("prk".into(), prk.clone()),
    ];
    let mut previous: Vec<u8> = Vec::new();
    let mut got = 0;
    for i in 1u8.. {
        if got >= len {
            break;
        }
        let mut m = M::new(&prk).unwrap();
        m.update(&previous);
        m.update(INFO);
        m.update(&[i]);
        previous = m.finalize().unwrap().as_ref().to_vec();
        got += previous.len();
        out.push((format!("T{i}"), previous.clone()));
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

fn ikm(fill: u8) -> [u8; 32] {
    core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(29))
}

/// `prk`: whether to look for the PRK too. `derive` is `Hkdf::<M>::derive`,
/// passed in because `Hkdf`'s bound is not one a test can name.
fn check<M: Mac>(
    name: &str,
    prk: bool,
    derive: fn(&[u8], &[u8], &[u8], &mut [u8]) -> ic_core::Result<()>,
    failures: &mut Vec<String>,
) {
    for fill in [0x3c, 0xd2] {
        let ikm = ikm(fill);
        // Two blocks and part of a third.
        let len = 2 * M::TAG_LEN + 16;
        let secrets = reference::<M>(&ikm, len);
        let mut out = vec![0u8; len];
        let mut f = || derive(black_box(&ikm), SALT, INFO, &mut out).unwrap();
        f();
        let img = image(&mut f);
        let mut want = Vec::new();
        for (n, v) in &secrets {
            if n.starts_with('T') {
                want.extend_from_slice(v);
            }
        }
        assert_eq!(out[..], want[..len], "{name}: RFC 5869 by hand disagrees");
        let looked: Vec<_> = secrets
            .iter()
            .filter(|(n, _)| prk || n != "prk")
            .cloned()
            .collect();
        let hits = found(&img, &looked);
        if !hits.is_empty() {
            failures.push(format!("{name}, ikm {fill:#x}: {hits:?}"));
        }
    }
}

#[test]
fn hkdf_leaves_no_ikm_or_output() {
    let mut failures = Vec::new();
    check::<HmacSha256>(
        "HKDF-SHA-256",
        true,
        Hkdf::<HmacSha256>::derive,
        &mut failures,
    );
    check::<HmacSha384>(
        "HKDF-SHA-384",
        false,
        Hkdf::<HmacSha384>::derive,
        &mut failures,
    );
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}
