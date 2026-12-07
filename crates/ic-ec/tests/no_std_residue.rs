//! Without `std`, nothing scrubs the stack after Ed448's key derivation, so
//! what its frames hold when they die is what stays. This checks the named
//! secrets are not among it: after `Ed448::public_key`, `Ed448::sign` and
//! `Ed448Key::from_seed`, no eight-byte run of the seed, the scalar or the
//! nonce prefix is left in the painted stack below the caller, and after
//! `Ed25519Key::from_seed`, none of the scalar or the prefix
//! (docs/CONSTANT_TIME.md, "Ed448, RSA and FFDH residue without `std`", and
//! "The key `from_seed` returned, left in its own frame"). The caller drops
//! each key `from_seed` returns where it was returned, which wipes it, so
//! that a copy found is one the library left.
//!
//! Before 2026-12-06 the seed's SHAKE256 state was copied when
//! `finalize_xof` took it by value and the copy left behind held the seed,
//! and the scalar and prefix were built in locals and then copied into the
//! key. It checks the named values only: the field arithmetic's temporaries
//! are secret-dependent too, and stay; only a `std` build's scrub clears them.

#![cfg(all(not(feature = "std"), not(miri)))]

use ic_core::traits::{Digest, SignatureScheme, Xof};
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than Ed448's frames.
const REGION: usize = 64 * 1024;
const PAINT: u8 = 0xA5;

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

/// The Ed448 seed, and the scalar and prefix RFC 8032 section 5.2.5 expands
/// it to.
fn secrets(seed: &[u8; 57]) -> [(&'static str, Vec<u8>); 3] {
    let mut h = [0u8; 114];
    let mut x = ic_hash::Shake256::default();
    Xof::update(&mut x, seed);
    Xof::finalize_xof(x, &mut h).unwrap();
    let mut s = h[..57].to_vec();
    s[0] &= 0xfc;
    s[55] |= 0x80;
    s[56] = 0;
    [
        ("seed", seed.to_vec()),
        ("scalar", s),
        ("prefix", h[57..].to_vec()),
    ]
}

/// The Ed25519 seed, and the scalar and prefix RFC 8032 section 5.1.5
/// expands it to.
fn secrets_25519(seed: &[u8; 32]) -> [(&'static str, Vec<u8>); 3] {
    let h = ic_hash::Sha512::digest(seed).unwrap();
    let mut s = h[..32].to_vec();
    s[0] &= 248;
    s[31] &= 127;
    s[31] |= 64;
    [
        ("seed", seed.to_vec()),
        ("scalar", s),
        ("prefix", h[32..].to_vec()),
    ]
}

/// Those of `secrets` in `names` any eight-byte run of which is in `img`.
fn found(img: &[u8], secrets: [(&'static str, Vec<u8>); 3], names: &[&str]) -> Vec<&'static str> {
    let mut hits = Vec::new();
    for (name, value) in secrets {
        if names.contains(&name) && value.windows(8).any(|run| img.windows(8).any(|w| w == run)) {
            hits.push(name);
        }
    }
    hits
}

fn seed(fill: u8) -> [u8; 57] {
    core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(29))
}

#[test]
fn ed448_leaves_no_seed_scalar_or_prefix() {
    let mut failures = Vec::new();
    for fill in [0x3c, 0xd2] {
        let seed = seed(fill);
        let mut out = [0u8; 114];
        let all: &[&str] = &["seed", "scalar", "prefix"];
        let mut ops: [(&str, &[&str], Box<dyn FnMut()>); 3] = [
            (
                "public_key",
                all,
                Box::new(|| {
                    ic_ec::Ed448::public_key(black_box(&seed), &mut out[..57]).unwrap();
                }),
            ),
            (
                "from_seed",
                all,
                Box::new(|| {
                    // Dropped here, where it was returned, which wipes it:
                    // the caller holds no copy of its own.
                    let key = ic_ec::Ed448Key::from_seed(black_box(&seed));
                    black_box(&key);
                }),
            ),
            (
                "sign",
                all,
                Box::new(|| {
                    let mut sig = [0u8; 114];
                    ic_ec::Ed448::sign(black_box(&seed), b"residue", &mut sig).unwrap();
                    black_box(&sig);
                }),
            ),
        ];
        for (name, names, f) in ops.iter_mut() {
            f();
            let img = image(f.as_mut());
            let hits = found(&img, secrets(&seed), names);
            if !hits.is_empty() {
                failures.push(format!("{name}, seed {fill:#x}: {hits:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}

#[test]
fn ed25519_from_seed_leaves_no_scalar_or_prefix() {
    let mut failures = Vec::new();
    for fill in [0x3c, 0xd2] {
        let seed: [u8; 32] = core::array::from_fn(|i| fill ^ (i as u8).wrapping_mul(29));
        let mut f = || {
            // Dropped here, where it was returned, which wipes it.
            let key = ic_ec::Ed25519Key::from_seed(black_box(&seed));
            black_box(&key);
        };
        f();
        let img = image(&mut f);
        let hits = found(&img, secrets_25519(&seed), &["scalar", "prefix"]);
        if !hits.is_empty() {
            failures.push(format!("from_seed, seed {fill:#x}: {hits:?}"));
        }
    }
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}
