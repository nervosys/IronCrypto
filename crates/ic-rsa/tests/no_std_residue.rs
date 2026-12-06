//! Without `std`, nothing scrubs the stack after finite-field Diffie-Hellman,
//! so what its frames hold when they die is what stays. This checks the
//! shared secret is not among it: after `Ffdhe2048::agree`, no sixteen-byte
//! run of the secret, in either byte order, is left in the painted stack
//! below the caller (docs/CONSTANT_TIME.md, "Ed448, RSA and FFDH residue without
//! `std`").
//!
//! Before 2026-12-06 the exponentiation built its result in a local and
//! returned a copy, twice over (`pow_mont`, then `pow`), and `ffdh`'s wipe
//! reached only the last copy: the whole secret was left 31 to 34 KiB down.
//! It checks the secret only: the exponentiation's temporaries depend on the
//! private key too, and stay without `std`. Sixteen bytes, two words: the
//! copies this looks for are whole numbers.
//!
//! Optimised builds only (`scripts/check.sh` runs it with `--release`): an
//! unoptimised build keeps the result in temporaries of its own, 40 KiB
//! down on x86-64, that no release build has.

#![cfg(all(not(feature = "std"), not(miri), not(debug_assertions)))]

use ic_core::traits::KeyAgreement;
use ic_rsa::Ffdhe2048;
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than the
/// exponentiation's frames (48 KiB in a release build).
const REGION: usize = 160 * 1024;
const PAINT: u8 = 0xA5;
/// The shortest run of the secret looked for.
const RUN: usize = 16;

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
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it
        // is mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    out
}

fn key(fill: u8) -> Vec<u8> {
    let mut k: Vec<u8> = (0..Ffdhe2048::PRIVATE_KEY_LEN)
        .map(|i| fill ^ (i as u8).wrapping_mul(53))
        .collect();
    k[0] |= 0x80;
    k
}

fn check() {
    let mut peer = vec![0u8; Ffdhe2048::PUBLIC_KEY_LEN];
    Ffdhe2048::public_key(&key(0x17), &mut peer).unwrap();
    let mut failures = Vec::new();
    for fill in [0x3c, 0xd2] {
        let private = key(fill);
        let mut z = vec![0u8; Ffdhe2048::SHARED_SECRET_LEN];
        let mut f = || Ffdhe2048::agree(black_box(&private), &peer, &mut z).unwrap();
        f();
        let img = image(&mut f);
        let reversed: Vec<u8> = z.iter().rev().copied().collect();
        for (form, value) in [("big-endian", &z), ("little-endian", &reversed)] {
            if let Some(at) = value
                .windows(RUN)
                .find_map(|run| img.windows(RUN).position(|w| w == run))
            {
                failures.push(format!(
                    "key {fill:#x}: shared secret, {form}, {} bytes down",
                    REGION - at
                ));
            }
        }
    }
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}

#[test]
fn ffdh_agree_leaves_no_shared_secret() {
    // Its own thread, for the stack: the painted region and the
    // exponentiation's frames, in an unoptimised build, do not fit the
    // default test thread's.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(check)
        .unwrap()
        .join()
        .unwrap();
}
