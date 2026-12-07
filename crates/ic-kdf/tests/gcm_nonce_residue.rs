//! Without `std`, nothing scrubs the stack after AES-GCM, so what its frames
//! hold when they die is what stays. The nonce is secret where it is HPKE's
//! base nonce, or derived from it, so this checks that no eight-byte run of
//! it is left in the painted stack below the caller after `Aes256Gcm` seals
//! and opens (docs/CONSTANT_TIME.md, "Keyed in place").
//!
//! It lives here because `ic-cipher`'s own tests cannot run without `std`:
//! its dev-dependencies turn `std` on for it. This crate's tests without
//! `std` keep `ic-cipher` without it, so `Aes256Gcm` is the portable path,
//! whose CTR loop kept eight bytes of the counter block in a callee-saved
//! register across each `encrypt_blocks` call until 2026-12-06. With `std`
//! it is the AES-NI path, which kept `J0` the same way; `ic-cipher`'s unit
//! test `no_path_leaves_the_nonce_in_dead_stack` covers each of its kernels.
//!
//! Optimised builds only: unoptimised, every local is a stack slot of its
//! own, and the claim is for what ships, which is what was measured.

#![cfg(all(not(miri), not(debug_assertions)))]

use ic_cipher::Aes256Gcm;
use ic_core::traits::Aead;
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than AES-GCM's
/// frames.
const REGION: usize = 32 * 1024;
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

#[test]
fn aes_gcm_leaves_no_nonce() {
    // On the heap, so that no copy of it is the test's own.
    let nonce: Box<[u8; 12]> = black_box(Box::new([
        0x91, 0x22, 0xb3, 0x44, 0xd5, 0x66, 0xf7, 0x18, 0x29, 0x3a, 0x4b, 0x5c,
    ]));
    let mut slot = None;
    let aead = Aes256Gcm::new_in(&mut slot, &[0x3c; 32]).unwrap();
    let mut left = Vec::new();
    for len in [16usize, 64, 200, 1024] {
        let mut m = vec![0x77u8; len];
        let mut tag = [0u8; 16];
        let mut f = || {
            m.fill(0x77);
            aead.seal_detached(&nonce[..], b"aad", &mut m, &mut tag)
                .unwrap();
            aead.open_detached(&nonce[..], b"aad", &mut m, &tag)
                .unwrap();
        };
        f();
        let img = image(&mut f);
        if nonce.windows(8).any(|run| img.windows(8).any(|w| w == run)) {
            left.push(len);
        }
    }
    assert!(left.is_empty(), "nonce left after {left:?}-byte messages");
}
