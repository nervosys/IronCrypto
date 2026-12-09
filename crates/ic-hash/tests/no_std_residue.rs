//! What a SHA-2 one-shot `digest` leaves in dead stack once it returns: no
//! run of the end of the message, the part of it that sits in the block
//! buffer rather than being compressed straight from the caller's slice.
//! For a key derivation that is key material.
//!
//! Without `std` nothing scrubs the stack afterwards, so a copy of the state
//! that a frame holds when it dies is what stays. This paints the stack below
//! the caller, hashes a secret whose last block is partial, and fails on any
//! eight-byte run of it, as bytes, reversed, or as the big-endian words of
//! the message schedule (docs/CONSTANT_TIME.md, "Residue follow-ups").
//!
//! Before 2026-12-07, `digest` without SHA-NI or SHA-512's x86-64 one-shot
//! (so on every target without `std`) finished its hasher by value, and the
//! state it was moved from, buffer and all, was left where nothing dropped
//! it.
//!
//! Optimised builds only: an unoptimised build keeps temporaries of its own,
//! which is not what was measured.

#![cfg(all(not(miri), not(debug_assertions)))]

use ic_core::traits::Digest;
use std::collections::HashSet;
use std::hint::black_box;

/// Bytes painted and read back below the probe.
const REGION: usize = 16 * 1024;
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

/// Every eight-byte run of `secret` that `img` holds, as bytes, reversed or
/// as four-byte words each reversed. Runs of fewer than four distinct bytes
/// are skipped.
fn found(img: &[u8], secret: &[u8]) -> Vec<String> {
    let runs: HashSet<&[u8]> = img.windows(8).collect();
    let reversed: Vec<u8> = secret.iter().rev().copied().collect();
    let words: Vec<u8> = secret
        .chunks(4)
        .flat_map(|c| c.iter().rev().copied())
        .collect();
    let mut hits = Vec::new();
    for (form, bytes) in [
        ("bytes", secret),
        ("reversed", &reversed),
        ("words", &words),
    ] {
        let n = bytes
            .windows(8)
            .filter(|run| {
                let mut distinct = run.to_vec();
                distinct.sort_unstable();
                distinct.dedup();
                distinct.len() >= 4 && runs.contains(*run)
            })
            .count();
        if n > 0 {
            hits.push(format!("{form}: {n} runs"));
        }
    }
    hits
}

fn secret(len: usize, fill: u8) -> Vec<u8> {
    (0..len)
        .map(|i| fill ^ (i as u8).wrapping_mul(29))
        .collect()
}

/// `D::digest` of `len` secret bytes, on a painted stack, for each of two
/// secrets.
fn check<D: Digest>(name: &str, block: usize, failures: &mut Vec<String>) {
    // A partial last block of each kind: short of the length field, past
    // it (so that the padding takes a second block), and after a whole
    // block compressed straight from the input.
    for len in [block - 24, block + block / 2, 2 * block - 8] {
        for fill in [0x3cu8, 0xd2] {
            let msg = secret(len, fill);
            let img = image(&mut || {
                let out = D::digest(black_box(&msg)).unwrap();
                black_box(&out);
            });
            let hits = found(&img, &msg);
            if !hits.is_empty() {
                failures.push(format!("{name}, {len} bytes, {fill:#x}: {hits:?}"));
            }
        }
    }
}

#[test]
fn digest_leaves_no_run_of_the_message() {
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let mut failures = Vec::new();
            check::<ic_hash::Sha256>("SHA-256", 64, &mut failures);
            check::<ic_hash::Sha224>("SHA-224", 64, &mut failures);
            check::<ic_hash::Sha512>("SHA-512", 128, &mut failures);
            check::<ic_hash::Sha384>("SHA-384", 128, &mut failures);
            check::<ic_hash::Sha3_256>("SHA3-256", 136, &mut failures);
            check::<ic_hash::Sha3_512>("SHA3-512", 72, &mut failures);
            for (name, rate, run) in [
                (
                    "SHAKE128",
                    168usize,
                    ic_hash::Shake128::xof as fn(&[u8], &mut [u8]) -> ic_core::Result<()>,
                ),
                ("SHAKE256", 136usize, ic_hash::Shake256::xof),
            ] {
                for len in [rate - 24, rate + rate / 2, 2 * rate - 8] {
                    for fill in [0x3cu8, 0xd2] {
                        let msg = secret(len, fill);
                        let img = image(&mut || {
                            let mut out = [0u8; 64];
                            run(black_box(&msg), &mut out).unwrap();
                            black_box(&out);
                        });
                        let hits = found(&img, &msg);
                        if !hits.is_empty() {
                            failures.push(format!("{name}, {len} bytes, {fill:#x}: {hits:?}"));
                        }
                    }
                }
            }
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}
