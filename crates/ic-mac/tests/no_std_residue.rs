//! What HMAC one-shot `mac` and streaming `new` + `update` + `finalize_into`
//! leave in dead stack once they return: no eight-byte run of the key, the
//! ipad/opad-XOR'd key, or the message.
//!
//! Optimised builds only: an unoptimised build keeps temporaries of its own,
//! which is not what is measured.

#![cfg(all(not(miri), not(debug_assertions)))]

use ic_core::traits::internal::Mac;
use std::collections::HashSet;
use std::hint::black_box;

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

fn check<M: Mac>(name: &str, block: usize, failures: &mut Vec<String>) {
    for key_len in [32usize, block - 8, block, block + 32] {
        for msg_len in [32usize, block - 24, block + block / 2, 2 * block - 8] {
            let key = secret(key_len, 0x3c);
            let msg = secret(msg_len, 0xd2);
            let ipad_key: Vec<u8> = key.iter().map(|b| b ^ 0x36).collect();
            let opad_key: Vec<u8> = key.iter().map(|b| b ^ 0x5c).collect();

            // One-shot path.
            let img = image(&mut || {
                let tag = M::mac(black_box(&key), black_box(&msg)).unwrap();
                black_box(&tag);
            });
            for (label, needle) in [
                ("key", &key),
                ("ipad", &ipad_key),
                ("opad", &opad_key),
                ("msg", &msg),
            ] {
                let hits = found(&img, needle);
                if !hits.is_empty() {
                    failures.push(format!(
                        "{name} one-shot (k={key_len}, m={msg_len}) {label}: {hits:?}"
                    ));
                }
            }

            // Keyed-in-place streaming + finalize_into path (the zero-residue
            // streaming API used by HKDF/PBKDF2; see docs/CONSTANT_TIME.md).
            let img = image(&mut || {
                let mut slot = ic_core::WipedSlot::<M>::new();
                let mac = M::new_in(slot.slot(), black_box(&key)).unwrap();
                let mid = msg.len() / 2;
                mac.update(black_box(&msg[..mid]));
                mac.update(black_box(&msg[mid..]));
                let mut out = [0u8; 64];
                mac.finalize_into(&mut out[..M::TAG_LEN]);
                black_box(&out);
            });
            for (label, needle) in [
                ("key", &key),
                ("ipad", &ipad_key),
                ("opad", &opad_key),
                ("msg", &msg),
            ] {
                let hits = found(&img, needle);
                if !hits.is_empty() {
                    failures.push(format!(
                        "{name} new_in+finalize_into (k={key_len}, m={msg_len}) {label}: {hits:?}"
                    ));
                }
            }
        }
    }
}

#[test]
fn hmac_leaves_no_key_or_message() {
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            let mut failures = Vec::new();
            check::<ic_mac::HmacSha256>("HMAC-SHA-256", 64, &mut failures);
            check::<ic_mac::HmacSha384>("HMAC-SHA-384", 128, &mut failures);
            check::<ic_mac::HmacSha512>("HMAC-SHA-512", 128, &mut failures);
            check::<ic_mac::HmacSha512_256>("HMAC-SHA-512/256", 128, &mut failures);
            check::<ic_mac::HmacSha512_224>("HMAC-SHA-512/224", 128, &mut failures);
            failures
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}
