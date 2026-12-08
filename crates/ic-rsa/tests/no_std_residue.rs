//! Without `std`, nothing scrubs the stack after finite-field Diffie-Hellman
//! or an RSA key operation, so what their frames hold when they die is what
//! stays. This checks that the named secrets are not among it, in the
//! painted stack below the caller, in either byte order:
//!
//! - after `Ffdhe2048::public_key` and `Ffdhe2048::agree`, and the same two
//!   on `Modp2048`, no sixteen-byte run of the private key or the shared
//!   secret (docs/CONSTANT_TIME.md, "Ed448, RSA and FFDH residue without
//!   `std`" and "Residue follow-ups");
//! - after `RsaPrivateKey::from_primes`, `generate`, `raw_private`,
//!   `exponent_bytes` and the primality test on each prime, no eight-byte
//!   run of `p`, `q`, `p - 1`, `q - 1`, `d`, `dP`, `dQ` or `qInv`
//!   (docs/CONSTANT_TIME.md, "RSA keys built in place"), nor of the
//!   exponent blinding values: the key's blinding key, the factors `kP` and
//!   `kQ` of the operation checked, and the blinded exponents
//!   `dP + kP (p - 1)` and `dQ + kQ (q - 1)`.
//!
//! With `std` it runs too: the scrubs cover the key operations, and the
//! primality test, which has none, runs the IFMA exponentiation there.
//!
//! Before 2026-12-06 the exponentiation built its result in a local and
//! returned a copy, twice over (`pow_mont`, then `pow`), and `ffdh`'s wipe
//! reached only the last copy: the whole secret was left 31 to 34 KiB down.
//! Before 2026-12-07 the private exponent was decoded into an `Option` and
//! moved into its variable through `xmm6`, which the Windows x64
//! convention has a callee save, and the exponentiation's callees saved it:
//! its two low words were left 45 KiB down, after all three operations.
//! Until then too an RSA key was built in locals and moved, 4.5 KiB at a
//! time, through four frames, and the Montgomery products kept the words of
//! the prime they reduced by in their spill slots: `from_primes` left up to
//! ten copies of each prime and four of each CRT value, and `generate` and
//! the private operation left all of `q`. The primality test left words of
//! the prime it accepted, from its trial division's `u128` remainders and
//! from its squarings' products; with `std`, the IFMA exponentiation
//! returned its last power, `n - 1` for a prime, by value, and two copies
//! of it were left.
//!
//! It checks the named values only: the exponentiations' temporaries depend
//! on the private key too. Sixteen bytes, two words, for FFDH: the copies it
//! looks for are whole numbers or pairs of words. Eight for RSA, one word,
//! since a spill slot holds one.
//!
//! Optimised builds only (`scripts/check.sh` runs it with `--release`): an
//! unoptimised build keeps the result in temporaries of its own, 40 KiB
//! down on x86-64, that no release build has.

#![cfg(all(not(miri), not(debug_assertions)))]

use ic_core::traits::KeyAgreement;
use ic_rsa::{Ffdhe2048, Modp2048, RsaPrivateKey};
use std::hint::black_box;

/// Bytes painted and read back below the probe: deeper than the
/// exponentiation's frames (48 KiB in a release build) and key generation's
/// (under 30 KiB).
const REGION: usize = 160 * 1024;
const PAINT: u8 = 0xA5;
/// The shortest run of an FFDH secret looked for.
const RUN: usize = 16;
/// The shortest run of an RSA secret looked for.
const RSA_RUN: usize = 8;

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

fn key<K: KeyAgreement>(fill: u8) -> Vec<u8> {
    let mut k: Vec<u8> = (0..K::PRIVATE_KEY_LEN)
        .map(|i| fill ^ (i as u8).wrapping_mul(53))
        .collect();
    k[0] |= 0x80;
    k
}

/// Where any `run`-byte run of `value`, in either byte order, is in `img`:
/// the form and the depth below the probe. Runs of fewer than four distinct
/// bytes are skipped: a value's leading zeros are not a copy of it.
fn find_run(img: &[u8], value: &[u8], run: usize) -> Option<(&'static str, usize)> {
    let reversed: Vec<u8> = value.iter().rev().copied().collect();
    for (form, v) in [("big-endian", value), ("little-endian", &reversed[..])] {
        if let Some(at) = v
            .windows(run)
            .filter(|r| {
                let mut d = r.to_vec();
                d.sort_unstable();
                d.dedup();
                d.len() >= 4
            })
            .find_map(|r| img.windows(run).position(|w| w == r))
        {
            return Some((form, REGION - at));
        }
    }
    None
}

fn find(img: &[u8], value: &[u8]) -> Option<(&'static str, usize)> {
    find_run(img, value, RUN)
}

fn check_group<K: KeyAgreement>(failures: &mut Vec<String>) {
    let mut peer = vec![0u8; K::PUBLIC_KEY_LEN];
    K::public_key(&key::<K>(0x17), &mut peer).unwrap();
    for fill in [0x3c, 0xd2] {
        let private = key::<K>(fill);
        let mut z = vec![0u8; K::SHARED_SECRET_LEN];
        K::agree(&private, &peer, &mut z).unwrap();
        let mut out = vec![0u8; K::PUBLIC_KEY_LEN];
        for op in ["public_key", "agree"] {
            let mut f = || {
                if op == "agree" {
                    K::agree(black_box(&private), &peer, &mut out).unwrap();
                } else {
                    K::public_key(black_box(&private), &mut out).unwrap();
                }
            };
            f();
            let img = image(&mut f);
            for (name, value) in [("private key", &private), ("shared secret", &z)] {
                if let Some((form, depth)) = find(&img, value) {
                    failures.push(format!(
                        "{} {op}, key {fill:#x}: {name}, {form}, {depth} bytes down",
                        K::NAME
                    ));
                }
            }
        }
    }
}

fn check() {
    let mut failures = Vec::new();
    check_group::<Ffdhe2048>(&mut failures);
    // An RFC 3526 group: the same code over a different prime.
    check_group::<Modp2048>(&mut failures);
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}

#[test]
fn ffdh_leaves_no_private_key_or_shared_secret() {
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

/// A deterministic random source, so that two runs from one seed generate
/// one key and draw one sequence of Miller-Rabin bases.
fn rng(seed: u8) -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[seed; 48], b"ic-rsa no_std residue").unwrap()
}

/// `x - 1` for an odd `x`, big-endian: the low byte's bit cleared.
fn minus_one(x: &[u8]) -> Vec<u8> {
    let mut v = x.to_vec();
    if let Some(last) = v.last_mut() {
        *last &= !1;
    }
    v
}

/// `p`, `q`, `d`, `dP`, `dQ` and `qInv` of a key, big-endian, and `p - 1`
/// and `q - 1`: Miller-Rabin's `n - 1`, which its last power equals when
/// the candidate is prime.
fn rsa_secrets(key: &RsaPrivateKey) -> Vec<(&'static str, Vec<u8>)> {
    let half = key.size() / 2;
    let (mut p, mut q) = (vec![0u8; half], vec![0u8; half]);
    key.prime_bytes(&mut p, &mut q).unwrap();
    let (mut dp, mut dq, mut qinv) = (vec![0u8; half], vec![0u8; half], vec![0u8; half]);
    key.crt_exponent_bytes(&mut dp, &mut dq, &mut qinv).unwrap();
    let mut d = vec![0u8; key.size()];
    key.exponent_bytes(&mut d).unwrap();
    let (p1, q1) = (minus_one(&p), minus_one(&q));
    vec![
        ("p", p),
        ("q", q),
        ("p - 1", p1),
        ("q - 1", q1),
        ("d", d),
        ("dP", dp),
        ("dQ", dq),
        ("qInv", qinv),
    ]
}

/// The call count the checked private operation runs at.
const COUNT: u32 = 3;

/// The exponent blinding values of the private operation on `c` at
/// [`COUNT`]: the blinding key, `kP`, `kQ`, and the two blinded exponents.
fn blinding_secrets(key: &RsaPrivateKey, c: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let len = key.size() / 2 + 8;
    let (mut bk, mut factors) = ([0u8; 32], [0u8; 16]);
    let (mut dp, mut dq) = (vec![0u8; len], vec![0u8; len]);
    key.blinding_values(c, COUNT, &mut bk, &mut factors, &mut dp, &mut dq)
        .unwrap();
    vec![
        ("blinding key", bk.to_vec()),
        ("kP", factors[..8].to_vec()),
        ("kQ", factors[8..].to_vec()),
        ("dP + kP (p - 1)", dp),
        ("dQ + kQ (q - 1)", dq),
    ]
}

fn rsa_check() {
    let mut failures = Vec::new();
    for seed in [0x51, 0xc3] {
        let key = ic_rsa::generate(2048, &mut rng(seed)).unwrap();
        let mut c = vec![0u8; key.size()];
        c[key.size() - 1] = 2;
        let mut secrets = rsa_secrets(&key);
        secrets.extend(blinding_secrets(&key, &c));
        let (p, q) = (&secrets[0].1, &secrets[1].1);
        let mut out = vec![0u8; key.size()];
        for op in [
            "from_primes",
            "generate",
            "raw_private",
            "exponent_bytes",
            "primality of p",
            "primality of q",
        ] {
            let mut f = || match op {
                // Each result is held where it is returned and dropped
                // there, as a caller that keeps its key does: an `unwrap`
                // would move it, and the copy would be this test's own.
                "from_primes" => {
                    let k = RsaPrivateKey::from_primes(black_box(p), q, 65537);
                    assert!(black_box(&k).is_ok());
                }
                "generate" => {
                    let k = ic_rsa::generate(2048, &mut rng(black_box(seed)));
                    assert!(black_box(&k).is_ok());
                }
                "raw_private" => {
                    key.set_blinding_counter(COUNT);
                    key.raw_private(black_box(&c), &mut out).unwrap()
                }
                "exponent_bytes" => key.exponent_bytes(black_box(&mut out)).unwrap(),
                _ => {
                    let mut bases = rng(0x77);
                    let candidate = if op == "primality of p" { p } else { q };
                    let prime = ic_rsa::key::probable_prime_be(black_box(candidate), &mut bases);
                    assert_eq!(prime, Some(true));
                }
            };
            f();
            let img = image(&mut f);
            for (name, value) in &secrets {
                if let Some((form, depth)) = find_run(&img, value, RSA_RUN) {
                    failures.push(format!(
                        "{op}, key {seed:#x}: {name}, {form}, {depth} bytes down"
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "left in dead stack: {failures:?}");
}

#[test]
fn rsa_leaves_no_prime_or_private_exponent() {
    // Its own thread, for the stack, as above.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(rsa_check)
        .unwrap()
        .join()
        .unwrap();
}
