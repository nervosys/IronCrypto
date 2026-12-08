//! RSA key generation, `RsaPrivateKey::from_primes`, the RSA private
//! operation and finite-field Diffie-Hellman scrub the stack they used.
//!
//! In `std` builds each does its work in an inner function and calls
//! `ic_core::stack_scrub` when it returns (docs/CONSTANT_TIME.md, "Stack
//! scrubbing after the RSA private operation" and "Stack scrubbing after RSA
//! key generation and finite-field Diffie-Hellman"). This checks that the
//! scrub runs, the way the measurement that sized it did: the stack below the
//! caller is painted, the operation is called with one secret and then with
//! another, and the two images are compared. A byte counts when it differs
//! between the two secrets and agrees between two runs with the same one.
//! Every operation here leaves such bytes in the window checked without its
//! scrub, in debug and release builds alike (on x86-64; 2026-12-05); with it,
//! none.
//!
//! The RSA private operation blinds its CRT exponents with factors derived
//! from a per-key call counter, so two runs with one key are not alike
//! unless the counter is set back between them; each run here sets it to
//! the same value first. A further check holds the key and the block and
//! varies only the counter, so that a byte counts when it depends on the
//! blinding factors and the blinded exponents alone.
//!
//! What it does not check is whether each scrub is deep enough. That depends
//! on the optimiser, and this runs in whatever profile the tests are built in
//! (unoptimised by default, where frames are larger than in a release build);
//! the sizes were measured on release builds. The window stops short of the
//! scrub's size by 1 KiB, for the frames between the probe and the scrub's
//! caller. It starts 1 KiB below the probe, so that the probe's own frames,
//! which hold the output, are not counted; for key generation it starts
//! deeper, because the output is the key, which is several kilobytes and is
//! copied through the frames of `generate`'s caller (`generate` is generic,
//! and inlined there), above anything a scrub inside it can reach.

#![cfg(all(feature = "std", not(miri)))]

use ic_core::traits::KeyAgreement;
use ic_rsa::RsaPrivateKey;
use std::hint::black_box;

/// Bytes painted and read back below the probe: more than the largest
/// scrub checked.
const REGION: usize = 72 * 1024;
const PAINT: u8 = 0xA5;
/// Where the window checked starts, in bytes below the probe's frame, and how
/// far short of the scrub's size it stops.
const MARGIN: usize = 1024;
/// Where the window starts for key generation: below the copies of the
/// returned key in the probe's frames, which reached 9.9 KiB in a release
/// build and 19 KiB in a debug one. Without the scrub, key generation leaves
/// secret-dependent bytes to 34 KiB below the probe and deeper.
const KEYGEN_MARGIN: usize = 24 * 1024;

/// The scrub sizes in the library: `raw_private` with a modulus of the
/// 64-word capacity; key generation, `from_primes` and FFDH.
const SCRUB_32K: usize = 32768;
const SCRUB_64K: usize = 65536;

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
fn call(f: &mut dyn FnMut(usize), which: usize) {
    f(which);
}

/// Paint, call `f(which)`, and read back the `REGION` bytes below this frame.
#[inline(never)]
fn image(f: &mut dyn FnMut(usize), which: usize) -> Vec<u8> {
    let mut out = vec![0u8; REGION];
    let top = here();
    paint();
    call(f, which);
    let base = top - REGION;
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: the address lies in this thread's stack, below the current
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
        // mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    out
}

/// Bytes in `window` below the probe whose value depends on which secret was
/// used: they differ between the two and agree between two runs with the
/// same one. Returns the count and the deepest.
fn secret_dependent(f: &mut dyn FnMut(usize), window: core::ops::Range<usize>) -> (usize, usize) {
    // Warm: CPU detection and the module's self-tests.
    f(0);
    f(1);
    let a = image(f, 0);
    let a2 = image(f, 0);
    let b = image(f, 1);
    let b2 = image(f, 1);
    let mut count = 0;
    let mut deepest = 0;
    for depth in window {
        let i = REGION - depth;
        if a[i] != b[i] && a[i] == a2[i] && b[i] == b2[i] {
            count += 1;
            deepest = deepest.max(depth);
        }
    }
    (count, deepest)
}

/// Check `f`, whose operation scrubs `scrub` bytes, from `start` below the
/// probe.
fn check(
    name: &str,
    start: usize,
    scrub: usize,
    f: &mut dyn FnMut(usize),
    failures: &mut Vec<String>,
) {
    let window = start..scrub - MARGIN;
    let (count, deepest) = secret_dependent(f, window.clone());
    if count != 0 {
        failures.push(format!(
            "{name}: {count} secret-dependent bytes {window:?} below the caller, deepest {deepest}"
        ));
    }
}

fn rng(seed: u8) -> ic_drbg::Rng {
    ic_drbg::Rng::from_entropy(&[seed; 32], b"stack scrub").unwrap()
}

fn rsa(failures: &mut Vec<String>) {
    let seeds = [0x11u8, 0x5a];
    let mut keys = Vec::new();
    check(
        "RSA-2048 generate",
        KEYGEN_MARGIN,
        SCRUB_64K,
        &mut |w| {
            black_box(ic_rsa::generate(2048, &mut rng(seeds[w])).unwrap());
        },
        failures,
    );
    for &seed in &seeds {
        keys.push(ic_rsa::generate(2048, &mut rng(seed)).unwrap());
    }

    let mut primes = [[0u8; 128]; 4];
    for (k, pq) in keys.iter().zip(primes.chunks_mut(2)) {
        let (p, q) = pq.split_at_mut(1);
        k.prime_bytes(&mut p[0], &mut q[0]).unwrap();
    }
    check(
        "RSA-2048 from_primes",
        KEYGEN_MARGIN,
        SCRUB_64K,
        &mut |w| {
            let (p, q) = (&primes[2 * w], &primes[2 * w + 1]);
            black_box(RsaPrivateKey::from_primes(black_box(p), q, 65537).unwrap());
        },
        failures,
    );

    let mut c = [0u8; 256];
    for (i, x) in c.iter_mut().enumerate().skip(1) {
        *x = i as u8 ^ 0x5c;
    }
    let mut out = [0u8; 256];
    check(
        "RSA-2048 raw_private",
        MARGIN,
        SCRUB_32K,
        &mut |w| {
            keys[w].set_blinding_counter(0);
            keys[w].raw_private(black_box(&c), &mut out).unwrap()
        },
        failures,
    );
    check(
        "RSA-2048 raw_private, blinding counter",
        MARGIN,
        SCRUB_32K,
        &mut |w| {
            keys[0].set_blinding_counter(black_box(w as u32));
            keys[0].raw_private(black_box(&c), &mut out).unwrap()
        },
        failures,
    );
}

fn ffdh<K: KeyAgreement>(name: &str, generate: GenerateKeyPair, failures: &mut Vec<String>) {
    let mut keys = [
        vec![0x11u8; K::PRIVATE_KEY_LEN],
        vec![0x5au8; K::PRIVATE_KEY_LEN],
    ];
    for k in &mut keys {
        k[0] |= 0x80;
    }
    let mut peer = vec![0u8; K::PUBLIC_KEY_LEN];
    let mut other = vec![0x33u8; K::PRIVATE_KEY_LEN];
    other[0] |= 0x80;
    K::public_key(&other, &mut peer).unwrap();
    let mut out = vec![0u8; K::PUBLIC_KEY_LEN];
    check(
        &format!("{name} public_key"),
        MARGIN,
        SCRUB_64K,
        &mut |w| K::public_key(black_box(&keys[w]), &mut out).unwrap(),
        failures,
    );
    check(
        &format!("{name} agree"),
        MARGIN,
        SCRUB_64K,
        &mut |w| K::agree(black_box(&keys[w]), &peer, &mut out).unwrap(),
        failures,
    );
    let mut private = vec![0u8; K::PRIVATE_KEY_LEN];
    check(
        &format!("{name} generate_key_pair"),
        MARGIN,
        SCRUB_64K,
        &mut |w| generate(&mut rng([0x11, 0x5a][w]), &mut private, &mut out).unwrap(),
        failures,
    );
}

type GenerateKeyPair = fn(&mut ic_drbg::Rng, &mut [u8], &mut [u8]) -> ic_core::Result<()>;

fn run() -> Vec<String> {
    let mut failures = Vec::new();
    rsa(&mut failures);
    // One group on `Modulus::pow` and one on the wide exponentiation.
    ffdh::<ic_rsa::Ffdhe2048>(
        "FFDHE-2048",
        ic_rsa::Ffdhe2048::generate_key_pair::<ic_drbg::Rng>,
        &mut failures,
    );
    ffdh::<ic_rsa::Ffdhe6144>(
        "FFDHE-6144",
        ic_rsa::Ffdhe6144::generate_key_pair::<ic_drbg::Rng>,
        &mut failures,
    );
    // An RFC 3526 group: the same functions over another prime.
    ffdh::<ic_rsa::Modp2048>(
        "MODP-2048",
        ic_rsa::Modp2048::generate_key_pair::<ic_drbg::Rng>,
        &mut failures,
    );
    failures
}

#[test]
fn secret_operations_leave_no_secret_dependent_stack_below_the_caller() {
    // A thread of its own, so that the stack is large enough whatever the
    // test runner's default, and nothing else runs on it.
    let failures = std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
}
