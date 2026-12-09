//! IronCrypto against verified-garbage, operation by operation.
//!
//! ```text
//! cargo run --release -- vg        # every row below but vg-kdf's, RSA at 2048 bits only
//! cargo run --release -- vg-aead   # AES-128/256-GCM and ChaCha20-Poly1305, seal and open
//! cargo run --release -- vg-hash   # SHA-2, SHA-3, SHAKE, BLAKE2, HMAC
//! cargo run --release -- vg-ec     # X25519, X448, Ed25519, Ed448, P-256/384/521 ECDH and ECDSA
//! cargo run --release -- vg-pq     # ML-KEM-768/1024, ML-DSA-44/65/87
//! cargo run --release -- vg-rsa    # RSA PKCS#1 v1.5 and PSS at 2048, 3072 and 4096 bits
//! cargo run --release -- vg-kdf    # HKDF, PBKDF2, scrypt, Argon2id
//! cargo run --release -- vg-modes  # AES-XTS, CBC, CTR, CCM, OCB3, GCM-SIV, SIV, CMAC
//! cargo run --release -- vg-chacha # ChaCha20-Poly1305 and its two halves, by size
//! ```
//!
//! verified-garbage (pyca, Apache-2.0 OR BSD-3-Clause) is pinned to one
//! commit in `Cargo.toml`. Its primitives are assembly generated from Lean
//! proofs; the Rust around them is tested, not proved. Neither library is
//! CMVP validated.
//!
//! # How a row is checked
//!
//! Before a row is timed, both libraries compute the same thing from the same
//! inputs wherever the algorithm is deterministic -- digests, MACs, AEAD
//! ciphertexts and tags under a fixed key and nonce, public keys, X25519/X448
//! and ECDH secrets, Ed25519/Ed448 and RFC 6979 ECDSA signatures, ML-KEM keys
//! and ciphertexts from fixed seeds, deterministic ML-DSA signatures, RSA
//! PKCS#1 v1.5 signatures -- and the outputs are compared. Randomized
//! outputs (PSS) are checked by having each library verify the other's. A
//! row whose check fails is not timed, the run says MISMATCH, and it exits
//! with status 1 at the end.
//!
//! `VG_BENCH_FLIP=<text>` flips one byte of IronCrypto's output in every check
//! whose name contains `<text>`, to show the check catches a difference:
//!
//! ```text
//! VG_BENCH_FLIP="sha-256" ic-bench vg-hash     # the SHA-256 rows abort
//! ```
//!
//! # How a row is measured
//!
//! Both libraries run in one process, in alternating batches: each round
//! times one IronCrypto batch and one verified-garbage batch, and the order
//! swaps every round, so load that comes and goes reaches both sides alike.
//! One call count is chosen for both, so that the faster side's batch takes
//! about 20 ms. Each side's figure is the median of `ROUNDS` batches, with
//! the fastest and slowest beside it. Where the two ranges overlap the row
//! says parity: on a shared machine nothing narrower is resolved.
//!
//! Without AVX-512, build IronCrypto with `--cfg ic_no_avx512` and restrict
//! verified-garbage with
//! `VG_CPU_FEATURES=ssse3,sha,aes,pclmulqdq,avx,avx2,bmi1,bmi2,adx`
//! (names from its `verified-garbage-cpu` crate, `detect.rs`).

use ic_core::traits::{Aead, Digest, Kdf, KeyAgreement, Mac, SignatureScheme};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use verified_garbage as vg;

/// The revision `Cargo.toml` pins.
const VG_REV: &str = "95c56cc0871502c5b66c8e059011310ad003b368";
const SIZE: usize = 4 * 1024 * 1024;
const ROUNDS: usize = 7;
const BATCH_SECS: f64 = 0.02;
const MSG: &[u8] = b"benchmark message";

static MISMATCHES: AtomicUsize = AtomicUsize::new(0);

/// Runs the rows `which` names: `vg`, `vg-aead`, `vg-hash`, `vg-ec`,
/// `vg-pq`, `vg-rsa`, `vg-kdf`, `vg-modes` or `vg-chacha`.
pub fn run(which: &str) {
    // ML-DSA-87's and RSA-4096's working buffers sit on the stack, on both
    // sides; a Windows main thread has 1 MiB.
    let which = which.to_owned();
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || rows(&which))
        .unwrap()
        .join()
        .unwrap();
}

fn rows(which: &str) {
    header();
    match which {
        "vg-aead" => aead(),
        "vg-hash" => hash(),
        "vg-ec" => ec(),
        "vg-pq" => pq(),
        "vg-rsa" => rsa(&[2048, 3072, 4096]),
        "vg-rsa-wide" => rsa(&[6144, 8192]),
        "vg-kdf" => kdf(),
        "vg-modes" => modes(),
        "vg-chacha" => chacha_split(),
        _ => {
            aead();
            hash();
            ec();
            pq();
            rsa(&[2048]);
        }
    }
    println!();
    let bad = MISMATCHES.load(Ordering::Relaxed);
    if bad != 0 {
        println!("{bad} cross-check(s) FAILED: those rows were not timed");
        std::process::exit(1);
    }
    println!("every cross-check passed");
}

fn header() {
    println!();
    println!("IronCrypto vs verified-garbage {} -- PROVISIONAL", &VG_REV[..7]);
    println!(
        "median of {ROUNDS} alternating batches [fastest..slowest]; overlapping ranges are parity"
    );
    println!("IronCrypto AES backend: {:?}", ic_cipher::aes::active_backend());
    println!("IronCrypto X25519 backend: {:?}", ic_ec::curve25519_backend());
    println!("IronCrypto P-256/P-384 backend: {:?}", ic_ec::nist_backend());
    println!("IronCrypto RSA-2048 backend: {:?}", ic_rsa::uint::backend_for(32));
    if cfg!(ic_no_avx512) {
        println!("IronCrypto built with --cfg ic_no_avx512 (AVX-512 paths off)");
    }
    if cfg!(ic_no_vaes) {
        println!("IronCrypto built with --cfg ic_no_vaes (AES-GCM on AES-NI alone)");
    }
    let detected = verified_garbage_cpu::detected().0;
    let names: Vec<&str> = verified_garbage_cpu::detect::NAMES
        .iter()
        .filter(|(_, bit)| detected & bit != 0)
        .map(|(name, _)| *name)
        .collect();
    println!(
        "verified-garbage CPU features: {} (VG_CPU_FEATURES={:?})",
        names.join(","),
        std::env::var("VG_CPU_FEATURES").unwrap_or_default()
    );
}

// ------------------------------------------------------------ measuring ---

#[derive(Clone, Copy)]
enum Unit {
    /// Throughput over this many bytes a call, in MiB/s: higher is better.
    Bulk(usize),
    /// Microseconds a call: lower is better.
    PerOp,
}

fn secs(calls: usize, f: &mut dyn FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..calls {
        f();
    }
    t.elapsed().as_secs_f64()
}

/// Times `ic` and `other` in alternating batches and prints one row.
fn pair(row: &str, unit: Unit, ic: &mut dyn FnMut(), other: &mut dyn FnMut()) {
    // Warm both, then size the batch from the faster of the two.
    secs(1, ic);
    secs(1, other);
    let one = secs(3, ic).min(secs(3, other)) / 3.0;
    let calls = ((BATCH_SECS / one).ceil() as usize).max(1);
    let mut samples = [Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS)];
    for round in 0..ROUNDS {
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for side in order {
            let f: &mut dyn FnMut() = if side == 0 { &mut *ic } else { &mut *other };
            let t = secs(calls, f);
            samples[side].push(match unit {
                Unit::Bulk(bytes) => (bytes * calls) as f64 / t / (1024.0 * 1024.0),
                Unit::PerOp => t / calls as f64 * 1e6,
            });
        }
    }
    let [a, b] = samples.map(|mut s| {
        s.sort_by(f64::total_cmp);
        (s[0], s[ROUNDS / 2], s[ROUNDS - 1])
    });
    let higher_is_better = matches!(unit, Unit::Bulk(_));
    let verdict = if a.0 <= b.2 && b.0 <= a.2 {
        "parity".to_owned()
    } else {
        let ic_wins = (a.1 > b.1) == higher_is_better;
        let ratio = if a.1 > b.1 { a.1 / b.1 } else { b.1 / a.1 };
        format!("{ratio:.2}x {}", if ic_wins { "faster" } else { "SLOWER" })
    };
    let label = if higher_is_better { "MiB/s" } else { "us/op" };
    println!(
        "  {row:<44} {label}  ic {:>9.2} [{:.2}..{:.2}]  vg {:>9.2} [{:.2}..{:.2}]  {verdict}",
        a.1, a.0, a.2, b.1, b.0, b.2
    );
}

// ------------------------------------------------------------- checking ---

/// `bytes`, with one byte flipped if `VG_BENCH_FLIP` names this check.
fn flipped(check: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let flip = std::env::var("VG_BENCH_FLIP").unwrap_or_default();
    if !flip.is_empty() && check.contains(&flip) && !out.is_empty() {
        out[0] ^= 1;
        println!("  {check}: flipped a byte of ironcrypto's output (VG_BENCH_FLIP)");
    }
    out
}

/// Records a failed check. Returns `good`.
fn ok(check: &str, good: bool) -> bool {
    if !good {
        println!("  MISMATCH {check}: ironcrypto and verified-garbage disagree; row not timed");
        MISMATCHES.fetch_add(1, Ordering::Relaxed);
    }
    good
}

/// Whether IronCrypto's output `ic` and verified-garbage's `other` are the
/// same bytes.
fn same(check: &str, ic: &[u8], other: &[u8]) -> bool {
    let ic = flipped(check, ic);
    ok(check, ic.len() == other.len() && ic_core::ct::verify(&ic, other))
}

/// Deterministic, non-constant test input.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(131).wrapping_add(7) as u8)
        .collect()
}

// ---------------------------------------------------------------- AEADs ---

fn aead() {
    println!();
    println!("AEADs: key prepared once, 12-byte nonce, no AAD; open includes copying the ciphertext in");
    let k16 = [0x2au8; 16];
    let k32 = [0x2au8; 32];
    let nonce = [0x24u8; 12];

    let ic = ironcrypto::cipher::Aes128Gcm::new(&k16).unwrap();
    let theirs = vg::aead::aes_gcm::AesGcm::new(&k16).unwrap();
    aead_rows(
        "aes-128-gcm",
        |m| {
            let mut t = [0u8; 16];
            ic.seal_detached(&nonce, b"", m, &mut t).unwrap();
            t
        },
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place(&nonce, b"", m, t).is_ok(),
    );

    let ic = ironcrypto::cipher::Aes256Gcm::new(&k32).unwrap();
    let theirs = vg::aead::aes_gcm::AesGcm::new(&k32).unwrap();
    aead_rows(
        "aes-256-gcm",
        |m| {
            let mut t = [0u8; 16];
            ic.seal_detached(&nonce, b"", m, &mut t).unwrap();
            t
        },
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place(&nonce, b"", m, t).is_ok(),
    );

    // verified-garbage's own benchmark builds the key schedule inside the
    // loop, so this is that shape, on both sides.
    for (label, size) in [("64 B", 64), ("1 KiB", 1024)] {
        let mut d1 = pattern(SIZE);
        let mut d2 = d1.clone();
        pair(
            &format!("aes-256-gcm seal, {label}, key set up per message"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks_mut(size) {
                    let mut t = [0u8; 16];
                    let c = ironcrypto::cipher::Aes256Gcm::new(&k32).unwrap();
                    c.seal_detached(&nonce, b"", m, &mut t).unwrap();
                    black_box(t);
                }
            },
            &mut || {
                for m in d2.chunks_mut(size) {
                    let c = vg::aead::aes_gcm::AesGcm::new(&k32).unwrap();
                    black_box(c.encrypt_in_place(&nonce, b"", m).unwrap());
                }
            },
        );
    }

    let ic = ironcrypto::cipher::ChaCha20Poly1305::new(&k32).unwrap();
    let theirs = vg::aead::chacha20poly1305::ChaCha20Poly1305::new(&k32);
    aead_rows(
        "chacha20-poly1305",
        |m| {
            let mut t = [0u8; 16];
            ic.seal_detached(&nonce, b"", m, &mut t).unwrap();
            t
        },
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place(&nonce, b"", m, t).is_ok(),
    );
}

/// The sizes the AEAD rows are timed at.
const AEAD_SIZES: [(&str, usize); 4] =
    [("64 B", 64), ("1 KiB", 1024), ("16 KiB", 16384), ("4 MiB", SIZE)];

/// Checks, then times, one AEAD's sealing and opening at four sizes.
fn aead_rows(
    name: &str,
    ic_seal: impl Fn(&mut [u8]) -> [u8; 16],
    ic_open: impl Fn(&mut [u8], &[u8; 16]) -> bool,
    vg_seal: impl Fn(&mut [u8]) -> [u8; 16],
    vg_open: impl Fn(&mut [u8], &[u8; 16]) -> bool,
) {
    aead_rows_at(name, &AEAD_SIZES, ic_seal, ic_open, vg_seal, vg_open);
}

/// Checks, then times, one AEAD's sealing and opening at `sizes`.
fn aead_rows_at(
    name: &str,
    sizes: &[(&str, usize)],
    ic_seal: impl Fn(&mut [u8]) -> [u8; 16],
    ic_open: impl Fn(&mut [u8], &[u8; 16]) -> bool,
    vg_seal: impl Fn(&mut [u8]) -> [u8; 16],
    vg_open: impl Fn(&mut [u8], &[u8; 16]) -> bool,
) {
    let mut good = true;
    for len in [0, 1, 15, 16, 17, 64, 255, 1000, 1024, 16384 + 3] {
        let msg = pattern(len);
        let mut a = msg.clone();
        let ta = ic_seal(&mut a);
        let mut b = msg.clone();
        let tb = vg_seal(&mut b);
        good &= same(&format!("{name} ciphertext, {len} B"), &a, &b);
        good &= same(&format!("{name} tag, {len} B"), &ta, &tb);
        let mut x = b.clone();
        let opened = ic_open(&mut x, &tb) && ic_core::ct::verify(&x, &msg);
        good &= ok(&format!("{name} ironcrypto opens verified-garbage's, {len} B"), opened);
        let mut y = flipped(&format!("{name} ciphertext, {len} B"), &a);
        let opened = vg_open(&mut y, &ta) && ic_core::ct::verify(&y, &msg);
        good &= ok(&format!("{name} verified-garbage opens ironcrypto's, {len} B"), opened);
    }
    if !good {
        return;
    }
    for &(label, size) in sizes {
        let mut d1 = pattern(SIZE);
        let mut d2 = d1.clone();
        pair(
            &format!("{name} seal, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks_mut(size) {
                    black_box(ic_seal(m));
                }
            },
            &mut || {
                for m in d2.chunks_mut(size) {
                    black_box(vg_seal(m));
                }
            },
        );
        let mut ct = pattern(size);
        let tag = ic_seal(&mut ct);
        pair(
            &format!("{name} open, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks_mut(size) {
                    m.copy_from_slice(&ct);
                    assert!(ic_open(m, &tag));
                }
            },
            &mut || {
                for m in d2.chunks_mut(size) {
                    m.copy_from_slice(&ct);
                    assert!(vg_open(m, &tag));
                }
            },
        );
    }
}

/// ChaCha20-Poly1305 sealing beside its two halves on both sides, by size:
/// the keystream alone (a key and nonce set up per message, as the AEAD does)
/// and Poly1305 alone. Which half is slower says where the AEAD's time goes.
fn chacha_split() {
    println!();
    println!("ChaCha20-Poly1305 split: the AEAD, the keystream alone, Poly1305 alone");
    let key = [0x2au8; 32];
    let nonce = [0x24u8; 12];
    let mut n16 = [0u8; 16];
    n16[0] = 1;
    n16[4..].copy_from_slice(&nonce);
    let ic = ironcrypto::cipher::ChaCha20Poly1305::new(&key).unwrap();
    let theirs = vg::aead::chacha20poly1305::ChaCha20Poly1305::new(&key);
    let mut good = true;
    for len in [
        0,
        1,
        15,
        16,
        17,
        63,
        64,
        65,
        255,
        256,
        511,
        512,
        1000,
        1024,
        1025,
        4096 + 13,
        16384 + 3,
    ] {
        let msg = pattern(len);
        let mut a = msg.clone();
        ic_cipher::chacha20_xor(&key, &nonce, 1, &mut a).unwrap();
        let mut b = msg.clone();
        vg::cipher::chacha20::ChaCha20::new(&key, &n16).apply_keystream(&mut b);
        good &= same(&format!("chacha20 keystream, {len} B"), &a, &b);
        let ta = <ic_cipher::Poly1305 as Mac>::mac(&key, &msg).unwrap();
        let tb = vg::poly1305::Poly1305::mac(&key, &msg);
        good &= same(&format!("poly1305, {len} B"), &ta, &tb);
    }
    if !good {
        return;
    }
    for (label, size) in [
        ("64 B", 64),
        ("256 B", 256),
        ("1 KiB", 1024),
        ("4 KiB", 4096),
        ("16 KiB", 16384),
        ("64 KiB", 65536),
        ("4 MiB", SIZE),
    ] {
        let mut d1 = pattern(SIZE);
        let mut d2 = d1.clone();
        pair(
            &format!("chacha20-poly1305 seal, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks_mut(size) {
                    let mut t = [0u8; 16];
                    ic.seal_detached(&nonce, b"", m, &mut t).unwrap();
                    black_box(t);
                }
            },
            &mut || {
                for m in d2.chunks_mut(size) {
                    black_box(theirs.encrypt_in_place(&nonce, b"", m).unwrap());
                }
            },
        );
        pair(
            &format!("  chacha20 alone, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks_mut(size) {
                    ic_cipher::chacha20_xor(&key, &nonce, 1, m).unwrap();
                }
            },
            &mut || {
                for m in d2.chunks_mut(size) {
                    vg::cipher::chacha20::ChaCha20::new(&key, &n16).apply_keystream(m);
                }
            },
        );
        pair(
            &format!("  poly1305 alone, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in d1.chunks(size) {
                    black_box(<ic_cipher::Poly1305 as Mac>::mac(&key, m).unwrap());
                }
            },
            &mut || {
                for m in d2.chunks(size) {
                    black_box(vg::poly1305::Poly1305::mac(&key, m));
                }
            },
        );
    }
}

// ------------------------------------------------------ other AES modes ---

/// The sizes the mode rows are timed at.
const MODE_SIZES: [(&str, usize); 4] =
    [("64 B", 64), ("1 KiB", 1024), ("16 KiB", 16384), ("1 MiB", 1 << 20)];

/// Message lengths each mode is cross-checked at before it is timed: every
/// partial-block shape near the start, the timed sizes, and a long odd tail.
const MODE_CHECK_LENS: [usize; 16] =
    [0, 1, 15, 16, 17, 31, 32, 33, 47, 64, 100, 255, 1000, 1024, 16384, 16384 + 3];

fn modes() {
    println!();
    println!(
        "AES modes other than GCM: key prepared once. AEADs: 12-byte nonce, 16-byte tag, no AAD;"
    );
    println!(
        "open includes copying the ciphertext in. CBC and CTR on verified-garbage's side run as"
    );
    println!(
        "one long message continued call to call (its API binds the key to the IV): the same work."
    );
    use ic_cipher::{Aes128, Aes256};
    use ic_core::traits::BlockCipher;

    let k16 = [0x2au8; 16];
    let k32 = [0x2au8; 32];
    let nonce = [0x24u8; 12];
    // The counter crosses a 32-bit boundary within the checked lengths.
    let mut iv = [0x5au8; 16];
    iv[12..].copy_from_slice(&[0xff, 0xff, 0xff, 0xfe]);

    // XTS: two different key halves; IronCrypto has no AES-192-XTS.
    let tweak = ic_cipher::xts::tweak_from_sector(0x0123_4567_89ab_cdef);
    let xk: Vec<u8> = (0..64).map(|i| (i * 7 + 1) as u8).collect();
    let ic = ic_cipher::Aes128Xts::new(&xk[..32]).unwrap();
    xts_rows(
        "aes-128-xts",
        &xk[..32],
        &tweak,
        |m| ic.encrypt(&tweak, m).unwrap(),
        |m| ic.decrypt(&tweak, m).unwrap(),
    );
    let ic = ic_cipher::Aes256Xts::new(&xk).unwrap();
    xts_rows(
        "aes-256-xts",
        &xk,
        &tweak,
        |m| ic.encrypt(&tweak, m).unwrap(),
        |m| ic.decrypt(&tweak, m).unwrap(),
    );

    // CBC, whole blocks only, and CTR, any length.
    let ic128 = <Aes128 as BlockCipher>::new(&k16).unwrap();
    let ic256 = <Aes256 as BlockCipher>::new(&k32).unwrap();
    let blocks: Vec<usize> = MODE_CHECK_LENS.iter().copied().filter(|n| n % 16 == 0).collect();
    cbc_ctr_rows("aes-128", &k16, &ic128, &iv, &blocks);
    cbc_ctr_rows("aes-256", &k32, &ic256, &iv, &blocks);

    // The AEADs.
    let ic = ic_cipher::Aes128Ccm::new(&k16).unwrap();
    let theirs = vg::aead::aes_ccm::AesCcm::new(&k16).unwrap();
    aead_rows_at(
        "aes-128-ccm",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place::<16>(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place::<16>(&nonce, b"", m, t).is_ok(),
    );
    let ic = ic_cipher::Aes256Ccm::new(&k32).unwrap();
    let theirs = vg::aead::aes_ccm::AesCcm::new(&k32).unwrap();
    aead_rows_at(
        "aes-256-ccm",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place::<16>(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place::<16>(&nonce, b"", m, t).is_ok(),
    );

    let ic = ic_cipher::Aes128Ocb3::new(&k16).unwrap();
    let theirs = vg::aead::aes_ocb::AesOcb::new(&k16).unwrap();
    aead_rows_at(
        "aes-128-ocb3",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place::<16>(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place::<16>(&nonce, b"", m, t).is_ok(),
    );
    let ic = ic_cipher::Aes256Ocb3::new(&k32).unwrap();
    let theirs = vg::aead::aes_ocb::AesOcb::new(&k32).unwrap();
    aead_rows_at(
        "aes-256-ocb3",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place::<16>(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place::<16>(&nonce, b"", m, t).is_ok(),
    );

    let ic = ic_cipher::Aes128GcmSiv::new(&k16).unwrap();
    let theirs = vg::aead::aes_gcm_siv::AesGcmSiv::new(&k16).unwrap();
    aead_rows_at(
        "aes-128-gcm-siv",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place(&nonce, b"", m, t).is_ok(),
    );
    let ic = ic_cipher::Aes256GcmSiv::new(&k32).unwrap();
    let theirs = vg::aead::aes_gcm_siv::AesGcmSiv::new(&k32).unwrap();
    aead_rows_at(
        "aes-256-gcm-siv",
        &MODE_SIZES,
        |m| seal16(&ic, &nonce, m),
        |m, t| ic.open_detached(&nonce, b"", m, t).is_ok(),
        |m| theirs.encrypt_in_place(&nonce, b"", m).unwrap(),
        |m, t| theirs.decrypt_in_place(&nonce, b"", m, t).is_ok(),
    );

    // SIV with one associated-data component, the nonce.
    let ads: [&[u8]; 1] = [&nonce];
    let k64: Vec<u8> = (0..64).map(|i| (i * 5 + 3) as u8).collect();
    let ic = ic_cipher::AesSiv256::new(&k64[..32]).unwrap();
    let theirs = vg::aead::aes_siv::AesSiv::new(&k64[..32]).unwrap();
    aead_rows_at(
        "aes-siv-256",
        &MODE_SIZES,
        |m| {
            let mut t = [0u8; 16];
            ic.seal_ads(&ads, m, &mut t).unwrap();
            t
        },
        |m, t| ic.open_ads(&ads, m, t).is_ok(),
        |m| theirs.encrypt_in_place(&ads, m).unwrap(),
        |m, t| theirs.decrypt_in_place(&ads, m, t).is_ok(),
    );
    let ic = ic_cipher::AesSiv512::new(&k64).unwrap();
    let theirs = vg::aead::aes_siv::AesSiv::new(&k64).unwrap();
    aead_rows_at(
        "aes-siv-512",
        &MODE_SIZES,
        |m| {
            let mut t = [0u8; 16];
            ic.seal_ads(&ads, m, &mut t).unwrap();
            t
        },
        |m, t| ic.open_ads(&ads, m, t).is_ok(),
        |m| theirs.encrypt_in_place(&ads, m).unwrap(),
        |m, t| theirs.decrypt_in_place(&ads, m, t).is_ok(),
    );

    // CMAC: a prepared key cloned per message, on both sides.
    cmac_rows::<ic_mac::CmacAes128>("cmac-aes-128", &k16);
    cmac_rows::<ic_mac::CmacAes256>("cmac-aes-256", &k32);
}

/// One AEAD's detached seal with a 16-byte tag and no AAD.
fn seal16<A: Aead>(ic: &A, nonce: &[u8], m: &mut [u8]) -> [u8; 16] {
    let mut t = [0u8; 16];
    ic.seal_detached(nonce, b"", m, &mut t).unwrap();
    t
}

/// Cross-checks an in-place cipher in both directions at `lens`: the two
/// ciphertexts agree, and each library decrypts the other's.
fn check_cipher(
    name: &str,
    lens: &[usize],
    ic_enc: &dyn Fn(&mut [u8]),
    ic_dec: &dyn Fn(&mut [u8]),
    vg_enc: impl Fn(&mut [u8]),
    vg_dec: impl Fn(&mut [u8]),
) -> bool {
    let mut good = true;
    for &len in lens {
        let msg = pattern(len);
        let mut a = msg.clone();
        ic_enc(&mut a);
        let mut b = msg.clone();
        vg_enc(&mut b);
        let check = format!("{name} ciphertext, {len} B");
        good &= same(&check, &a, &b);
        let mut x = b.clone();
        ic_dec(&mut x);
        good &= same(&format!("{name} ironcrypto decrypts verified-garbage's, {len} B"), &x, &msg);
        let mut y = flipped(&check, &a);
        vg_dec(&mut y);
        good &= ok(
            &format!("{name} verified-garbage decrypts ironcrypto's, {len} B"),
            ic_core::ct::verify(&y, &msg),
        );
    }
    good
}

/// Times one in-place operation at every size of `MODE_SIZES`.
fn bulk_rows(name: &str, mut ic: impl FnMut(&mut [u8]), mut theirs: impl FnMut(&mut [u8])) {
    for &(label, size) in &MODE_SIZES {
        let mut d1 = pattern(SIZE);
        let mut d2 = d1.clone();
        pair(
            &format!("{name}, {label}"),
            Unit::Bulk(SIZE),
            &mut || d1.chunks_mut(size).for_each(&mut ic),
            &mut || d2.chunks_mut(size).for_each(&mut theirs),
        );
    }
}

/// XTS encryption and decryption over one key, from 16 bytes up, so that
/// ciphertext stealing is crossed at every partial length checked.
fn xts_rows(
    name: &str,
    key: &[u8],
    tweak: &[u8; 16],
    ic_enc: impl Fn(&mut [u8]),
    ic_dec: impl Fn(&mut [u8]),
) {
    let theirs = vg::cipher::aes::AesXts::new(key).unwrap();
    let lens: Vec<usize> = MODE_CHECK_LENS.iter().copied().filter(|&n| n >= 16).collect();
    if check_cipher(
        name,
        &lens,
        &ic_enc,
        &ic_dec,
        |m| theirs.encrypt_in_place(tweak, m).unwrap(),
        |m| theirs.decrypt_in_place(tweak, m).unwrap(),
    ) {
        bulk_rows(&format!("{name} encrypt"), &ic_enc, |m| {
            theirs.encrypt_in_place(tweak, m).unwrap()
        });
        bulk_rows(&format!("{name} decrypt"), &ic_dec, |m| {
            theirs.decrypt_in_place(tweak, m).unwrap()
        });
    }
}

/// CBC encryption and decryption, and CTR, over one AES key.
fn cbc_ctr_rows<C: ic_core::traits::BlockCipher>(
    name: &str,
    key: &[u8],
    ic: &C,
    iv: &[u8; 16],
    blocks: &[usize],
) {
    use vg::cipher::aes as va;
    let cbc = format!("{name}-cbc");
    if check_cipher(
        &cbc,
        blocks,
        &|m: &mut [u8]| ic_cipher::cbc_encrypt(ic, iv, m).unwrap(),
        &|m: &mut [u8]| ic_cipher::cbc_decrypt(ic, iv, m).unwrap(),
        |m| va::AesCbcEncryptor::new(key, iv).unwrap().encrypt(m).unwrap(),
        |m| va::AesCbcDecryptor::new(key, iv).unwrap().decrypt(m).unwrap(),
    ) {
        let mut e = va::AesCbcEncryptor::new(key, iv).unwrap();
        bulk_rows(
            &format!("{cbc} encrypt"),
            |m| ic_cipher::cbc_encrypt(ic, iv, m).unwrap(),
            |m| e.encrypt(m).unwrap(),
        );
        let mut d = va::AesCbcDecryptor::new(key, iv).unwrap();
        bulk_rows(
            &format!("{cbc} decrypt"),
            |m| ic_cipher::cbc_decrypt(ic, iv, m).unwrap(),
            |m| d.decrypt(m).unwrap(),
        );
    }
    let ctr = format!("{name}-ctr");
    let xor = |m: &mut [u8]| ic_cipher::ctr_xor(ic, iv, m).unwrap();
    let theirs = |m: &mut [u8]| va::AesCtr::new(key, iv).unwrap().apply_keystream_final(m);
    if check_cipher(&ctr, &MODE_CHECK_LENS, &xor, &xor, theirs, theirs) {
        let mut s = va::AesCtr::new(key, iv).unwrap();
        bulk_rows(&ctr, xor, |m| s.apply_keystream(m).unwrap());
    }
}

/// CMAC over one AES key: checked at `MODE_CHECK_LENS`, then timed.
fn cmac_rows<M: Mac<Tag = [u8; 16]>>(name: &str, key: &[u8]) {
    let ic = M::new(key).unwrap();
    let theirs = vg::cmac::aes::AesCmac::new(key).unwrap();
    let ic_mac = |m: &[u8]| {
        let mut s = ic.clone();
        s.update(m);
        s.finalize().unwrap()
    };
    let vg_mac = |m: &[u8]| {
        let mut s = theirs.clone();
        s.update(m);
        s.finalize()
    };
    let mut good = true;
    for &len in &MODE_CHECK_LENS {
        let m = pattern(len);
        good &= same(&format!("{name}, {len} B"), &ic_mac(&m), &vg_mac(&m));
    }
    if good {
        bulk_rows(name, |m| {
            black_box(ic_mac(m));
        }, |m| {
            black_box(vg_mac(m));
        });
    }
}

// ------------------------------------------------------- hashes and MACs ---

fn hash() {
    println!();
    println!("Hashes and MACs, one call a message");
    use vg::hashes as h;
    let all = [32, 64, 1024, 16384, SIZE];
    let few = [64, 1024, SIZE];
    hash_rows(
        "sha-256",
        &all,
        |m| ironcrypto::hash::Sha256::digest(m).unwrap(),
        |m| h::sha256::Sha256::digest(m),
    );
    hash_rows(
        "sha-384",
        &few,
        |m| ironcrypto::hash::Sha384::digest(m).unwrap(),
        |m| h::sha384::Sha384::digest(m),
    );
    hash_rows(
        "sha-512",
        &all,
        |m| ironcrypto::hash::Sha512::digest(m).unwrap(),
        |m| h::sha512::Sha512::digest(m),
    );
    hash_rows(
        "sha3-256",
        &few,
        |m| ironcrypto::hash::Sha3_256::digest(m).unwrap(),
        |m| h::sha3::Sha3_256::digest(m),
    );
    hash_rows(
        "sha3-512",
        &few,
        |m| ironcrypto::hash::Sha3_512::digest(m).unwrap(),
        |m| h::sha3::Sha3_512::digest(m),
    );
    // A longer output crosses SHAKE128's 168-byte rate; checked, not timed.
    let mut a = [0u8; 400];
    let mut b = [0u8; 400];
    ic_hash::Shake128::xof(&pattern(1000), &mut a).unwrap();
    h::sha3::Shake128::digest(&pattern(1000), &mut b);
    let long128 = same("shake128, 400-byte output", &a, &b);
    ic_hash::Shake256::xof(&pattern(1000), &mut a).unwrap();
    h::sha3::Shake256::digest(&pattern(1000), &mut b);
    let long256 = same("shake256, 400-byte output", &a, &b);
    if long128 {
        hash_rows(
            "shake128, 32-byte output",
            &few,
            |m| {
                let mut o = [0u8; 32];
                ic_hash::Shake128::xof(m, &mut o).unwrap();
                o
            },
            |m| {
                let mut o = [0u8; 32];
                h::sha3::Shake128::digest(m, &mut o);
                o
            },
        );
    }
    if long256 {
        hash_rows(
            "shake256, 64-byte output",
            &few,
            |m| {
                let mut o = [0u8; 64];
                ic_hash::Shake256::xof(m, &mut o).unwrap();
                o
            },
            |m| {
                let mut o = [0u8; 64];
                h::sha3::Shake256::digest(m, &mut o);
                o
            },
        );
    }
    hash_rows(
        "blake2b-512",
        &few,
        |m| {
            let mut c = ic_hash::Blake2b::new(64).unwrap();
            c.update(m);
            let mut o = [0u8; 64];
            c.finalize_into(&mut o).unwrap();
            o
        },
        |m| h::blake2b::Blake2b512::digest(m),
    );
    hash_rows(
        "blake2s-256",
        &few,
        |m| {
            let mut c = ic_hash::Blake2s::new(32).unwrap();
            c.update(m);
            let mut o = [0u8; 32];
            c.finalize_into(&mut o).unwrap();
            o
        },
        |m| h::blake2s::Blake2s256::digest(m),
    );

    // HMAC with a key longer than the block is hashed first; checked, not
    // timed, since a protocol rarely does it per message.
    let long_key = pattern(200);
    let a = ironcrypto::mac::HmacSha256::mac(&long_key, MSG).unwrap();
    let b = vg::hmac::Hmac::<h::sha256::Sha256>::mac(&long_key, MSG);
    let long_ok = same("hmac-sha256, 200-byte key", a.as_ref(), b.as_ref());
    let key = [0x2au8; 32];
    if long_ok {
        hash_rows(
            "hmac-sha256",
            &[64, 200, 1024, SIZE],
            |m| ironcrypto::mac::HmacSha256::mac(&key, m).unwrap(),
            |m| vg::hmac::Hmac::<h::sha256::Sha256>::mac(&key, m),
        );
    }
    hash_rows(
        "hmac-sha512",
        &[200, SIZE],
        |m| ironcrypto::mac::HmacSha512::mac(&key, m).unwrap(),
        |m| vg::hmac::Hmac::<h::sha512::Sha512>::mac(&key, m),
    );
}

/// Checks, then times, one hash or MAC at each of `sizes`.
fn hash_rows<A: AsRef<[u8]>, B: AsRef<[u8]>>(
    name: &str,
    sizes: &[usize],
    ic: impl Fn(&[u8]) -> A,
    theirs: impl Fn(&[u8]) -> B,
) {
    let data = pattern(SIZE);
    let mut good = true;
    // Every padding boundary of a 64- and a 128-byte block, then the sizes timed.
    let edges = [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 135, 136, 137, 167, 168, 169, 1000];
    for &len in edges.iter().chain(sizes) {
        let m = &data[..len];
        good &= same(&format!("{name}, {len} B"), ic(m).as_ref(), theirs(m).as_ref());
    }
    if !good {
        return;
    }
    for &size in sizes {
        let label = match size {
            SIZE => "4 MiB".to_owned(),
            n if n >= 1024 => format!("{} KiB", n / 1024),
            n => format!("{n} B"),
        };
        pair(
            &format!("{name}, {label}"),
            Unit::Bulk(SIZE),
            &mut || {
                for m in data.chunks(size) {
                    black_box(ic(m));
                }
            },
            &mut || {
                for m in data.chunks(size) {
                    black_box(theirs(m));
                }
            },
        );
    }
}

// ----------------------------------------------------------- elliptic ---

/// ECDH and ECDSA rows for one NIST curve.
macro_rules! nist {
    ($name:literal, $curve:ty, $ecdh:ty, $ecdsa:ty, $hash:ty, $sk:expr, $peer_sk:expr,
     $pk_len:literal, $ss_len:literal, $sig_len:literal) => {{
        let sk = $sk;
        let peer_sk = $peer_sk;
        let mut pk = [0u8; $pk_len];
        let mut peer = [0u8; $pk_len];
        <$ecdh>::public_key(&sk, &mut pk).unwrap();
        <$ecdh>::public_key(&peer_sk, &mut peer).unwrap();
        let v_sk = vg::ec::PrivateKey::<$curve>::from_bytes(&sk);
        let mut shared = [0u8; $ss_len];
        <$ecdh>::agree(&sk, &peer, &mut shared).unwrap();
        let v_shared = v_sk
            .exchange(&vg::ec::PublicKey::<$curve>::from_bytes(&peer))
            .unwrap();
        let mut sig = [0u8; $sig_len];
        <$ecdsa>::sign(&sk, MSG, &mut sig).unwrap();
        let v_sig = v_sk.sign::<$hash>(MSG).unwrap();
        let v_pk = vg::ec::PublicKey::<$curve>::from_bytes(&pk);
        let checked = same(concat!($name, " public key"), &pk, v_sk.public_key().unwrap().as_bytes())
            & same(concat!($name, " ecdh shared secret"), &shared, &v_shared)
            & same(concat!($name, " ecdsa signature"), &sig, &v_sig)
            & ok(
                concat!($name, " verified-garbage verifies ironcrypto's"),
                v_pk.verify::<$hash>(
                    MSG,
                    &flipped(concat!($name, " ecdsa signature"), &sig).try_into().unwrap(),
                )
                .is_ok(),
            )
            & ok(
                concat!($name, " ironcrypto verifies verified-garbage's"),
                <$ecdsa>::verify(&pk, MSG, &v_sig).is_ok(),
            );
        if checked {
            pair(
                concat!($name, " public key"),
                Unit::PerOp,
                &mut || <$ecdh>::public_key(&sk, &mut pk).unwrap(),
                &mut || {
                    black_box(v_sk.public_key().unwrap());
                },
            );
            pair(
                concat!($name, " ecdh agree"),
                Unit::PerOp,
                &mut || <$ecdh>::agree(&sk, &peer, &mut shared).unwrap(),
                &mut || {
                    let p = vg::ec::PublicKey::<$curve>::from_bytes(&peer);
                    black_box(v_sk.exchange(&p).unwrap());
                },
            );
            pair(
                concat!($name, " ecdsa sign"),
                Unit::PerOp,
                &mut || <$ecdsa>::sign(&sk, MSG, &mut sig).unwrap(),
                &mut || {
                    black_box(v_sk.sign::<$hash>(MSG).unwrap());
                },
            );
            pair(
                concat!($name, " ecdsa verify"),
                Unit::PerOp,
                &mut || <$ecdsa>::verify(&pk, MSG, &v_sig).unwrap(),
                &mut || {
                    vg::ec::PublicKey::<$curve>::from_bytes(&pk)
                        .verify::<$hash>(MSG, &v_sig)
                        .unwrap()
                },
            );
        }
    }};
}

fn ec() {
    println!();
    println!("Elliptic curves, keys from bytes on both sides unless a row says otherwise");

    // X25519.
    let sk = [0x77u8; 32];
    let peer_sk = [0x66u8; 32];
    let mut pk = [0u8; 32];
    let mut peer = [0u8; 32];
    ironcrypto::ec::X25519::public_key(&sk, &mut pk).unwrap();
    ironcrypto::ec::X25519::public_key(&peer_sk, &mut peer).unwrap();
    let v_sk = vg::x25519::PrivateKey::from_bytes(&sk);
    let mut shared = [0u8; 32];
    ironcrypto::ec::X25519::agree(&sk, &peer, &mut shared).unwrap();
    let v_shared = v_sk.exchange(&vg::x25519::PublicKey::from_bytes(&peer)).unwrap();
    if same("x25519 public key", &pk, v_sk.public_key().as_bytes())
        & same("x25519 shared secret", &shared, &v_shared)
    {
        pair(
            "x25519 public key",
            Unit::PerOp,
            &mut || ironcrypto::ec::X25519::public_key(&sk, &mut pk).unwrap(),
            &mut || {
                black_box(vg::x25519::PrivateKey::from_bytes(&sk).public_key());
            },
        );
        pair(
            "x25519 agree",
            Unit::PerOp,
            &mut || ironcrypto::ec::X25519::agree(&sk, &peer, &mut shared).unwrap(),
            &mut || {
                let p = vg::x25519::PublicKey::from_bytes(&peer);
                black_box(v_sk.exchange(&p).unwrap());
            },
        );
    }

    // X448.
    let sk = [0x77u8; 56];
    let peer_sk = [0x66u8; 56];
    let mut pk = [0u8; 56];
    let mut peer = [0u8; 56];
    ironcrypto::ec::X448::public_key(&sk, &mut pk).unwrap();
    ironcrypto::ec::X448::public_key(&peer_sk, &mut peer).unwrap();
    let v_sk = vg::x448::PrivateKey::from_bytes(&sk);
    let mut shared = [0u8; 56];
    ironcrypto::ec::X448::agree(&sk, &peer, &mut shared).unwrap();
    let v_shared = v_sk.exchange(&vg::x448::PublicKey::from_bytes(&peer)).unwrap();
    if same("x448 public key", &pk, v_sk.public_key().as_bytes())
        & same("x448 shared secret", &shared, &v_shared)
    {
        pair(
            "x448 agree",
            Unit::PerOp,
            &mut || ironcrypto::ec::X448::agree(&sk, &peer, &mut shared).unwrap(),
            &mut || {
                let p = vg::x448::PublicKey::from_bytes(&peer);
                black_box(v_sk.exchange(&p).unwrap());
            },
        );
    }

    // Ed25519: signing with the expanded key held on both sides; verifying
    // from the encoded key on both (verified-garbage's `VerifyingKey` holds
    // only the bytes, and decodes them in `verify`).
    let seed = [0x77u8; 32];
    let ic_key = ironcrypto::ec::Ed25519Key::from_seed(&seed).unwrap();
    let v_key = vg::ed25519::SigningKey::from_seed(&seed);
    let mut pk = [0u8; 32];
    ironcrypto::ec::Ed25519::public_key(&seed, &mut pk).unwrap();
    let mut sig = [0u8; 64];
    ic_key.sign(MSG, &mut sig).unwrap();
    let v_sig = v_key.sign(MSG);
    let v_vk = vg::ed25519::VerifyingKey::from_bytes(&pk);
    if same("ed25519 public key", &pk, v_key.verifying_key().as_bytes())
        & same("ed25519 signature", &sig, &v_sig)
        & ok(
            "ed25519 verified-garbage verifies ironcrypto's",
            v_vk.verify(MSG, &flipped("ed25519 signature", &sig)).is_ok(),
        )
        & ok(
            "ed25519 ironcrypto verifies verified-garbage's",
            ironcrypto::ec::Ed25519::verify(&pk, MSG, &v_sig).is_ok(),
        )
    {
        pair(
            "ed25519 sign, key held",
            Unit::PerOp,
            &mut || ic_key.sign(MSG, &mut sig).unwrap(),
            &mut || {
                black_box(v_key.sign(MSG));
            },
        );
        pair(
            "ed25519 verify",
            Unit::PerOp,
            &mut || ironcrypto::ec::Ed25519::verify(&pk, MSG, &v_sig).unwrap(),
            &mut || vg::ed25519::VerifyingKey::from_bytes(&pk).verify(MSG, &v_sig).unwrap(),
        );
    }

    // Ed448, pure, empty context.
    let seed = [0x77u8; 57];
    let ic_key = ironcrypto::ec::Ed448Key::from_seed(&seed).unwrap();
    let v_key = vg::ed448::SigningKey::from_seed(&seed);
    let mut pk = [0u8; 57];
    <ic_ec::Ed448 as SignatureScheme>::public_key(&seed, &mut pk).unwrap();
    let mut sig = [0u8; 114];
    ic_key.sign(MSG, &mut sig).unwrap();
    let v_sig = v_key.sign(MSG);
    if same("ed448 public key", &pk, v_key.verifying_key().as_bytes())
        & same("ed448 signature", &sig, &v_sig)
        & ok(
            "ed448 verified-garbage verifies ironcrypto's",
            vg::ed448::VerifyingKey::from_bytes(&pk)
                .verify(MSG, &flipped("ed448 signature", &sig))
                .is_ok(),
        )
        & ok(
            "ed448 ironcrypto verifies verified-garbage's",
            <ic_ec::Ed448 as SignatureScheme>::verify(&pk, MSG, &v_sig).is_ok(),
        )
    {
        pair(
            "ed448 sign, key held",
            Unit::PerOp,
            &mut || ic_key.sign(MSG, &mut sig).unwrap(),
            &mut || {
                black_box(v_key.sign(MSG));
            },
        );
        pair(
            "ed448 verify",
            Unit::PerOp,
            &mut || <ic_ec::Ed448 as SignatureScheme>::verify(&pk, MSG, &v_sig).unwrap(),
            &mut || vg::ed448::VerifyingKey::from_bytes(&pk).verify(MSG, &v_sig).unwrap(),
        );
    }

    // P-256, P-384 and P-521. Both libraries take the peer's key as bytes
    // and validate it inside the agreement or verification, and both sign
    // with RFC 6979 nonces, so the signatures must match exactly.
    let mut sk521 = [0x5au8; 66];
    sk521[0] = 0x01;
    nist!(
        "p-256", vg::ec::P256, ironcrypto::ec::EcdhP256, ironcrypto::ec::p256::EcdsaP256Sha256,
        vg::hashes::sha256::Sha256, [0x5au8; 32], [0x6bu8; 32], 65, 32, 64
    );
    nist!(
        "p-384", vg::ec::P384, ironcrypto::ec::EcdhP384, ironcrypto::ec::p384::EcdsaP384Sha384,
        vg::hashes::sha384::Sha384, [0x5au8; 48], [0x6bu8; 48], 97, 48, 96
    );
    let mut peer521 = [0x6bu8; 66];
    peer521[0] = 0x01;
    nist!(
        "p-521", vg::ec::P521, ironcrypto::ec::p521::EcdhP521, ironcrypto::ec::p521::EcdsaP521Sha512,
        vg::hashes::sha512::Sha512, sk521, peer521, 133, 66, 132
    );
}


// ---------------------------------------------------------- post-quantum ---

/// ML-KEM rows. Encapsulation uses a fixed 32-byte message on both sides
/// (IronCrypto's `encapsulate_deterministic`, verified-garbage's hidden
/// `encapsulate_internal`), so neither row includes drawing it from the OS.
macro_rules! mlkem {
    ($name:literal, $ic:ty, $m:ident, $dk:ty, $ek:ty) => {{
        use ic_mlkem::$m as m;
        let mut seed = [0u8; 64];
        seed[..32].fill(0x11);
        seed[32..].fill(0x22);
        let d: [u8; 32] = seed[..32].try_into().unwrap();
        let z: [u8; 32] = seed[32..].try_into().unwrap();
        let msg = [0x33u8; 32];
        let mut ek = Box::new([0u8; m::ENCAPS_KEY_LEN]);
        let mut dk = Box::new([0u8; m::DECAPS_KEY_LEN]);
        <$ic>::keygen_deterministic(&d, &z, &mut ek, &mut dk).unwrap();
        let v_dk = <$dk>::from_seed(&seed).unwrap();
        let mut ct = Box::new([0u8; m::CIPHERTEXT_LEN]);
        let mut ss = [0u8; 32];
        <$ic>::encapsulate_deterministic(&msg, &ek, &mut ct, &mut ss).unwrap();
        let (v_ss, v_ct) = v_dk.encapsulation_key().encapsulate_internal(&msg).unwrap();
        let mut ic_dec = [0u8; 32];
        <$ic>::decapsulate(&dk, &v_ct, &mut ic_dec).unwrap();
        let v_dec = v_dk.decapsulate(&flipped(concat!($name, " ciphertext"), &ct[..]).try_into().unwrap()).unwrap();
        // Implicit rejection is deterministic too: J(z || c) for a bad c.
        let mut bad = v_ct;
        bad[0] ^= 0x80;
        let mut ic_rej = [0u8; 32];
        <$ic>::decapsulate(&dk, &bad, &mut ic_rej).unwrap();
        let v_rej = v_dk.decapsulate(&bad).unwrap();
        let checked = same(concat!($name, " encapsulation key"), &ek[..], v_dk.encapsulation_key().as_bytes())
            & same(concat!($name, " ciphertext"), &ct[..], &v_ct)
            & same(concat!($name, " shared secret"), &ss, &v_ss)
            & same(concat!($name, " ironcrypto decapsulates verified-garbage's"), &ic_dec, &v_ss)
            & ok(concat!($name, " verified-garbage decapsulates ironcrypto's"), ic_core::ct::verify(&v_dec, &ss))
            & same(concat!($name, " implicit rejection"), &ic_rej, &v_rej);
        if checked {
            pair(
                concat!($name, " keygen from seed"),
                Unit::PerOp,
                &mut || <$ic>::keygen_deterministic(&d, &z, &mut ek, &mut dk).unwrap(),
                &mut || {
                    black_box(<$dk>::from_seed(&seed).unwrap());
                },
            );
            // From bytes: each checks the key's encoding (FIPS 203 7.2) and
            // computes H(ek) inside the encapsulation.
            pair(
                concat!($name, " encaps, key from bytes"),
                Unit::PerOp,
                &mut || {
                    <$ic>::validate_encapsulation_key(&ek).unwrap();
                    <$ic>::encapsulate_deterministic(&msg, &ek, &mut ct, &mut ss).unwrap();
                },
                &mut || {
                    let k = <$ek>::from_bytes(&ek).unwrap();
                    black_box(k.encapsulate_internal(&msg).unwrap());
                },
            );
            // Each library's held key: IronCrypto's prepared key holds A^T,
            // t and H(ek); verified-garbage's holds the bytes and H(ek).
            let p_ek = m::PreparedEncapsulationKey::new(&ek).unwrap();
            let v_ek = v_dk.encapsulation_key();
            pair(
                concat!($name, " encaps, key held"),
                Unit::PerOp,
                &mut || p_ek.encapsulate_deterministic(&msg, &mut ct, &mut ss).unwrap(),
                &mut || {
                    black_box(v_ek.encapsulate_internal(&msg).unwrap());
                },
            );
            // verified-garbage has no decapsulation-key parser (its key comes
            // only from a seed), so only the held forms are compared.
            let p_dk = m::PreparedDecapsulationKey::new(&dk).unwrap();
            pair(
                concat!($name, " decaps, key held"),
                Unit::PerOp,
                &mut || p_dk.decapsulate(&v_ct, &mut ss).unwrap(),
                &mut || {
                    black_box(v_dk.decapsulate(&v_ct).unwrap());
                },
            );
        }
    }};
}

/// ML-DSA rows.
macro_rules! mldsa {
    ($name:literal, $m:ident, $sk:ty, $vk:ty) => {{
        use ic_mldsa::$m as m;
        let xi = [0x44u8; 32];
        let mut pk = Box::new([0u8; m::PUBLIC_KEY_LEN]);
        let mut sk = Box::new([0u8; m::SECRET_KEY_LEN]);
        assert!(m::keygen(&xi, &mut pk, &mut sk));
        let v_sk = <$sk>::from_seed(&xi).unwrap();
        let mut sig = Box::new([0u8; m::SIGNATURE_LEN]);
        let mut prep_sig = Box::new([0u8; m::SIGNATURE_LEN]);
        let ic_vprep = m::PreparedVerifyingKey::new(&pk).unwrap();
        let ic_sprep = m::PreparedSigningKey::new(&*sk).unwrap();
        let mut checked = same(concat!($name, " public key"), &pk[..], v_sk.verifying_key().as_bytes());
        for ctx in [&b""[..], b"context"] {
            assert!(m::sign_deterministic(&sk, MSG, ctx, &mut sig));
            ic_sprep.sign_deterministic(MSG, ctx, &mut *prep_sig).unwrap();
            let v_sig = v_sk.sign_deterministic(MSG, ctx).unwrap();
            checked &= same(concat!($name, " signature"), &sig[..], &v_sig)
                & same(concat!($name, " prepared signature"), &prep_sig[..], &v_sig)
                & ok(
                    concat!($name, " verified-garbage verifies ironcrypto's"),
                    v_sk.verifying_key()
                        .verify(MSG, ctx, &flipped(concat!($name, " signature"), &sig[..]).try_into().unwrap())
                        .is_ok(),
                )
                & ok(concat!($name, " ironcrypto verifies verified-garbage's"), m::verify(&pk, MSG, ctx, &v_sig))
                & ok(
                    concat!($name, " ironcrypto prepared verifies verified-garbage's"),
                    ic_vprep.verify(MSG, ctx, &v_sig),
                );
        }
        if checked {
            let v_sig = v_sk.sign_deterministic(MSG, b"").unwrap();
            pair(
                concat!($name, " keygen (ic adds FIPS 140-3 pairwise test)"),
                Unit::PerOp,
                &mut || assert!(m::keygen(&xi, &mut pk, &mut sk)),
                &mut || {
                    black_box(<$sk>::from_seed(&xi).unwrap());
                },
            );
            // Both from the encoded private key.
            pair(
                concat!($name, " sign"),
                Unit::PerOp,
                &mut || assert!(m::sign_deterministic(&sk, MSG, b"", &mut sig)),
                &mut || {
                    black_box(v_sk.sign_deterministic(MSG, b"").unwrap());
                },
            );
            // verified-garbage's `VerifyingKey` also caches tr = H(pk).
            let v_vk = <$vk>::from_bytes(v_sk.verifying_key().as_bytes());
            pair(
                concat!($name, " verify"),
                Unit::PerOp,
                &mut || assert!(m::verify(&pk, MSG, b"", &v_sig)),
                &mut || v_vk.verify(MSG, b"", &v_sig).unwrap(),
            );
            // Prepared signing keys on both sides.
            let v_prep = <$sk>::from_seed(&xi).unwrap().prepare();
            pair(
                concat!($name, " sign, key prepared"),
                Unit::PerOp,
                &mut || ic_sprep.sign_deterministic(MSG, b"", &mut *sig).unwrap(),
                &mut || {
                    black_box(v_prep.sign_deterministic(MSG, b"").unwrap());
                },
            );
            // Prepared verifying keys on both sides.
            let v_vprep = v_vk.prepare();
            pair(
                concat!($name, " verify, key prepared"),
                Unit::PerOp,
                &mut || assert!(ic_vprep.verify(MSG, b"", &v_sig)),
                &mut || v_vprep.verify(MSG, b"", &v_sig).unwrap(),
            );
        }
    }};
}

fn pq() {
    println!();
    println!("Post-quantum: ML-KEM from seeds, ML-DSA deterministic, empty context");
    mlkem!("ml-kem-768", ic_mlkem::MlKem768, kem, vg::mlkem768::DecapsulationKey768,
        vg::mlkem768::EncapsulationKey768);
    mlkem!("ml-kem-1024", ic_mlkem::MlKem1024, kem1024,
        vg::mlkem1024::DecapsulationKey1024, vg::mlkem1024::EncapsulationKey1024);
    mldsa!("ml-dsa-44", sign44, vg::mldsa44::SigningKey44, vg::mldsa44::VerifyingKey44);
    mldsa!("ml-dsa-65", sign, vg::mldsa65::SigningKey65, vg::mldsa65::VerifyingKey65);
    mldsa!("ml-dsa-87", sign87, vg::mldsa87::SigningKey87, vg::mldsa87::VerifyingKey87);
}



// ------------------------------------------------------------------- RSA ---

/// PKCS#1 v1.5 and PSS with SHA-256 at each size, on one key generated by
/// verified-garbage and loaded into both. verified-garbage signs and
/// verifies digests, so its rows include hashing the message, as
/// IronCrypto's do.
fn rsa(sizes: &[usize]) {
    use vg::rsa::{pkcs1_sig, pss};
    println!();
    println!("RSA, e = 65537, SHA-256; PSS salt 32 bytes");
    for &bits in sizes {
        let v_key = vg::rsa::keygen::generate(bits, vg::rsa::BigUint::from_be_bytes(&[1, 0, 1])).unwrap();
        let [n, e, _, p, q, ..] = v_key.components();
        let ic_key = ic_rsa::RsaPrivateKey::from_primes(p.as_be_bytes(), q.as_be_bytes(), 65537).unwrap();
        let ic_pub = ic_key.public_key();
        let v_pub = vg::rsa::PublicKey::new(n, e).unwrap();
        let mut rng = ironcrypto::drbg::Rng::from_os().unwrap();
        let digest = vg::hashes::sha256::Sha256::digest(MSG);

        let mut sig = vec![0u8; bits / 8];
        ic_rsa::Pkcs1Sha256::sign(&ic_key, MSG, &mut sig).unwrap();
        let v_sig = v_key.sign_pkcs1v15(&digest, pkcs1_sig::Hash::Sha256).unwrap();
        let name = format!("rsa-{bits} pkcs1");
        if same(&format!("{name} signature"), &sig, &v_sig)
            & ok(
                &format!("{name} verified-garbage verifies ironcrypto's"),
                v_pub
                    .verify_pkcs1v15(&flipped(&format!("{name} signature"), &sig), &digest, pkcs1_sig::Hash::Sha256)
                    .is_ok(),
            )
            & ok(
                &format!("{name} ironcrypto verifies verified-garbage's"),
                ic_rsa::Pkcs1Sha256::verify(ic_pub, MSG, &v_sig).is_ok(),
            )
        {
            pair(
                &format!("{name} sign"),
                Unit::PerOp,
                &mut || ic_rsa::Pkcs1Sha256::sign(&ic_key, MSG, &mut sig).unwrap(),
                &mut || {
                    let d = vg::hashes::sha256::Sha256::digest(MSG);
                    black_box(v_key.sign_pkcs1v15(&d, pkcs1_sig::Hash::Sha256).unwrap());
                },
            );
            pair(
                &format!("{name} verify"),
                Unit::PerOp,
                &mut || ic_rsa::Pkcs1Sha256::verify(ic_pub, MSG, &v_sig).unwrap(),
                &mut || {
                    let d = vg::hashes::sha256::Sha256::digest(MSG);
                    v_pub.verify_pkcs1v15(&v_sig, &d, pkcs1_sig::Hash::Sha256).unwrap();
                },
            );
        }

        // PSS signatures are randomized: each verifies the other's.
        ic_rsa::PssSha256::sign(&ic_key, MSG, &mut rng, &mut sig).unwrap();
        let v_sig = v_key
            .sign_pss(&digest, pss::Hash::Sha256, pss::Hash::Sha256, 32)
            .unwrap();
        let name = format!("rsa-{bits} pss");
        let salt = pss::SaltLength::Len(32);
        if ok(
            &format!("{name} verified-garbage verifies ironcrypto's"),
            v_pub
                .verify_pss(
                    &flipped(&format!("{name} signature"), &sig),
                    &digest,
                    pss::Hash::Sha256,
                    pss::Hash::Sha256,
                    salt,
                )
                .is_ok(),
        ) & ok(
            &format!("{name} ironcrypto verifies verified-garbage's"),
            ic_rsa::PssSha256::verify(ic_pub, MSG, &v_sig).is_ok(),
        ) {
            pair(
                &format!("{name} sign"),
                Unit::PerOp,
                &mut || ic_rsa::PssSha256::sign(&ic_key, MSG, &mut rng, &mut sig).unwrap(),
                &mut || {
                    let d = vg::hashes::sha256::Sha256::digest(MSG);
                    black_box(v_key.sign_pss(&d, pss::Hash::Sha256, pss::Hash::Sha256, 32).unwrap());
                },
            );
            pair(
                &format!("{name} verify"),
                Unit::PerOp,
                &mut || ic_rsa::PssSha256::verify(ic_pub, MSG, &v_sig).unwrap(),
                &mut || {
                    let d = vg::hashes::sha256::Sha256::digest(MSG);
                    v_pub
                        .verify_pss(&v_sig, &d, pss::Hash::Sha256, pss::Hash::Sha256, pss::SaltLength::Len(32))
                        .unwrap();
                },
            );
        }
    }
}

// ------------------------------------------------------------------ KDFs ---

fn kdf() {
    println!();
    println!("KDFs");
    use vg::hashes::sha256::Sha256;
    let ikm = pattern(32);
    let salt = [0x5cu8; 16];
    let info = b"vg bench info";
    let mut a = [0u8; 42];
    let mut b = [0u8; 42];
    let hkdf = |out: &mut [u8; 42]| {
        ic_kdf::Hkdf::<ironcrypto::mac::HmacSha256>::derive(&ikm, &salt, info, out).unwrap()
    };
    let v_hkdf = |out: &mut [u8; 42]| {
        vg::kdf::hkdf::Hkdf::<Sha256>::new(Some(&salt), &ikm).expand(info, out).unwrap()
    };
    hkdf(&mut a);
    v_hkdf(&mut b);
    if same("hkdf-sha256", &a, &b) {
        pair("hkdf-sha256, 42-byte output", Unit::PerOp, &mut || hkdf(&mut a), &mut || v_hkdf(&mut b));
    }

    let password = b"correct horse battery staple";
    let iterations = 600_000;
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let pbkdf2 = |out: &mut [u8; 32]| {
        ic_kdf::pbkdf2::<ironcrypto::mac::HmacSha256>(password, &salt, iterations, out).unwrap()
    };
    let v_pbkdf2 = |out: &mut [u8; 32]| {
        let n = std::num::NonZeroU32::new(iterations).unwrap();
        vg::kdf::pbkdf2_hmac::derive::<Sha256>(password, &salt, n, out)
    };
    pbkdf2(&mut a);
    v_pbkdf2(&mut b);
    if same("pbkdf2-hmac-sha256", &a, &b) {
        pair(
            "pbkdf2-hmac-sha256, 600 000 iterations",
            Unit::PerOp,
            &mut || pbkdf2(&mut a),
            &mut || v_pbkdf2(&mut b),
        );
    }

    // RFC 7914's interactive parameters, N = 2^14, r = 8, p = 1: 16 MiB.
    let scrypt = |out: &mut [u8; 32]| {
        let params = ic_kdf::scrypt::ScryptParams { log_n: 14, r: 8, p: 1 };
        ic_kdf::scrypt::scrypt(password, &salt, &params, out).unwrap()
    };
    let v_scrypt = |out: &mut [u8; 32]| {
        vg::kdf::scrypt::derive(password, &salt, 1 << 14, 8, 1, 1 << 30, out).unwrap()
    };
    scrypt(&mut a);
    v_scrypt(&mut b);
    if same("scrypt", &a, &b) {
        pair("scrypt, N=2^14, r=8, p=1", Unit::PerOp, &mut || scrypt(&mut a), &mut || v_scrypt(&mut b));
    }

    // IronCrypto computes Argon2's lanes on threads; verified-garbage
    // computes them one after another (its `src/kdf/argon2.rs`).
    for lanes in [1, 4] {
        let argon = |out: &mut [u8; 32]| {
            let params = ic_kdf::argon2::Argon2Params {
                memory_kib: 64 * 1024,
                passes: 3,
                lanes,
            };
            ic_kdf::argon2::argon2(ic_kdf::argon2::Variant::Argon2id, &params, password, &salt, out).unwrap()
        };
        let v_argon = |out: &mut [u8; 32]| {
            let params = vg::kdf::argon2::Params {
                variant: vg::kdf::argon2::Variant::Argon2id,
                iterations: 3,
                memory_kib: 64 * 1024,
                lanes,
            };
            vg::kdf::argon2::derive(&params, password, &salt, 1 << 30, out).unwrap()
        };
        argon(&mut a);
        v_argon(&mut b);
        let name = format!("argon2id, t=3, m=64 MiB, p={lanes}");
        if same(&name, &a, &b) {
            pair(&name, Unit::PerOp, &mut || argon(&mut a), &mut || v_argon(&mut b));
        }
    }
}
