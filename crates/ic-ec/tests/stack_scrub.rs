//! The elliptic-curve operations on secrets scrub the stack they used.
//!
//! In `std` builds X448, ECDH and ECDSA on the prime curves, Ed25519 and
//! Ed448 do their work on the private key in an inner function and call
//! `ic_core::stack_scrub` when it returns (docs/CONSTANT_TIME.md, "Stack
//! scrubbing after the other elliptic-curve operations"). This checks that
//! the scrub runs, the way the measurement that sized it did: the stack below
//! the caller is painted, the operation is called with one key and then with
//! another, and the two images are compared. The window compared runs from
//! 1 KiB below the probe to 1 KiB short of the operation's scrub size. Every
//! operation here leaves key-dependent bytes in it without the scrub, in
//! debug and release builds alike (on x86-64; 2026-12-05); with it, none.
//!
//! The window runs to 1 KiB short of the scrub's size, for the frames
//! between the probe and the scrub's caller, and starts at 1 KiB so that the
//! probe's own frames, which hold the output, are not counted. The sizes
//! are the library's for the profile the tests are built in: debug builds
//! (`debug_assertions`) scrub deeper, to match their larger frames, and the
//! window follows them, so an unoptimised run checks each operation as deep
//! as its scrub reaches.
//!
//! That first KiB also holds the frame of the operation itself, which its
//! scrub does not reach. Where the operation returns a key, a copy of it
//! left there is invisible to the window, or not, as the frame sizes fall:
//! `Ed448Key::from_seed` left one that showed in an unoptimised build only
//! without debug information, which changes the frame sizes at `opt-level`
//! 0. The second test looks for the returned keys' scalar and prefix
//! themselves, in the whole region, with the caller holding no copy.

#![cfg(all(feature = "std", not(miri)))]

use ic_core::traits::{KeyAgreement, RandomSource, SignatureScheme};
use std::hint::black_box;

struct FixedRng([u8; 66]);

impl RandomSource for FixedRng {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        out.copy_from_slice(&self.0[..out.len()]);
        Ok(())
    }
}

/// Bytes painted and read back below the probe: more than the largest
/// scrub checked.
const REGION: usize = 56 * 1024;
const PAINT: u8 = 0xA5;
/// Where the window checked starts, in bytes below the probe's frame, and how
/// far short of the scrub's size it stops.
const MARGIN: usize = 1024;

/// The scrub sizes in the library, release and debug: X448; Ed25519 and
/// Ed448; ECDH, and ECDSA's public key and signing, on curves of 256 bits;
/// ECDH and ECDSA's public key on the wider curves; ECDSA signing on them.
#[cfg(not(ic_approved_only))]
const SCRUB_X448: usize = 8192;
#[cfg(not(ic_approved_only))]
const SCRUB_EDWARDS: usize = if cfg!(debug_assertions) { 16384 } else { 8192 };
const SCRUB_256: usize = if cfg!(debug_assertions) { 32768 } else { 16384 };
const SCRUB_WIDE: usize = 32768;
const SCRUB_SIGN_WIDE: usize = if cfg!(debug_assertions) { 49152 } else { 32768 };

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

/// Bytes in `window` below the probe whose value depends on which key was
/// used: they differ between the two keys and agree between two runs with
/// the same key. Returns the count and the deepest.
fn key_dependent(f: &mut dyn FnMut(usize), window: core::ops::Range<usize>) -> (usize, usize) {
    // Warm: tables, CPU detection and the module's self-tests.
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

fn key(len: usize, fill: u8) -> Vec<u8> {
    let mut k = vec![fill; len];
    // Below the group order on every curve here.
    k[0] = 0;
    k
}

/// Check `f`, whose operation scrubs `scrub` bytes.
fn check(name: &str, scrub: usize, f: &mut dyn FnMut(usize), failures: &mut Vec<String>) {
    let window = MARGIN..scrub - MARGIN;
    let (count, deepest) = key_dependent(f, window.clone());
    if count != 0 {
        failures.push(format!(
            "{name}: {count} key-dependent bytes {window:?} below the caller, deepest {deepest}"
        ));
    }
}

fn key_agreement<K: KeyAgreement>(name: &str, scrub: usize, failures: &mut Vec<String>) {
    let keys = [key(K::PRIVATE_KEY_LEN, 0x11), key(K::PRIVATE_KEY_LEN, 0x5a)];
    let mut peer = vec![0u8; K::PUBLIC_KEY_LEN];
    K::public_key(&key(K::PRIVATE_KEY_LEN, 0x33), &mut peer).unwrap();
    let mut out = vec![0u8; K::PUBLIC_KEY_LEN.max(K::SHARED_SECRET_LEN)];
    check(
        &format!("{name} public_key"),
        scrub,
        &mut |w| {
            K::public_key(black_box(&keys[w]), &mut out[..K::PUBLIC_KEY_LEN]).unwrap();
        },
        failures,
    );
    check(
        &format!("{name} agree"),
        scrub,
        &mut |w| {
            K::agree(black_box(&keys[w]), &peer, &mut out[..K::SHARED_SECRET_LEN]).unwrap();
        },
        failures,
    );
}

fn signature<S: SignatureScheme>(
    name: &str,
    key_scrub: usize,
    sign_scrub: usize,
    failures: &mut Vec<String>,
) {
    let keys = [key(S::PRIVATE_KEY_LEN, 0x11), key(S::PRIVATE_KEY_LEN, 0x5a)];
    let mut out = vec![0u8; S::PUBLIC_KEY_LEN.max(S::SIGNATURE_LEN)];
    check(
        &format!("{name} public_key"),
        key_scrub,
        &mut |w| {
            S::public_key(black_box(&keys[w]), &mut out[..S::PUBLIC_KEY_LEN]).unwrap();
        },
        failures,
    );
    check(
        &format!("{name} sign"),
        sign_scrub,
        &mut |w| {
            S::sign(
                black_box(&keys[w]),
                b"stack scrub",
                &mut out[..S::SIGNATURE_LEN],
            )
            .unwrap();
        },
        failures,
    );
}

macro_rules! prepared {
    ($name:literal, $ecdh:ty, $prepared:ty, $scrub:expr, $failures:ident) => {{
        type K = $ecdh;
        let len = <K as KeyAgreement>::PRIVATE_KEY_LEN;
        let keys = [key(len, 0x11), key(len, 0x5a)];
        let mut peer = vec![0u8; <K as KeyAgreement>::PUBLIC_KEY_LEN];
        K::public_key(&key(len, 0x33), &mut peer).unwrap();
        let prepared = <$prepared>::new(&peer).unwrap();
        let mut out = vec![0u8; <K as KeyAgreement>::SHARED_SECRET_LEN];
        check(
            concat!($name, " PreparedPublicKey::agree"),
            $scrub,
            &mut |w| prepared.agree(black_box(&keys[w]), &mut out).unwrap(),
            $failures,
        );
    }};
}

fn run() -> Vec<String> {
    let mut failures = Vec::new();
    prime_curves(&mut failures);
    #[cfg(not(ic_approved_only))]
    other_curves(&mut failures);
    failures
}

/// ECDH and ECDSA on the NIST curves, which every build has.
fn prime_curves(failures: &mut Vec<String>) {
    use ic_ec::*;
    key_agreement::<EcdhP256>("ECDH P-256", SCRUB_256, failures);
    key_agreement::<EcdhP384>("ECDH P-384", SCRUB_WIDE, failures);
    key_agreement::<p521::EcdhP521>("ECDH P-521", SCRUB_WIDE, failures);
    prepared!(
        "P-256",
        EcdhP256,
        p256::PreparedPublicKey,
        SCRUB_256,
        failures
    );
    prepared!(
        "P-384",
        EcdhP384,
        p384::PreparedPublicKey,
        SCRUB_WIDE,
        failures
    );
    prepared!(
        "P-521",
        p521::EcdhP521,
        p521::PreparedPublicKey,
        SCRUB_WIDE,
        failures
    );
    signature::<EcdsaP256Sha256>("ECDSA P-256", SCRUB_256, SCRUB_256, failures);
    signature::<EcdsaP384Sha384>("ECDSA P-384", SCRUB_WIDE, SCRUB_SIGN_WIDE, failures);
    signature::<p521::EcdsaP521Sha512>("ECDSA P-521", SCRUB_WIDE, SCRUB_SIGN_WIDE, failures);

    // Key generation (rejection sampling + public key + PCT) on all six NIST
    // structs.
    let mut seeds = [[0x11u8; 66], [0x5au8; 66]];
    seeds[0][0] = 0;
    seeds[1][0] = 0;
    macro_rules! check_gen {
        ($name:literal, $ty:ty, $sk:literal, $pk:literal, $scrub:expr) => {{
            let mut sk = [0u8; $sk];
            let mut pk = [0u8; $pk];
            check(
                $name,
                $scrub,
                &mut |w| {
                    let mut rng = FixedRng(black_box(seeds[w]));
                    <$ty>::generate(&mut rng, &mut sk, &mut pk).unwrap();
                    black_box((&sk, &pk));
                },
                failures,
            );
        }};
    }
    check_gen!("ECDH P-256 generate", EcdhP256, 32, 65, SCRUB_256);
    check_gen!("ECDH P-384 generate", EcdhP384, 48, 97, SCRUB_WIDE);
    check_gen!("ECDH P-521 generate", p521::EcdhP521, 66, 133, SCRUB_WIDE);
    check_gen!("ECDSA P-256 generate", EcdsaP256Sha256, 32, 65, SCRUB_256);
    check_gen!(
        "ECDSA P-384 generate",
        EcdsaP384Sha384,
        48,
        97,
        SCRUB_SIGN_WIDE
    );
    check_gen!(
        "ECDSA P-521 generate",
        p521::EcdsaP521Sha512,
        66,
        133,
        SCRUB_SIGN_WIDE
    );
}

/// X448, Ed25519 and Ed448, which FIPS approved-only builds leave out.
#[cfg(not(ic_approved_only))]
fn other_curves(failures: &mut Vec<String>) {
    use ic_ec::*;
    key_agreement::<X448>("X448", SCRUB_X448, failures);
    signature::<Ed25519>("Ed25519", SCRUB_EDWARDS, SCRUB_EDWARDS, failures);

    let seeds = [[0x11u8; 32], [0x5au8; 32]];
    check(
        "Ed25519Key::from_seed",
        SCRUB_EDWARDS,
        &mut |w| {
            black_box(Ed25519Key::from_seed(black_box(&seeds[w])).unwrap());
        },
        failures,
    );
    let ed = [
        Ed25519Key::from_seed(&seeds[0]).unwrap(),
        Ed25519Key::from_seed(&seeds[1]).unwrap(),
    ];
    let mut sig = [0u8; 64];
    check(
        "Ed25519Key::sign",
        SCRUB_EDWARDS,
        &mut |w| ed[w].sign(b"stack scrub", &mut sig).unwrap(),
        failures,
    );

    let ed448 = [[0x11u8; 57], [0x5au8; 57]];
    let mut sig = [0u8; 114];
    let mut pk = [0u8; 57];
    check(
        "Ed448 public_key",
        SCRUB_EDWARDS,
        &mut |w| Ed448::public_key(black_box(&ed448[w]), &mut pk).unwrap(),
        failures,
    );
    check(
        "Ed448 sign",
        SCRUB_EDWARDS,
        &mut |w| Ed448::sign(black_box(&ed448[w]), b"stack scrub", &mut sig).unwrap(),
        failures,
    );
    check(
        "Ed448Key::from_seed",
        SCRUB_EDWARDS,
        &mut |w| {
            black_box(Ed448Key::from_seed(black_box(&ed448[w])).unwrap());
        },
        failures,
    );
    let ed = [
        Ed448Key::from_seed(&ed448[0]).unwrap(),
        Ed448Key::from_seed(&ed448[1]).unwrap(),
    ];
    check(
        "Ed448Key::sign",
        SCRUB_EDWARDS,
        &mut |w| ed[w].sign(b"stack scrub", &mut sig).unwrap(),
        failures,
    );
}

/// Whether any eight-byte run of `secret` is in `img`.
#[cfg(not(ic_approved_only))]
fn holds(img: &[u8], secret: &[u8]) -> bool {
    secret
        .windows(8)
        .any(|run| img.windows(8).any(|w| w == run))
}

/// `Ed25519Key::from_seed` and `Ed448Key::from_seed` return the key by value.
/// The caller here drops it where it was returned, which wipes its scalar
/// and prefix, so any other copy of them in the painted region is one the
/// function left. Before 2026-12-06 each held the key in a local and then
/// returned it: the local stayed in its own frame, which its scrub does not
/// reach, in an unoptimised build for both and in a release build for Ed448.
#[cfg(not(ic_approved_only))]
fn from_seed_copies() -> Vec<String> {
    use ic_core::traits::{Digest, Xof};
    use ic_ec::{Ed25519Key, Ed448Key};
    let mut failures = Vec::new();
    let mut look = |name: &str, img: &[u8], secrets: &[(&str, &[u8])]| {
        for (what, value) in secrets {
            if holds(img, value) {
                failures.push(format!("{name}: a copy of the {what}"));
            }
        }
    };
    for fill in [0x11u8, 0x5a] {
        // RFC 8032 section 5.1.5: the clamped first half of SHA-512(seed)
        // and the second half.
        let seed = [fill; 32];
        let h = ic_hash::Sha512::digest(&seed).unwrap();
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&h[..32]);
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        let mut f = |_: usize| {
            let key = Ed25519Key::from_seed(black_box(&seed));
            black_box(&key);
        };
        f(0);
        let img = image(&mut f, 0);
        look(
            "Ed25519Key::from_seed",
            &img,
            &[("scalar", &scalar), ("prefix", &h[32..])],
        );

        // RFC 8032 section 5.2.5: the pruned first half of SHAKE256(seed,
        // 114) and the second half.
        let seed = [fill; 57];
        let mut h = [0u8; 114];
        let mut x = ic_hash::Shake256::default();
        Xof::update(&mut x, &seed);
        Xof::finalize_xof(x, &mut h).unwrap();
        let mut scalar = [0u8; 57];
        scalar.copy_from_slice(&h[..57]);
        scalar[0] &= 0xfc;
        scalar[55] |= 0x80;
        scalar[56] = 0;
        let mut f = |_: usize| {
            let key = Ed448Key::from_seed(black_box(&seed));
            black_box(&key);
        };
        f(0);
        let img = image(&mut f, 0);
        look(
            "Ed448Key::from_seed",
            &img,
            &[("scalar", &scalar), ("prefix", &h[57..])],
        );
    }
    failures
}

#[cfg(not(ic_approved_only))]
#[test]
fn from_seed_leaves_no_copy_of_the_key() {
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(from_seed_copies)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn secret_operations_leave_no_key_dependent_stack_below_the_caller() {
    // A thread of its own, so that the stack is large enough whatever the
    // test runner's default, and nothing else runs on it.
    let failures = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
    assert!(failures.is_empty(), "{failures:#?}");
}
