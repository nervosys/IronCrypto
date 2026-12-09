//! The prepared ML-KEM keys scrub the stack their secret operations used.
//!
//! In `std` builds `PreparedDecapsulationKey::new`, `decapsulate`, and
//! `PreparedEncapsulationKey::encapsulate` and `encapsulate_deterministic`
//! do their work in an inner function and call `ic_core::stack_scrub` when it
//! returns (docs/CONSTANT_TIME.md, "Stack scrubbing after the prepared ML-KEM
//! keys"). This checks that the scrub runs, the way the measurement that
//! sized it did: the stack below the caller is painted, the operation is
//! called with one secret and then with another, and the two images are
//! compared. The secret is all that differs: the two decapsulation keys share
//! their public half, its hash and `z`, and differ only in `s`; the two
//! encapsulations use one key and differ only in `m`.
//!
//! The window compared is measured from the bottom of the frame that calls
//! the operation (each probe marks it just before the call), not from the
//! probe: a prepared decapsulation key is up to 12 KiB, returned by value, and
//! the caller's own copies of it are the caller's to clear. The window runs
//! from 1 KiB below that frame to 1 KiB short of the operation's scrub size.
//! Every operation here leaves secret-dependent bytes in it without the
//! scrub, in debug and release builds alike (x86-64, 2026-12-05); with it,
//! none.
//!
//! What it does not check is whether each scrub is deep enough. That depends
//! on the optimiser, and this runs in whatever profile the tests are built in
//! (unoptimised by default, where frames are larger than in a release build);
//! the sizes were measured on release builds.

#![cfg(all(feature = "std", not(miri)))]

use ic_core::traits::RandomSource;
use std::cell::Cell;
use std::hint::black_box;

/// Bytes painted and read back below the probe: the largest scrub, below a
/// caller frame that holds two prepared ML-KEM-1024 keys in a debug build.
const REGION: usize = 112 * 1024;
const PAINT: u8 = 0xA5;
/// Where the window checked starts, in bytes below the caller's frame, and
/// how far short of the scrub's size it stops.
const MARGIN: usize = 1024;

/// The scrub sizes in the library: the prepared encapsulation and
/// decapsulation; constructing a prepared decapsulation key.
const SCRUB_OPERATION: usize = 16384;
const SCRUB_CONSTRUCT: usize = 32768;

thread_local! {
    /// The address `mark` saw: just below the frame that calls the operation.
    static FLOOR: Cell<usize> = const { Cell::new(0) };
}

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

/// Called by a probe straight before the operation: bytes at or above the
/// address it records are the probe's own frame.
#[inline(never)]
fn mark() {
    let at = here();
    FLOOR.with(|f| f.set(at));
}

#[inline(never)]
fn call(f: &mut dyn FnMut(usize), which: usize) {
    f(which);
}

/// Paint, call `f(which)`, and read back the `REGION` bytes below this frame.
/// Also returns how far below this frame the probe's `mark` was.
#[inline(never)]
fn image(f: &mut dyn FnMut(usize), which: usize) -> (Vec<u8>, usize) {
    let mut out = vec![0u8; REGION];
    let top = here();
    FLOOR.with(|f| f.set(0));
    paint();
    call(f, which);
    let floor = FLOOR.with(Cell::get);
    assert!(
        floor != 0 && floor < top,
        "the probe did not mark its frame"
    );
    let base = top - REGION;
    for (i, o) in out.iter_mut().enumerate() {
        // SAFETY: the address lies in this thread's stack, below the current
        // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
        // mapped and readable; nothing else writes it while this runs.
        *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
    }
    (out, top - floor)
}

/// Bytes in `window` below the caller's frame whose value depends on which
/// secret was used: they differ between the two and agree between two runs
/// with the same one. Returns the count and the deepest.
fn secret_dependent(f: &mut dyn FnMut(usize), window: core::ops::Range<usize>) -> (usize, usize) {
    // Warm: CPU detection and the module's self-tests.
    f(0);
    f(1);
    let (a, floor) = image(f, 0);
    let (a2, floor_a2) = image(f, 0);
    let (b, floor_b) = image(f, 1);
    let (b2, floor_b2) = image(f, 1);
    assert!(
        floor == floor_a2 && floor == floor_b && floor == floor_b2,
        "the probe's frame moved between runs"
    );
    assert!(
        floor + window.end <= REGION,
        "the window runs past the paint"
    );
    let mut count = 0;
    let mut deepest = 0;
    for depth in window {
        let i = REGION - floor - depth;
        if a[i] != b[i] && a[i] == a2[i] && b[i] == b2[i] {
            count += 1;
            deepest = deepest.max(depth);
        }
    }
    (count, deepest)
}

/// Check `f`, whose operation scrubs `scrub` bytes.
fn check(name: &str, scrub: usize, f: &mut dyn FnMut(usize), failures: &mut Vec<String>) {
    let window = MARGIN..scrub - MARGIN;
    let (count, deepest) = secret_dependent(f, window.clone());
    if count != 0 {
        failures.push(format!(
            "{name}: {count} secret-dependent bytes {window:?} below the caller, deepest {deepest}"
        ));
    }
}

/// A source that gives the same byte every time, so that `encapsulate`'s `m`
/// is the same on every run with the same source.
struct Fixed(u8);

impl RandomSource for Fixed {
    fn fill(&mut self, out: &mut [u8]) -> ic_core::Result<()> {
        out.fill(self.0);
        Ok(())
    }
}

macro_rules! set {
    ($name:literal, $m:ident, $kem:ident, $failures:ident) => {{
        use ic_mlkem::$m as m;
        let mut ek = [0u8; m::ENCAPS_KEY_LEN];
        let mut dk = [0u8; m::DECAPS_KEY_LEN];
        let mut ek2 = [0u8; m::ENCAPS_KEY_LEN];
        let mut dk2 = [0u8; m::DECAPS_KEY_LEN];
        m::$kem::keygen_deterministic(&[1; 32], &[2; 32], &mut ek, &mut dk).unwrap();
        m::$kem::keygen_deterministic(&[3; 32], &[4; 32], &mut ek2, &mut dk2).unwrap();
        // The same public half, hash and `z`; another `s`.
        let mut other = dk;
        other[..384 * m::K].copy_from_slice(&dk2[..384 * m::K]);
        let dks = [dk, other];
        let mut ct = [0u8; m::CIPHERTEXT_LEN];
        let mut shared = [0u8; m::SHARED_SECRET_LEN];
        m::$kem::encapsulate_deterministic(&[9; 32], &ek, &mut ct, &mut shared).unwrap();

        check(
            concat!($name, " PreparedDecapsulationKey::new"),
            SCRUB_CONSTRUCT,
            &mut |w| {
                mark();
                let key = m::PreparedDecapsulationKey::new(black_box(&dks[w]));
                black_box(key.unwrap());
            },
            $failures,
        );
        let prepared = [
            Box::new(m::PreparedDecapsulationKey::new(&dks[0]).unwrap()),
            Box::new(m::PreparedDecapsulationKey::new(&dks[1]).unwrap()),
        ];
        check(
            concat!($name, " PreparedDecapsulationKey::decapsulate"),
            SCRUB_OPERATION,
            &mut |w| {
                mark();
                prepared[w]
                    .decapsulate(black_box(&ct), &mut shared)
                    .unwrap();
                black_box(&shared);
            },
            $failures,
        );
        let to = Box::new(m::PreparedEncapsulationKey::new(&ek).unwrap());
        let messages = [[0x11u8; 32], [0x5a; 32]];
        let mut out = [0u8; m::CIPHERTEXT_LEN];
        check(
            concat!(
                $name,
                " PreparedEncapsulationKey::encapsulate_deterministic"
            ),
            SCRUB_OPERATION,
            &mut |w| {
                mark();
                to.encapsulate_deterministic(black_box(&messages[w]), &mut out, &mut shared)
                    .unwrap();
                black_box(&shared);
            },
            $failures,
        );
        check(
            concat!($name, " PreparedEncapsulationKey::encapsulate"),
            SCRUB_OPERATION,
            &mut |w| {
                let mut rng = Fixed(messages[w][0]);
                mark();
                to.encapsulate(&mut rng, &mut out, &mut shared).unwrap();
                black_box(&shared);
            },
            $failures,
        );
        let ds = [[0x11u8; 32], [0x5au8; 32]];
        let zs = [[0x22u8; 32], [0x77u8; 32]];
        let mut ek_out = [0u8; m::ENCAPS_KEY_LEN];
        let mut dk_out = [0u8; m::DECAPS_KEY_LEN];
        check(
            concat!($name, " keygen_deterministic"),
            SCRUB_CONSTRUCT,
            &mut |w| {
                mark();
                m::$kem::keygen_deterministic(
                    black_box(&ds[w]),
                    black_box(&zs[w]),
                    &mut ek_out,
                    &mut dk_out,
                )
                .unwrap();
                black_box(&dk_out);
            },
            $failures,
        );
        #[cfg(not(debug_assertions))]
        check(
            concat!($name, " keygen_deterministic (deep release window)"),
            64 * 1024,
            &mut |w| {
                mark();
                m::$kem::keygen_deterministic(
                    black_box(&ds[w]),
                    black_box(&zs[w]),
                    &mut ek_out,
                    &mut dk_out,
                )
                .unwrap();
                black_box(&dk_out);
            },
            $failures,
        );
    }};
}

fn run() -> Vec<String> {
    let mut failures = Vec::new();
    let failures_ref = &mut failures;
    set!("ML-KEM-512", kem512, MlKem512, failures_ref);
    set!("ML-KEM-768", kem, MlKem768, failures_ref);
    set!("ML-KEM-1024", kem1024, MlKem1024, failures_ref);
    failures
}

#[test]
fn prepared_key_operations_leave_no_secret_dependent_stack_below_the_caller() {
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
