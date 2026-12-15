//! Secret-hygiene tests for `PreparedSigningKey`:
//!
//! 1. `Drop` wipe: dropping a `PreparedSigningKey` (constructed via `new` or
//!    `new_streamed`) wipes `K`, `tr`, `NTT(s1)`, `NTT(s2)` and `NTT(t0)` in
//!    its storage, checked by reading back raw bytes via `read_volatile`
//!    after `core::ptr::drop_in_place` (runs in debug and release, `std` and
//!    `no_std`).
//! 2. Dead-stack residue (optimised builds, both `std` and `no_std`):
//!    `PreparedSigningKey::new`, `new_streamed` (including malformed-key error
//!    paths) and `sign` / `sign_deterministic` / `sign_prehash` / `sign_mu`
//!    leave no eight-byte run of `K`, `NTT(s1)`, `NTT(s2)`, `t0`/`NTT(t0)`
//!    or `rho'`, and no 32-byte run of `s1` or `s2`, in dead stack below the
//!    caller. See [`run_len`] for why the raw `s1` and `s2` runs are longer.
//! 3. `std` stack scrubbing differential check (matching
//!    `ic-mlkem/tests/stack_scrub.rs`): `PreparedSigningKey::new`,
//!    `new_streamed`, `sign` and `sign_mu` leave zero secret-dependent bytes
//!    in the scrubbed window below the caller's frame.

#![cfg(not(miri))]

use ic_mldsa::encode::{bit_unpack, packed_len, ETA2_BITS, ETA4_BITS, T0_BITS};
use ic_mldsa::poly::Poly;
use ic_mldsa::rounding::D;
use std::collections::HashSet;
use std::mem::MaybeUninit;

/// Reconstructs the secret byte needles (`K`, `tr`, `s1`, `NTT(s1)`, `s2`,
/// `NTT(s2)`, `t0`, `NTT(t0)`) for an encoded signing key.
fn key_needles(
    sk: &[u8],
    k: usize,
    l: usize,
    eta: i32,
    eta_bits: u32,
) -> Vec<(&'static str, Vec<u8>)> {
    let s_len = packed_len(eta_bits);
    let t0_len = packed_len(T0_BITS);
    let s1_at = 128;
    let s2_at = s1_at + l * s_len;
    let t0_at = s2_at + k * s_len;

    let mut needles = vec![("K", sk[32..64].to_vec()), ("tr", sk[64..128].to_vec())];

    let mut push_polys = |raw_name: &'static str,
                          ntt_name: &'static str,
                          slice: &[u8],
                          chunk_len: usize,
                          bound: i32,
                          bits: u32| {
        let mut raw_bytes = Vec::new();
        let mut ntt_bytes = Vec::new();
        for chunk in slice.chunks_exact(chunk_len) {
            let mut p = Poly::ZERO;
            bit_unpack(chunk, bound, bits, &mut p);
            for &c in &p.c {
                raw_bytes.extend_from_slice(&c.to_ne_bytes());
            }
            p.ntt();
            for &c in &p.c {
                ntt_bytes.extend_from_slice(&c.to_ne_bytes());
            }
        }
        needles.push((raw_name, raw_bytes));
        needles.push((ntt_name, ntt_bytes));
    };

    push_polys("s1", "NTT(s1)", &sk[s1_at..s2_at], s_len, eta, eta_bits);
    push_polys("s2", "NTT(s2)", &sk[s2_at..t0_at], s_len, eta, eta_bits);
    push_polys("t0", "NTT(t0)", &sk[t0_at..], t0_len, 1 << (D - 1), T0_BITS);
    needles
}

/// The length of a run that counts as a copy of the needle `label`.
///
/// Eight bytes for everything except the raw `s1` and `s2`. Their
/// coefficients lie in `[-eta, eta]`, so an eight-byte run is a pair of small
/// integers, of which there are only 25 (eta 2) or 81 (eta 4), and a key's
/// `s1` holds nearly all of them. Any eight bytes of the stack that read as
/// such a pair then match. One did: a saved stack pointer whose high half is
/// 1 to 4 (where ASLR put the thread's stack below 0x5_0000_0000), followed
/// by an `i64` of -2, reads as the pair `(n, -2)`, and failed this test about
/// once in a hundred runs, in every signing call at once (2026-12-14,
/// `the_saved_pointer_that_failed_this_test_is_not_a_run_of_s1`). Thirty-two
/// bytes is eight coefficients: 5^8 or 9^8 patterns, against at most 1280
/// in a needle. A copy the code made of `s1` is a whole polynomial, 1 KiB,
/// so the longer run still finds one (`a_copy_of_s1_is_still_found`).
fn run_len(label: &str) -> usize {
    match label {
        "s1" | "s2" => 32,
        _ => 8,
    }
}

fn found_runs(haystack: &[u8], label: &str, needle: &[u8]) -> usize {
    let len = run_len(label);
    let runs: HashSet<&[u8]> = haystack.windows(len).collect();
    needle
        .windows(len)
        .filter(|run| {
            let mut d = run.to_vec();
            d.sort_unstable();
            d.dedup();
            d.len() >= 4 && runs.contains(*run)
        })
        .count()
}

/// Constructs `PreparedSigningKey` inside a `MaybeUninit`, confirms secret
/// needles are present in its raw storage before drop, drops it in place, and
/// asserts zero secret runs survive in the dropped storage.
macro_rules! check_drop_wipe {
    ($name:literal, $m:ident, $eta_bits:ident) => {{
        use ic_mldsa::$m::*;
        let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
        assert!(keygen(&[0x5a; 32], &mut pk, &mut sk));
        let needles = key_needles(&sk, K, L, ETA, $eta_bits);

        for (label, ctor) in [
            (
                "new",
                PreparedSigningKey::new as fn(&[u8]) -> ic_core::Result<PreparedSigningKey>,
            ),
            ("new_streamed", PreparedSigningKey::new_streamed),
        ] {
            let mut slot = Box::new(MaybeUninit::<PreparedSigningKey>::uninit());
            let key = ctor(&sk).unwrap();
            slot.write(key);

            let size = core::mem::size_of::<PreparedSigningKey>();
            let ptr = slot.as_ptr() as *const u8;
            let mut before = vec![0u8; size];
            for (i, b) in before.iter_mut().enumerate() {
                // SAFETY: `slot` holds an initialised `PreparedSigningKey` of
                // `size` bytes; reading its raw representation via volatile
                // byte reads is within bounds and observes the live fields.
                *b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
            }
            for (nlabel, needle) in &needles {
                if matches!(*nlabel, "K" | "tr" | "NTT(s1)" | "NTT(s2)" | "NTT(t0)") {
                    assert!(
                        found_runs(&before, nlabel, needle) > 0,
                        "{} ({label}): sanity check failed — {nlabel} not seen before drop",
                        $name
                    );
                }
            }

            // SAFETY: `slot` was initialized above and will not be used as a
            // `PreparedSigningKey` again after `drop_in_place` runs; `Box<MaybeUninit<_>>`
            // frees the allocation without running `Drop` a second time.
            unsafe { core::ptr::drop_in_place(slot.as_mut_ptr()) };

            let mut after = vec![0u8; size];
            for (i, b) in after.iter_mut().enumerate() {
                // SAFETY: `slot`'s allocation is still live (`Box` has not
                // dropped yet); `drop_in_place` overwrote the secret fields
                // with zeros via `Zeroize`, so every byte in `0..size` is
                // initialized for byte-level inspection.
                *b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
            }
            for (nlabel, needle) in &needles {
                if matches!(*nlabel, "K" | "tr" | "NTT(s1)" | "NTT(s2)" | "NTT(t0)") {
                    let survived = found_runs(&after, nlabel, needle);
                    assert_eq!(
                        survived, 0,
                        "{} ({label}): {survived} runs of {nlabel} survived Drop",
                        $name
                    );
                }
            }
        }
    }};
}

#[test]
fn prepared_signing_key_drop_wipes_all_secrets() {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(|| {
            check_drop_wipe!("ML-DSA-44", sign44, ETA2_BITS);
            check_drop_wipe!("ML-DSA-65", sign, ETA4_BITS);
            check_drop_wipe!("ML-DSA-87", sign87, ETA2_BITS);
        })
        .unwrap()
        .join()
        .unwrap();
}

/// The run that failed the dead-stack test, at both offsets it was seen at:
/// the high half of a saved stack pointer (`n` 00 00 00), an `i64` of -2, and
/// the two pointers that followed it in the frame.
#[test]
fn the_saved_pointer_that_failed_this_test_is_not_a_run_of_s1() {
    use ic_mldsa::sign::*;
    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
    assert!(keygen(&[0x6b; 32], &mut pk, &mut sk));
    let needles = key_needles(&sk, K, L, ETA, ETA4_BITS);
    let s1 = &needles.iter().find(|(l, _)| *l == "s1").unwrap().1;
    for n in 1u8..=4 {
        let mut frame = vec![0xA5u8; 4096];
        let at = 2048;
        frame[at..at + 4].copy_from_slice(&[0x20, 0xd1, 0x3e, 0x36]);
        frame[at + 4..at + 8].copy_from_slice(&[n, 0, 0, 0]);
        frame[at + 8..at + 16].copy_from_slice(&(-2i64).to_le_bytes());
        frame[at + 16..at + 24].copy_from_slice(&0x7ff7_9aaf_dd78u64.to_le_bytes());
        frame[at + 24..at + 32].copy_from_slice(&0x7ff7_9aaf_dda1u64.to_le_bytes());
        // At eight bytes it matched: (n, -2) is a pair of s1 coefficients.
        let pair: Vec<u8> = [i32::from(n), -2]
            .iter()
            .flat_map(|c| c.to_ne_bytes())
            .collect();
        assert!(s1.windows(8).any(|w| w == pair.as_slice()), "n = {n}");
        assert_eq!(found_runs(&frame, "s1", s1), 0, "n = {n}");
    }
}

/// The longer run still finds a copy of `s1`: a whole polynomial, and any
/// eight consecutive coefficients of one, but not seven.
#[test]
fn a_copy_of_s1_is_still_found() {
    use ic_mldsa::sign44::*;
    let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
    assert!(keygen(&[0x6b; 32], &mut pk, &mut sk));
    let needles = key_needles(&sk, K, L, ETA, ETA2_BITS);
    for label in ["s1", "s2"] {
        let raw = &needles.iter().find(|(l, _)| *l == label).unwrap().1;
        let poly = &raw[1024..2048];
        let mut stack = vec![0xA5u8; 8192];
        stack[3000..3000 + poly.len()].copy_from_slice(poly);
        assert!(
            found_runs(&stack, label, raw) > 0,
            "{label}: whole polynomial"
        );
        // Eight coefficients from somewhere in the middle, where at least
        // four distinct bytes occur.
        let start = (0..poly.len() / 4 - 8)
            .map(|i| i * 4)
            .find(|&i| {
                let mut d = poly[i..i + 32].to_vec();
                d.sort_unstable();
                d.dedup();
                d.len() >= 4
            })
            .unwrap();
        let mut eight = vec![0xA5u8; 8192];
        eight[100..132].copy_from_slice(&poly[start..start + 32]);
        assert!(
            found_runs(&eight, label, raw) > 0,
            "{label}: eight coefficients"
        );
        let mut seven = vec![0xA5u8; 8192];
        seven[100..128].copy_from_slice(&poly[start..start + 28]);
        assert_eq!(
            found_runs(&seven, label, raw),
            0,
            "{label}: seven coefficients"
        );
    }
}

#[cfg(not(debug_assertions))]
mod dead_stack_residue {
    use super::*;
    use ic_core::traits::internal::Xof;
    use ic_hash::Shake256;
    use std::cell::Cell;
    use std::hint::black_box;

    const REGION: usize = 128 * 1024;
    const PAINT: u8 = 0xA5;

    thread_local! {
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

    #[inline(never)]
    fn mark() {
        let at = here();
        FLOOR.with(|f| f.set(at));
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

    /// Paint, call `f` (which calls `mark()` right before the by-value
    /// constructor), and read back only the dead stack strictly BELOW the
    /// caller's frame (excluding the caller's own `sret` return slot).
    #[inline(never)]
    fn image_below_mark(f: &mut dyn FnMut()) -> Vec<u8> {
        let top = here();
        FLOOR.with(|f| f.set(0));
        paint();
        call(f);
        let floor = FLOOR.with(Cell::get);
        assert!(floor != 0 && floor < top, "probe did not mark its frame");
        let base = top - REGION;
        assert!(floor > base, "marked floor ran past paint");
        let len = floor - base;
        let mut out = vec![0u8; len];
        for (i, o) in out.iter_mut().enumerate() {
            // SAFETY: `[base..floor]` lies inside `[top - REGION..top]` in
            // this thread's stack, painted above, and strictly below the
            // caller's frame.
            *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
        }
        out
    }

    fn compute_rho_prime(key: &[u8], rnd: &[u8; 32], mu: &[u8; 64]) -> Vec<u8> {
        let mut x = Shake256::default();
        <Shake256 as Xof>::update(&mut x, key);
        <Shake256 as Xof>::update(&mut x, rnd);
        <Shake256 as Xof>::update(&mut x, mu);
        let mut out = [0u8; 64];
        x.finalize_xof(&mut out);
        out.to_vec()
    }

    macro_rules! check_set {
        ($name:literal, $m:ident, $eta_bits:ident, $failures:ident) => {{
            use ic_mldsa::$m::*;
            let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
            assert!(keygen(&[0x6b; 32], &mut pk, &mut sk));

            let mut needles = key_needles(&sk, K, L, ETA, $eta_bits);
            let msg = b"prepared signing dead-stack residue probe";
            let ctx = b"ctx";
            let rnd = [0x3du8; 32];
            let mut m = [0u8; MU_LEN];
            assert!(mu(&pk, msg, ctx, &mut m));
            let rho_prime = compute_rho_prime(&sk[32..64], &rnd, &m);
            needles.push(("rho'", rho_prime));

            // Malformed key (last s2 coefficient out of range): construction
            // must reject and leave no decoded s1/s2 in dead stack.
            let mut bad_sk = sk;
            let mask = ((1u16 << $eta_bits) - 1) as u8;
            let shift = 8 - $eta_bits;
            let last_s2 = 128 + (L + K) * packed_len($eta_bits) - 1;
            bad_sk[last_s2] =
                (bad_sk[last_s2] & !(mask << shift)) | (((2 * ETA + 1) as u8) << shift);
            let bad_needles = key_needles(&bad_sk, K, L, ETA, $eta_bits);

            let check_img = |op: &str,
                             img: &[u8],
                             ns: &[(&'static str, Vec<u8>)],
                             failures: &mut Vec<String>| {
                for (label, needle) in ns {
                    let hits = found_runs(img, label, needle);
                    if hits > 0 {
                        failures.push(format!("{} {op}: {hits} runs of {label}", $name));
                    }
                }
            };

            // Construction (valid key): scan strictly below the caller's frame
            // (excluding the caller's own `sret` return slot for `Result<Self>`).
            let img = image_below_mark(&mut || {
                mark();
                let k = PreparedSigningKey::new(black_box(&sk)).unwrap();
                black_box(&k);
            });
            check_img("new", &img, &needles, $failures);

            let img = image_below_mark(&mut || {
                mark();
                let k = PreparedSigningKey::new_streamed(black_box(&sk)).unwrap();
                black_box(&k);
            });
            check_img("new_streamed", &img, &needles, $failures);

            // Construction (malformed key error path).
            let img = image(&mut || {
                let res = PreparedSigningKey::new(black_box(&bad_sk));
                assert!(res.is_err());
                let _ = black_box(res);
            });
            check_img("new(malformed)", &img, &bad_needles, $failures);

            let img = image(&mut || {
                let res = PreparedSigningKey::new_streamed(black_box(&bad_sk));
                assert!(res.is_err());
                let _ = black_box(res);
            });
            check_img("new_streamed(malformed)", &img, &bad_needles, $failures);

            // Signing paths on both `new` and `new_streamed`.
            let held = Box::new(PreparedSigningKey::new(&sk).unwrap());
            let streamed = Box::new(PreparedSigningKey::new_streamed(&sk).unwrap());
            let mut sig = Box::new([0u8; SIGNATURE_LEN]);

            for (kind, psk) in [("held", &*held), ("streamed", &*streamed)] {
                let img = image(&mut || {
                    psk.sign(black_box(msg), ctx, black_box(&rnd), &mut *sig)
                        .unwrap();
                    black_box(&*sig);
                });
                check_img(&format!("{kind}::sign"), &img, &needles, $failures);

                let img = image(&mut || {
                    psk.sign_deterministic(black_box(msg), ctx, &mut *sig)
                        .unwrap();
                    black_box(&*sig);
                });
                check_img(
                    &format!("{kind}::sign_deterministic"),
                    &img,
                    &needles,
                    $failures,
                );

                let img = image(&mut || {
                    psk.sign_prehash(
                        black_box(msg),
                        ctx,
                        PreHash::Sha256,
                        black_box(&rnd),
                        &mut *sig,
                    )
                    .unwrap();
                    black_box(&*sig);
                });
                check_img(&format!("{kind}::sign_prehash"), &img, &needles, $failures);

                let img = image(&mut || {
                    psk.sign_mu(black_box(&m), black_box(&rnd), &mut *sig)
                        .unwrap();
                    black_box(&*sig);
                });
                check_img(&format!("{kind}::sign_mu"), &img, &needles, $failures);
            }
        }};
    }

    #[test]
    fn prepared_signing_leaves_no_secret_runs_in_dead_stack() {
        let failures = std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(|| {
                let mut failures = Vec::new();
                let failures_ref = &mut failures;
                check_set!("ML-DSA-44", sign44, ETA2_BITS, failures_ref);
                check_set!("ML-DSA-65", sign, ETA4_BITS, failures_ref);
                check_set!("ML-DSA-87", sign87, ETA2_BITS, failures_ref);
                failures
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(failures.is_empty(), "left in dead stack: {failures:#?}");
    }
}

#[cfg(feature = "std")]
mod std_stack_scrub {
    use std::cell::Cell;
    use std::hint::black_box;

    // Larger than `STACK_SCRUB` (65536) plus a debug caller frame holding a
    // prepared ML-DSA-87 key (~24 KiB).
    const REGION: usize = 160 * 1024;
    const PAINT: u8 = 0xA5;
    const MARGIN: usize = 1024;
    const SCRUB_BYTES: usize = 65536;

    thread_local! {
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

    #[inline(never)]
    fn mark() {
        let at = here();
        FLOOR.with(|f| f.set(at));
    }

    #[inline(never)]
    fn call(f: &mut dyn FnMut(usize), which: usize) {
        f(which);
    }

    #[inline(never)]
    fn image(f: &mut dyn FnMut(usize), which: usize) -> (Vec<u8>, usize) {
        let mut out = vec![0u8; REGION];
        let top = here();
        FLOOR.with(|f| f.set(0));
        paint();
        call(f, which);
        let floor = FLOOR.with(Cell::get);
        assert!(floor != 0 && floor < top, "probe did not mark its frame");
        let base = top - REGION;
        for (i, o) in out.iter_mut().enumerate() {
            // SAFETY: the address lies in this thread's stack, below the current
            // frame and inside the `REGION + 4096` bytes `paint` wrote, so it is
            // mapped and readable; nothing else writes it while this runs.
            *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
        }
        (out, top - floor)
    }

    fn check(name: &str, f: &mut dyn FnMut(usize), failures: &mut Vec<String>) {
        // Warm CPU detection and self-tests.
        f(0);
        f(1);
        let (a, floor) = image(f, 0);
        let (a2, floor_a2) = image(f, 0);
        let (b, floor_b) = image(f, 1);
        let (b2, floor_b2) = image(f, 1);
        assert!(floor == floor_a2 && floor == floor_b && floor == floor_b2);
        let window = MARGIN..SCRUB_BYTES - MARGIN;
        assert!(floor + window.end <= REGION, "window runs past paint");
        let mut count = 0;
        let mut deepest = 0;
        for depth in window.clone() {
            let i = REGION - floor - depth;
            if a[i] != b[i] && a[i] == a2[i] && b[i] == b2[i] {
                count += 1;
                deepest = deepest.max(depth);
            }
        }
        if count != 0 {
            failures.push(format!(
                "{name}: {count} secret-dependent bytes in {window:?} below caller, deepest {deepest}"
            ));
        }
    }

    macro_rules! scrub_set {
        ($name:literal, $m:ident, $failures:ident) => {{
            use ic_mldsa::$m::*;
            let (mut pk0, mut sk0) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
            let (mut pk1, mut sk1) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
            assert!(keygen(&[0x11; 32], &mut pk0, &mut sk0));
            assert!(keygen(&[0x22; 32], &mut pk1, &mut sk1));
            // Share public `rho` between the two keys so only the secret half
            // (`K`, `tr`, `s1`, `s2`, `t0`) differs.
            let mut sk1_same_rho = sk1;
            sk1_same_rho[..32].copy_from_slice(&sk0[..32]);
            let sks_ctor = [sk0, sk1_same_rho];

            // Keep the constructed key alive in a pre-allocated heap slot until
            // after `image` reads the stack so neither `Box::new` nor `Drop`
            // runs allocator frames below `mark()` after `new`'s scrub.
            let mut sink: Box<Option<PreparedSigningKey>> = Box::new(None);
            check(
                concat!($name, " PreparedSigningKey::new"),
                &mut |w| {
                    *sink = None;
                    mark();
                    let k = PreparedSigningKey::new(black_box(&sks_ctor[w])).unwrap();
                    *sink = Some(k);
                },
                $failures,
            );
            drop(sink);

            let mut sink_s: Box<Option<PreparedSigningKey>> = Box::new(None);
            check(
                concat!($name, " PreparedSigningKey::new_streamed"),
                &mut |w| {
                    *sink_s = None;
                    mark();
                    let k = PreparedSigningKey::new_streamed(black_box(&sks_ctor[w])).unwrap();
                    *sink_s = Some(k);
                },
                $failures,
            );
            drop(sink_s);

            let prepared = [
                Box::new(PreparedSigningKey::new(&sk0).unwrap()),
                Box::new(PreparedSigningKey::new(&sk1).unwrap()),
            ];
            let mut sig = Box::new([0u8; SIGNATURE_LEN]);
            let mu = [0x42u8; MU_LEN];
            let rnds = [[0x01u8; 32], [0x02u8; 32]];

            check(
                concat!($name, " PreparedSigningKey::sign"),
                &mut |w| {
                    mark();
                    prepared[w]
                        .sign(b"scrub test", b"", black_box(&rnds[w]), &mut *sig)
                        .unwrap();
                    black_box(&*sig);
                },
                $failures,
            );
            check(
                concat!($name, " PreparedSigningKey::sign_mu"),
                &mut |w| {
                    mark();
                    prepared[w]
                        .sign_mu(black_box(&mu), black_box(&rnds[w]), &mut *sig)
                        .unwrap();
                    black_box(&*sig);
                },
                $failures,
            );
        }};
    }

    #[test]
    fn prepared_signing_scrubs_stack_below_caller() {
        let failures = std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(|| {
                let mut failures = Vec::new();
                let failures_ref = &mut failures;
                scrub_set!("ML-DSA-44", sign44, failures_ref);
                scrub_set!("ML-DSA-65", sign, failures_ref);
                scrub_set!("ML-DSA-87", sign87, failures_ref);
                failures
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
