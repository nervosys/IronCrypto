//! The `_streamed` entry points allocate nothing, in a build with `std`.
//!
//! A caller that promises no heap allocation during a protocol run (a TLS
//! engine with fixed capacity, say) checks it with a counting global
//! allocator, and so does this file. Each entry point is called once, on
//! inputs prepared beforehand, with this thread's allocations counted, and
//! the count must be zero. Nothing is warmed up first, so an allocation made
//! only on a first call is counted too.
//!
//! The count is per thread, because the test harness runs tests on several
//! threads at once and their setup allocates. The counter is checked against
//! the default entry points as well, which with `std` hold `A` on the heap
//! and must be seen to allocate; without that check a counter that counted
//! nothing would pass every assertion here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

std::thread_local! {
    // `const` and `Copy`: no lazy initialisation and no destructor, so
    // touching these from inside the allocator cannot itself allocate.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
}

fn note() {
    let _ = ARMED.try_with(|armed| {
        if armed.get() {
            let _ = COUNT.try_with(|c| c.set(c.get() + 1));
        }
    });
}

// SAFETY: every call is forwarded to `System` unchanged; the bookkeeping
// touches only two thread-local cells.
unsafe impl GlobalAlloc for Counting {
    /// # Safety
    ///
    /// As `GlobalAlloc::alloc` requires: `layout` has non-zero size. The
    /// call is forwarded to `System` unchanged.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::alloc_zeroed` requires: `layout` has non-zero size.
    /// The call is forwarded to `System` unchanged.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::realloc` requires: `ptr` came from this allocator
    /// with `layout`, and `new_size` is non-zero and does not overflow when
    /// rounded to `layout`'s alignment. The call is forwarded to `System`
    /// unchanged.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note();
        // SAFETY: as the caller guarantees for `GlobalAlloc::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    /// # Safety
    ///
    /// As `GlobalAlloc::dealloc` requires: `ptr` came from this allocator
    /// with `layout`. The call is forwarded to `System` unchanged.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as the caller guarantees for `GlobalAlloc::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// `f`'s result, and how many allocations this thread made while it ran.
fn allocations<R>(f: impl FnOnce() -> R) -> (R, usize) {
    COUNT.with(|c| c.set(0));
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    (out, COUNT.with(|c| c.get()))
}

macro_rules! suite {
    ($m:ident) => {
        mod $m {
            use super::allocations;
            use ic_mldsa::$m::*;

            const XI: [u8; 32] = [0x42; 32];
            const RND: [u8; 32] = [0x17; 32];
            const MSG: &[u8] = b"a handshake transcript hash, or anything else";
            const CTX: &[u8] = b"ctx";

            /// Every allocation-free entry point, each called once with its
            /// count asserted zero. The buffers are on the stack or made
            /// before counting starts.
            #[test]
            fn the_streamed_entry_points_allocate_nothing() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                let (ok, n) = allocations(|| keygen_streamed(&XI, &mut pk, &mut sk));
                assert!(ok);
                assert_eq!(n, 0, "keygen_streamed");

                let mut sig = [0u8; SIGNATURE_LEN];
                let (ok, n) = allocations(|| sign_streamed(&sk, MSG, CTX, &RND, &mut sig));
                assert!(ok);
                assert_eq!(n, 0, "sign_streamed");

                let (ok, n) = allocations(|| verify_streamed(&pk, MSG, CTX, &sig));
                assert!(ok);
                assert_eq!(n, 0, "verify_streamed");

                let mut bad = sig;
                bad[SIGNATURE_LEN / 2] ^= 1;
                let (ok, n) = allocations(|| verify_streamed(&pk, MSG, CTX, &bad));
                assert!(!ok);
                assert_eq!(n, 0, "verify_streamed, refusing");

                let mut det = [0u8; SIGNATURE_LEN];
                let (ok, n) = allocations(|| sign_deterministic_streamed(&sk, MSG, CTX, &mut det));
                assert!(ok);
                assert_eq!(n, 0, "sign_deterministic_streamed");
                assert!(verify(&pk, MSG, CTX, &det));

                for ph in [PreHash::Sha256, PreHash::Sha384, PreHash::Sha512] {
                    let mut hp = [0u8; SIGNATURE_LEN];
                    let (ok, n) =
                        allocations(|| sign_prehash_streamed(&sk, MSG, CTX, ph, &RND, &mut hp));
                    assert!(ok);
                    assert_eq!(n, 0, "sign_prehash_streamed, {ph:?}");
                    let (ok, n) = allocations(|| verify_prehash_streamed(&pk, MSG, CTX, ph, &hp));
                    assert!(ok);
                    assert_eq!(n, 0, "verify_prehash_streamed, {ph:?}");
                }

                let mut m = [0u8; MU_LEN];
                let (ok, n) = allocations(|| mu(&pk, MSG, CTX, &mut m));
                assert!(ok);
                assert_eq!(n, 0, "mu");
                let mut ms = [0u8; SIGNATURE_LEN];
                let (ok, n) = allocations(|| sign_mu_streamed(&sk, &m, &RND, &mut ms));
                assert!(ok);
                assert_eq!(n, 0, "sign_mu_streamed");
                assert_eq!(ms, sig, "sign_mu over mu is sign");
                let (ok, n) = allocations(|| verify_mu_streamed(&pk, &m, &ms));
                assert!(ok);
                assert_eq!(n, 0, "verify_mu_streamed");

                // PreparedVerifyingKey: `new_streamed` allocates nothing at
                // construction or verification; `new` allocates once at
                // construction (with `std`) and nothing during verification.
                let (pvk_streamed, n) =
                    allocations(|| PreparedVerifyingKey::new_streamed(&pk).unwrap());
                assert_eq!(n, 0, "PreparedVerifyingKey::new_streamed");
                let pvk_held = PreparedVerifyingKey::new(&pk).unwrap();
                for (label, pvk) in [("held", &pvk_held), ("streamed", &pvk_streamed)] {
                    let (ok, n) = allocations(|| pvk.verify(MSG, CTX, &sig));
                    assert!(ok);
                    assert_eq!(n, 0, "PreparedVerifyingKey({label})::verify");

                    let (ok, n) = allocations(|| pvk.verify(MSG, CTX, &bad));
                    assert!(!ok);
                    assert_eq!(n, 0, "PreparedVerifyingKey({label})::verify, refusing");

                    let mut pm = [0u8; MU_LEN];
                    let (ok, n) = allocations(|| pvk.mu(MSG, CTX, &mut pm));
                    assert!(ok);
                    assert_eq!(pm, m);
                    assert_eq!(n, 0, "PreparedVerifyingKey({label})::mu");

                    let (ok, n) = allocations(|| pvk.verify_mu(&m, &ms));
                    assert!(ok);
                    assert_eq!(n, 0, "PreparedVerifyingKey({label})::verify_mu");

                    for ph in [PreHash::Sha256, PreHash::Sha384, PreHash::Sha512] {
                        let mut hp = [0u8; SIGNATURE_LEN];
                        assert!(sign_prehash_streamed(&sk, MSG, CTX, ph, &RND, &mut hp));
                        let (ok, n) = allocations(|| pvk.verify_prehash(MSG, CTX, ph, &hp));
                        assert!(ok);
                        assert_eq!(
                            n, 0,
                            "PreparedVerifyingKey({label})::verify_prehash, {ph:?}"
                        );
                    }
                }

                // PreparedSigningKey: `new_streamed` allocates nothing at
                // construction or signing; `new` allocates once at
                // construction (with `std`) and nothing during signing.
                let (psk_streamed, n) =
                    allocations(|| PreparedSigningKey::new_streamed(&sk).unwrap());
                assert_eq!(n, 0, "PreparedSigningKey::new_streamed");
                let psk_held = PreparedSigningKey::new(&sk).unwrap();
                for (label, psk) in [("held", &psk_held), ("streamed", &psk_streamed)] {
                    let mut out = [0u8; SIGNATURE_LEN];
                    let (res, n) = allocations(|| psk.sign(MSG, CTX, &RND, &mut out));
                    assert!(res.is_ok());
                    assert_eq!(out, sig);
                    assert_eq!(n, 0, "PreparedSigningKey({label})::sign");

                    let (res, n) = allocations(|| psk.sign_deterministic(MSG, CTX, &mut out));
                    assert!(res.is_ok());
                    assert_eq!(out, det);
                    assert_eq!(n, 0, "PreparedSigningKey({label})::sign_deterministic");

                    let (res, n) = allocations(|| psk.sign_mu(&m, &RND, &mut out));
                    assert!(res.is_ok());
                    assert_eq!(out, ms);
                    assert_eq!(n, 0, "PreparedSigningKey({label})::sign_mu");

                    for ph in [PreHash::Sha256, PreHash::Sha384, PreHash::Sha512] {
                        let mut want = [0u8; SIGNATURE_LEN];
                        assert!(sign_prehash_streamed(&sk, MSG, CTX, ph, &RND, &mut want));
                        let (res, n) =
                            allocations(|| psk.sign_prehash(MSG, CTX, ph, &RND, &mut out));
                        assert!(res.is_ok());
                        assert_eq!(out, want);
                        assert_eq!(n, 0, "PreparedSigningKey({label})::sign_prehash, {ph:?}");
                    }

                    // Refusals also allocate nothing.
                    let (res, n) = allocations(|| psk.sign(MSG, &[0u8; 256], &RND, &mut out));
                    assert!(res.is_err());
                    assert_eq!(n, 0, "PreparedSigningKey({label})::sign overlong ctx");
                    let (res, n) = allocations(|| psk.sign_mu(&m, &RND, &mut out[..10]));
                    assert!(res.is_err());
                    assert_eq!(n, 0, "PreparedSigningKey({label})::sign_mu short sig");
                }
            }

            /// The counter sees allocations: with `std`, the default entry
            /// points hold `A` on the heap. Without this, a counter that
            /// counted nothing would pass the test above.
            #[cfg(feature = "std")]
            #[test]
            fn the_counter_sees_the_default_path_allocate() {
                let (mut pk, mut sk) = ([0u8; PUBLIC_KEY_LEN], [0u8; SECRET_KEY_LEN]);
                let (ok, n) = allocations(|| keygen(&XI, &mut pk, &mut sk));
                assert!(ok);
                assert!(n > 0, "keygen");
                let mut sig = [0u8; SIGNATURE_LEN];
                let (ok, n) = allocations(|| sign(&sk, MSG, CTX, &RND, &mut sig));
                assert!(ok);
                assert!(n > 0, "sign");
                let (ok, n) = allocations(|| verify(&pk, MSG, CTX, &sig));
                assert!(ok);
                assert!(n > 0, "verify");
                let (psk, n) = allocations(|| PreparedSigningKey::new(&sk));
                assert!(psk.is_ok());
                assert!(n > 0, "PreparedSigningKey::new");
            }
        }
    };
}

suite!(sign44);
suite!(sign);
suite!(sign87);
