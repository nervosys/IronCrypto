//! Intel's mitigation of MXCSR Configuration Dependent Timing (MCDT), held
//! for a scope.
//!
//! On some Intel processors a short list of vector instructions -- the
//! integer multiplies `PMULUDQ`, `PMULDQ`, `PMULLW`, `PMULHW`, `PMULHUW`,
//! `PMULHRSW`, `PMULLD`, `PMADDWD`, `PMADDUBSW`, their VEX and EVEX forms,
//! `VPMULLQ`, `VPMADD52LUQ`, `VPMADD52HUQ`, `VPLZCNTD` and `VPLZCNTQ` -- can
//! take up to one cycle longer to retire for specific data values, unless
//! MXCSR holds `0x1FBF`. Those instructions are otherwise on Intel's list of
//! data-operand-independent timing instructions, which is what the
//! constant-time code here relies on. Intel's mitigation is to save MXCSR,
//! load `0x1FBF`, run `LFENCE`, run the code, run `LFENCE` and load the saved
//! value back. A processor that enumerates `MCDT_NO`
//! (`CPUID.(EAX=7,ECX=2):EDX[5]`) does not exhibit the behaviour.
//!
//! Source: Intel, "MXCSR Configuration Dependent Timing",
//! <https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/mxcsr-configuration-dependent-timing.html>,
//! read 2026-12-03. The page lists affected processors from Skylake to
//! Rocket Lake, including Ice Lake, Tiger Lake and Rocket Lake, which have
//! AVX-512 IFMA; it does not say why `0x1FBF` works, only that it does.
//!
//! `0x1FBF` is Rust's default MXCSR, `0x1F80` (every exception masked,
//! round to nearest, no flush-to-zero, no denormals-are-zero), with the six
//! sticky exception status flags set. None of the code that runs inside a
//! guard uses floating point, and with the control bits unchanged no
//! floating-point result would differ if any did.
//!
//! [`Guard::enter`] runs Intel's prologue unless the CPU enumerates
//! `MCDT_NO` or MXCSR already holds `0x1FBF` (a guard inside another, or a
//! caller that set it); its drop runs the epilogue, restoring exactly the
//! value it saved, status flags included. The drop runs on every way out of
//! the scope, an early return or a panic's unwinding included. The guard is
//! applied on every x86-64 CPU that does not enumerate `MCDT_NO`, AMD's
//! included: Intel's page says which of its processors are affected, and
//! nothing here decides on a vendor string.
//!
//! What this does not do: make code constant time, or prove anything. It
//! removes one documented source of data-dependent timing in the listed
//! instructions on the listed processors, on Intel's word. Branches and
//! addresses that depend on secrets are as visible as before. Where the
//! compiled code uses the listed instructions is recorded in
//! docs/CONSTANT_TIME.md, "MXCSR configuration dependent timing".
//!
//! Elsewhere (aarch64, 32-bit targets, or x86-64 without SSE such as
//! `x86_64-unknown-none`) the guard does nothing.

/// The MXCSR value under which Intel guarantees the listed instructions'
/// timing: the default control bits with every exception status flag set.
pub const MITIGATED: u32 = 0x1FBF;

/// Intel's MCDT mitigation, held for as long as the guard lives; see the
/// module documentation.
#[must_use = "MXCSR is restored when the guard drops, so an unbound guard restores it at once"]
#[derive(Debug)]
pub struct Guard {
    /// The MXCSR value to restore, if this guard changed it.
    #[cfg_attr(
        not(all(target_arch = "x86_64", target_feature = "sse")),
        allow(dead_code)
    )]
    saved: Option<u32>,
}

impl Guard {
    /// Load MXCSR with [`MITIGATED`], unless the CPU enumerates `MCDT_NO`
    /// or MXCSR already holds it. Total: never fails, never panics.
    #[inline]
    pub fn enter() -> Self {
        #[cfg(all(debug_assertions, feature = "std"))]
        TAKEN.with(|t| t.set(t.get() + 1));
        #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
        if !crate::x86_state::mcdt_no() {
            let saved = x86::get();
            if saved != MITIGATED {
                x86::enter();
                return Guard { saved: Some(saved) };
            }
        }
        Guard { saved: None }
    }

    /// MXCSR on this thread now, where there is one.
    #[inline]
    #[must_use]
    pub fn mxcsr() -> Option<u32> {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
        {
            Some(x86::get())
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse")))]
        {
            None
        }
    }

    /// Whether this CPU needs the mitigation: x86-64 with SSE, and
    /// `MCDT_NO` not enumerated.
    #[inline]
    #[must_use]
    pub fn wanted() -> bool {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
        {
            !crate::x86_state::mcdt_no()
        }
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse")))]
        {
            false
        }
    }
}

#[cfg(all(debug_assertions, feature = "std"))]
std::thread_local! {
    // Already `const`. On a target without native thread-locals (Android),
    // std expands this into its OS-key form, and clippy 1.100's
    // missing_const_for_thread_local fires on that expansion anyway.
    #[allow(clippy::missing_const_for_thread_local)]
    static TAKEN: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// How many guards this thread has entered, in a build with debug assertions
/// and `std`; 0 otherwise. For the tests of the operations that take one, so
/// that a guard deleted from an operation fails a test: MXCSR inside an
/// operation cannot be observed from outside it.
#[doc(hidden)]
#[must_use]
pub fn taken() -> usize {
    #[cfg(all(debug_assertions, feature = "std"))]
    {
        TAKEN.with(|t| t.get())
    }
    #[cfg(not(all(debug_assertions, feature = "std")))]
    {
        0
    }
}

impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
        if let Some(saved) = self.saved {
            x86::leave(saved);
        }
    }
}

/// Intel's prologue and epilogue. None of the blocks is `nomem`, `readonly`
/// or `pure`, so each is a compiler barrier for memory: loads of secret
/// inputs cannot be moved above the prologue, nor stores of results below the
/// epilogue, and the compiler can delete none of them.
#[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
mod x86 {
    use core::arch::asm;

    /// `STMXCSR`.
    #[inline]
    pub(super) fn get() -> u32 {
        let mut v = 0u32;
        // SAFETY: STMXCSR writes the four bytes of `v`, a live local, and
        // nothing else; SSE is present (`target_feature = "sse"`).
        unsafe {
            asm!(
                "stmxcsr dword ptr [{p}]",
                p = in(reg) &mut v,
                options(nostack, preserves_flags),
            );
        }
        v
    }

    /// `LDMXCSR` of [`super::MITIGATED`], then `LFENCE`.
    #[inline]
    pub(super) fn enter() {
        let v = super::MITIGATED;
        // SAFETY: LDMXCSR reads the four bytes of `v`; 0x1FBF sets no
        // reserved bit, so it cannot fault. LFENCE has no operands.
        unsafe {
            asm!(
                "ldmxcsr dword ptr [{p}]",
                "lfence",
                p = in(reg) &v,
                options(nostack, preserves_flags),
            );
        }
    }

    /// `LFENCE`, then `LDMXCSR` of `saved`.
    #[inline]
    pub(super) fn leave(saved: u32) {
        // SAFETY: as in `enter`; `saved` came from STMXCSR, so it sets no
        // reserved bit.
        unsafe {
            asm!(
                "lfence",
                "ldmxcsr dword ptr [{p}]",
                p = in(reg) &saved,
                options(nostack, preserves_flags),
            );
        }
    }

    /// `LDMXCSR` of any value STMXCSR produced; for the tests.
    #[cfg(all(test, feature = "std"))]
    pub(super) fn set(v: u32) {
        // SAFETY: as in `leave`.
        unsafe {
            asm!(
                "ldmxcsr dword ptr [{p}]",
                p = in(reg) &v,
                options(nostack, preserves_flags),
            );
        }
    }
}

#[cfg(all(test, feature = "std", target_arch = "x86_64", target_feature = "sse"))]
mod tests {
    use super::*;

    /// Inside a guard MXCSR is `0x1FBF` where the mitigation is wanted; a
    /// nested guard changes nothing; after the outer drop it is exactly what
    /// it was, status flags included.
    #[test]
    fn the_guard_sets_and_restores_mxcsr() {
        let before = Guard::mxcsr().unwrap();
        // Rust's default control bits.
        assert_eq!(before & 0xFFC0, 0x1F80);
        {
            let _outer = Guard::enter();
            let inside = Guard::mxcsr().unwrap();
            if Guard::wanted() {
                assert_eq!(inside, MITIGATED);
            } else {
                assert_eq!(inside, before);
            }
            {
                let _inner = Guard::enter();
                assert_eq!(Guard::mxcsr().unwrap(), inside);
            }
            assert_eq!(Guard::mxcsr().unwrap(), inside);
        }
        assert_eq!(Guard::mxcsr().unwrap(), before);
    }

    /// Control bits that are not the default (flush-to-zero here) and a
    /// status flag are restored exactly.
    #[test]
    fn other_control_bits_come_back() {
        let before = Guard::mxcsr().unwrap();
        let other = (before | 0x8000 | 0x0001) & !0x0004;
        x86::set(other);
        {
            let _g = Guard::enter();
            if Guard::wanted() {
                assert_eq!(Guard::mxcsr().unwrap(), MITIGATED);
            }
        }
        let after = Guard::mxcsr().unwrap();
        x86::set(before);
        assert_eq!(after, other);
    }

    /// A panic inside the guard's scope restores MXCSR as it unwinds.
    #[test]
    fn a_panic_restores_mxcsr() {
        let before = Guard::mxcsr().unwrap();
        let r = std::panic::catch_unwind(|| {
            let _g = Guard::enter();
            if Guard::wanted() {
                assert_eq!(Guard::mxcsr().unwrap(), MITIGATED);
            }
            panic!("inside the guard");
        });
        assert!(r.is_err());
        assert_eq!(Guard::mxcsr().unwrap(), before);
    }

    /// What one guard costs, entered and dropped, and what one `vregs::clear`
    /// costs, against an empty loop; printed, not asserted. Run with
    /// `cargo test -p ic-core --release --lib -- --ignored --nocapture cost`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn cost_of_a_guard_and_a_clear() {
        use std::time::Instant;
        const N: u32 = 2_000_000;
        let time = |f: &dyn Fn()| {
            let mut best = f64::MAX;
            for _ in 0..7 {
                let t = Instant::now();
                for _ in 0..N {
                    f();
                }
                best = best.min(t.elapsed().as_secs_f64() * 1e9 / f64::from(N));
            }
            best
        };
        let empty = time(&|| core::hint::black_box(()));
        let guard = time(&|| {
            let g = Guard::enter();
            core::hint::black_box(&g);
        });
        let nested = {
            let _outer = Guard::enter();
            time(&|| {
                let g = Guard::enter();
                core::hint::black_box(&g);
            })
        };
        let clear = time(&crate::vregs::clear);
        std::println!(
            "MCDT guard enter+drop {:.1} ns, nested {:.1} ns, vregs::clear {:.1} ns              (empty loop {empty:.1} ns; wanted: {}; AVX-512F registers cleared too: {})",
            guard - empty,
            nested - empty,
            clear - empty,
            Guard::wanted(),
            crate::x86_state::has_avx512f()
        );
    }

    /// An early return restores it too.
    #[test]
    fn an_early_return_restores_mxcsr() {
        fn early(stop: bool) -> Option<u32> {
            let _g = Guard::enter();
            if stop {
                return None;
            }
            Guard::mxcsr()
        }
        let before = Guard::mxcsr().unwrap();
        assert_eq!(early(true), None);
        assert_eq!(Guard::mxcsr().unwrap(), before);
        let inside = early(false).unwrap();
        assert_eq!(Guard::mxcsr().unwrap(), before);
        if Guard::wanted() {
            assert_eq!(inside, MITIGATED);
        }
    }
}
