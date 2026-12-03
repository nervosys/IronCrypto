//! The x86-64 CPUID questions that [`crate::mcdt`] and [`crate::vregs`] ask,
//! asked once and cached, with or without `std`.
//!
//! Compiled where SSE exists (`target_feature = "sse"`): `x86_64-unknown-none`
//! has no SSE registers, so neither MXCSR nor a vector register can be touched
//! there and both callers do nothing.

use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};

/// `cpuid` with `eax = leaf`, `ecx = sub`: `(eax, ebx, ecx, edx)`.
fn cpuid(leaf: u32, sub: u32) -> (u32, u32, u32, u32) {
    let (a, b, c, d): (u32, u64, u32, u32);
    // SAFETY: CPUID exists on every x86-64 CPU and has no effect beyond its
    // four output registers. LLVM reserves rbx, so it is saved in another
    // register around the instruction and swapped back.
    unsafe {
        asm!(
            "mov {b}, rbx",
            "cpuid",
            "xchg {b}, rbx",
            b = out(reg) b,
            inout("eax") leaf => a,
            inout("ecx") sub => c,
            out("edx") d,
            options(nostack, preserves_flags, nomem),
        );
    }
    (a, b as u32, c, d)
}

/// Bit 0: asked. Bit 1: the CPU has AVX and the OS saves its state. Bit 2: the
/// CPU enumerates `MCDT_NO`. Bit 3: AVX-512F, with the OS saving the mask
/// registers and all 32 `zmm` registers. Bit 4: AVX-512BW as well (64-bit
/// mask registers).
static CACHED: AtomicU8 = AtomicU8::new(0);
const ASKED: u8 = 1;
const AVX: u8 = 2;
const MCDT_NO: u8 = 4;
const AVX512F: u8 = 8;
const AVX512BW: u8 = 16;

fn flags() -> u8 {
    let f = CACHED.load(Ordering::Relaxed);
    if f & ASKED != 0 {
        return f;
    }
    let f = ASKED | detect();
    CACHED.store(f, Ordering::Relaxed);
    f
}

fn detect() -> u8 {
    let mut f = 0;
    let mut xcr0 = 0u32;
    let (max, _, _, _) = cpuid(0, 0);
    if max >= 1 {
        let (_, _, ecx1, _) = cpuid(1, 0);
        // OSXSAVE (27) and AVX (28), then XCR0's SSE (1) and AVX (2) state.
        if ecx1 & (1 << 27) != 0 && ecx1 & (1 << 28) != 0 {
            let (lo, _hi): (u32, u32);
            // SAFETY: XGETBV with ecx = 0 is available when OSXSAVE is set,
            // which was checked above; it reads XCR0 and nothing else.
            unsafe {
                asm!(
                    "xgetbv",
                    in("ecx") 0u32,
                    out("eax") lo,
                    out("edx") _hi,
                    options(nostack, preserves_flags, nomem),
                );
            }
            xcr0 = lo;
            if lo & 0b110 == 0b110 {
                f |= AVX;
            }
        }
    }
    if max >= 7 {
        // CPUID.(EAX=7,ECX=0):EAX is the highest subleaf of leaf 7;
        // MCDT_NO is CPUID.(EAX=7,ECX=2):EDX[5] (Intel, "MXCSR Configuration
        // Dependent Timing").
        let (subleaves, ebx7, _, _) = cpuid(7, 0);
        // AVX-512F is CPUID.(EAX=7,ECX=0):EBX[16], AVX-512BW EBX[30]; the OS
        // must save SSE, AVX, the mask registers, the upper halves of
        // `zmm0`..`zmm15` and `zmm16`..`zmm31`: XCR0 bits 1, 2, 5, 6, 7.
        if f & AVX != 0 && xcr0 & 0xE6 == 0xE6 && ebx7 & (1 << 16) != 0 {
            f |= AVX512F;
            if ebx7 & (1 << 30) != 0 {
                f |= AVX512BW;
            }
        }
        if subleaves >= 2 {
            let (_, _, _, edx) = cpuid(7, 2);
            if edx & (1 << 5) != 0 {
                f |= MCDT_NO;
            }
        }
    }
    f
}

/// Whether the CPU has AVX and the OS saves the AVX register state, so that
/// `vzeroall` will not fault.
#[inline]
pub(crate) fn has_avx() -> bool {
    flags() & AVX != 0
}

/// Whether the CPU has AVX-512F and the OS saves `zmm16`..`zmm31` and the
/// mask registers, so that instructions naming them will not fault.
#[inline]
pub(crate) fn has_avx512f() -> bool {
    flags() & AVX512F != 0
}

/// [`has_avx512f`] and AVX-512BW, whose mask registers are 64 bits wide.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[inline]
pub(crate) fn has_avx512bw() -> bool {
    flags() & AVX512BW != 0
}

/// Whether the CPU says it does not exhibit MXCSR configuration dependent
/// timing (`MCDT_NO`).
#[inline]
pub(crate) fn mcdt_no() -> bool {
    flags() & MCDT_NO != 0
}
