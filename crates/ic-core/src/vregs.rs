//! Clearing the vector registers after a kernel that left key-derived values
//! in them.
//!
//! Hardening, not constant time: a dead register is not a timing leak, and
//! nothing in the library reads one. It is cleared so that a later
//! disclosure -- a register file saved at a context switch and dumped, a
//! speculative read -- finds zeros. docs/CONSTANT_TIME.md, "Registers and
//! stack after a kernel" and "Vector registers after the remaining kernels",
//! lists which kernels clear and where, and what is not cleared.
//!
//! [`clear`] zeroes `xmm0`..`xmm15`: with `VZEROALL` where the CPU has AVX
//! and the OS saves its state, which also zeroes the `ymm` and `zmm`
//! registers they are the low part of, and otherwise with an `XORPS` of each,
//! there being no upper halves without AVX. It does not touch `zmm16`..`zmm31`
//! or the mask registers, which only AVX-512 code writes: the AVX-512 kernels
//! that use them clear their own (`ChaCha20`'s group, the eight-state
//! Keccak). It is an `asm!` block that is neither `pure` nor `nomem`, so the
//! compiler can neither delete it nor move memory accesses across it, and it
//! declares all sixteen registers clobbered, so nothing the compiler keeps
//! survives it in them.
//!
//! What it does not reach: copies the compiler made on the stack (spills),
//! values it moves through a vector register after the clear (a result
//! being copied out, which is the caller's anyway), and registers on a
//! Windows target that the ABI makes callee-saved (`xmm6`..`xmm15`), which the
//! enclosing function's epilogue reloads with its caller's values.
//!
//! Elsewhere (aarch64, 32-bit targets, or x86-64 without SSE such as
//! `x86_64-unknown-none`) it does nothing.

/// Zero `xmm0`..`xmm15` (and with AVX their `ymm` and `zmm` extensions); see
/// the module documentation. Total: never fails, never panics.
///
/// Always inlined: on Windows `xmm6`..`xmm15` are callee-saved, so a clear
/// in a function of its own would save the caller's values on entry and
/// reload them on return, clearing nothing in those ten. Inlined, it clears
/// them in the caller's frame (and the caller's own epilogue, where it is a
/// Windows-convention function, then reloads its caller's values: either way
/// no value a kernel left survives the return).
#[inline(always)]
pub fn clear() {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
    {
        if crate::x86_state::has_avx() {
            // SAFETY: AVX is present and enabled by the OS, so VZEROALL
            // cannot fault. It writes only the registers declared clobbered.
            unsafe {
                core::arch::asm!(
                    "vzeroall",
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                    options(nostack, preserves_flags),
                );
            }
        } else {
            // SAFETY: SSE is present (`target_feature = "sse"`); XORPS of a
            // register with itself writes only that register.
            unsafe {
                core::arch::asm!(
                    "xorps xmm0, xmm0", "xorps xmm1, xmm1", "xorps xmm2, xmm2",
                    "xorps xmm3, xmm3", "xorps xmm4, xmm4", "xorps xmm5, xmm5",
                    "xorps xmm6, xmm6", "xorps xmm7, xmm7", "xorps xmm8, xmm8",
                    "xorps xmm9, xmm9", "xorps xmm10, xmm10", "xorps xmm11, xmm11",
                    "xorps xmm12, xmm12", "xorps xmm13, xmm13", "xorps xmm14, xmm14",
                    "xorps xmm15, xmm15",
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                    options(nostack, preserves_flags),
                );
            }
        }
    }
}

/// [`clear`] when dropped: held across an operation, it clears on every way
/// out of it, an early return or a panic's unwinding included.
#[must_use = "the registers are cleared when the guard drops, so an unbound guard clears at once"]
#[derive(Debug)]
pub struct Wipe(());

impl Wipe {
    /// A guard that clears the vector registers when it is dropped.
    #[inline]
    pub fn new() -> Self {
        Wipe(())
    }
}

impl Default for Wipe {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Wipe {
    #[inline]
    fn drop(&mut self) {
        clear();
    }
}

/// What `f(ctx)` leaves in `ymm0`..`ymm15`, for tests that a clear is not
/// missing; `None` without AVX.
///
/// One `asm!` block zeroes the sixteen registers with `VZEROALL`, calls `f`
/// with `ctx` under the System V convention (in which every vector register
/// is caller-saved, on Windows too), and stores the sixteen registers as it
/// finds them on return. No compiler-generated code runs between `f`'s return
/// and the stores, so a nonzero word is something `f` or what it called left
/// there. Copying `f`'s outputs may put them in a vector register; pass them
/// to [`stray_words`] as allowed. On Windows the functions `f` calls follow
/// the Windows convention and reload `xmm6`..`xmm15` before they return, so
/// there only `xmm0`..`xmm5` and the upper halves can show what they left; on
/// other x86-64 targets all sixteen can.
#[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse"))]
#[doc(hidden)]
pub fn residue_after(f: extern "sysv64" fn(*mut ()), ctx: *mut ()) -> Option<[[u64; 4]; 16]> {
    if !crate::x86_state::has_avx() {
        return None;
    }
    let mut out = [[0u64; 4]; 16];
    // SAFETY: AVX is present and enabled. The block calls `f`, a safe
    // function of the System V convention, with its one argument in rdi;
    // `clobber_abi("sysv64")` declares everything that convention lets `f`
    // change, and on entry to the block the stack is aligned for a call. The
    // stores write the 512 bytes of `out`, a live local, through r12, which
    // the convention makes callee-saved, so the call leaves it intact.
    unsafe {
        core::arch::asm!(
            "vzeroall",
            "call {f}",
            "vmovdqu ymmword ptr [r12], ymm0",
            "vmovdqu ymmword ptr [r12 + 32], ymm1",
            "vmovdqu ymmword ptr [r12 + 64], ymm2",
            "vmovdqu ymmword ptr [r12 + 96], ymm3",
            "vmovdqu ymmword ptr [r12 + 128], ymm4",
            "vmovdqu ymmword ptr [r12 + 160], ymm5",
            "vmovdqu ymmword ptr [r12 + 192], ymm6",
            "vmovdqu ymmword ptr [r12 + 224], ymm7",
            "vmovdqu ymmword ptr [r12 + 256], ymm8",
            "vmovdqu ymmword ptr [r12 + 288], ymm9",
            "vmovdqu ymmword ptr [r12 + 320], ymm10",
            "vmovdqu ymmword ptr [r12 + 352], ymm11",
            "vmovdqu ymmword ptr [r12 + 384], ymm12",
            "vmovdqu ymmword ptr [r12 + 416], ymm13",
            "vmovdqu ymmword ptr [r12 + 448], ymm14",
            "vmovdqu ymmword ptr [r12 + 480], ymm15",
            "vzeroupper",
            f = in(reg) f,
            in("r12") out.as_mut_ptr(),
            in("rdi") ctx,
            clobber_abi("sysv64"),
        );
    }
    Some(out)
}

/// The nonzero 64-bit words of `regs` that are not eight bytes found, at any
/// offset, in one of `allowed` (the public outputs the probed function
/// copied), and not an address on this thread's stack (within 16 MiB of a
/// local here: the compiler moves a slice's pointer through a vector
/// register as readily as data, and a stack address is not a secret):
/// `(register, word index, word)`.
#[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse"))]
#[doc(hidden)]
pub fn stray_words(regs: &[[u64; 4]; 16], allowed: &[&[u8]]) -> std::vec::Vec<(usize, usize, u64)> {
    let marker = 0u8;
    let stack = core::ptr::addr_of!(marker) as u64;
    let mut stray = std::vec::Vec::new();
    for (r, words) in regs.iter().enumerate() {
        for (i, &w) in words.iter().enumerate() {
            if w == 0 || w.abs_diff(stack) < 1 << 24 {
                continue;
            }
            let b = w.to_le_bytes();
            if !allowed.iter().any(|a| a.windows(8).any(|x| x == b)) {
                stray.push((r, i, w));
            }
        }
    }
    stray
}

#[cfg(all(test, feature = "std", target_arch = "x86_64", target_feature = "sse"))]
mod tests {
    use super::*;

    /// Puts a recognisable pattern in every vector register and returns,
    /// clearing or not as `ctx` says.
    extern "sysv64" fn dirty(ctx: *mut ()) {
        let wipe = !ctx.is_null();
        let w = 0x5a5a_5a5a_5a5a_5a5au64;
        // SAFETY: SSE2 is present; each MOVQ writes one register, all of
        // which are declared clobbered.
        unsafe {
            core::arch::asm!(
                "movq xmm0, {w}", "movq xmm1, {w}", "movq xmm2, {w}", "movq xmm3, {w}",
                "movq xmm4, {w}", "movq xmm5, {w}", "movq xmm6, {w}", "movq xmm7, {w}",
                "movq xmm8, {w}", "movq xmm9, {w}", "movq xmm10, {w}", "movq xmm11, {w}",
                "movq xmm12, {w}", "movq xmm13, {w}", "movq xmm14, {w}", "movq xmm15, {w}",
                w = in(reg) w,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        // And the upper halves, which a legacy-SSE clear would leave.
        // SAFETY: `residue_after` runs this only where AVX is present;
        // VINSERTF128 writes only the register named, declared clobbered.
        unsafe {
            core::arch::asm!(
                "vinsertf128 ymm0, ymm0, xmm0, 1", "vinsertf128 ymm1, ymm1, xmm1, 1",
                "vinsertf128 ymm2, ymm2, xmm2, 1", "vinsertf128 ymm3, ymm3, xmm3, 1",
                "vinsertf128 ymm4, ymm4, xmm4, 1", "vinsertf128 ymm5, ymm5, xmm5, 1",
                "vinsertf128 ymm6, ymm6, xmm6, 1", "vinsertf128 ymm7, ymm7, xmm7, 1",
                "vinsertf128 ymm8, ymm8, xmm8, 1", "vinsertf128 ymm9, ymm9, xmm9, 1",
                "vinsertf128 ymm10, ymm10, xmm10, 1", "vinsertf128 ymm11, ymm11, xmm11, 1",
                "vinsertf128 ymm12, ymm12, xmm12, 1", "vinsertf128 ymm13, ymm13, xmm13, 1",
                "vinsertf128 ymm14, ymm14, xmm14, 1", "vinsertf128 ymm15, ymm15, xmm15, 1",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nomem, nostack, preserves_flags),
            );
        }
        if wipe {
            clear();
        }
    }

    /// The probe sees what a function leaves, and sees `clear` remove it:
    /// without the clear every register holds the pattern, in both halves.
    #[test]
    fn the_probe_sees_residue_and_clear_removes_it() {
        let Some(dirty_regs) = residue_after(dirty, core::ptr::null_mut()) else {
            return;
        };
        assert!(dirty_regs.iter().all(|r| r[0] == 0x5a5a_5a5a_5a5a_5a5a));
        assert!(dirty_regs.iter().all(|r| r[2] == 0x5a5a_5a5a_5a5a_5a5a));
        let mut flag = 1u8;
        let clean = residue_after(dirty, (&mut flag as *mut u8).cast()).unwrap();
        assert_eq!(clean, [[0u64; 4]; 16]);
    }
}
