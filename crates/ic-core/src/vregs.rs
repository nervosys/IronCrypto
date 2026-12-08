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
//! there being no upper halves without AVX. Where the CPU has AVX-512F (and
//! the OS saves its state) it also zeroes `zmm16`..`zmm31`, with a `VPXORD`
//! of each, and the mask registers `k1`..`k7`, with a `KXORW` of each (a VEX
//! mask instruction zeroes the register's upper bits, so this clears all 64
//! with AVX-512BW too): `VZEROALL` does not reach them, and an `asm!` operand
//! of a vector register class, or compiled code in a build for an AVX-512 CPU
//! (`-C target-cpu=x86-64-v4`), can be given any of the 32. The asm blocks are
//! neither `pure` nor `nomem`, so the compiler can neither delete them nor
//! move memory accesses across them, and they declare the registers they
//! zero clobbered, so nothing the compiler keeps survives them there. `k0` is
//! not cleared: Rust does not accept it as an `asm!` operand, so it cannot be
//! declared, and in an AVX-512 build the compiler may hold a value in it.
//!
//! The exception is the AVX-512 registers in a build without AVX-512F
//! enabled. This workspace's minimum Rust (1.87) can name neither the
//! registers as operands (`out("xmm16")`, `out("k1")`) nor the feature on a
//! function (`#[target_feature(enable = "avx512f")]`, stable from 1.89), so
//! there they are written undeclared. That is sound only inside a function
//! compiled without AVX-512F, where the register allocator has no value in
//! them to lose. It is not sound in code inlined into a caller that has the
//! feature: LLVM inlines a callee into a caller whose target features are a
//! superset of its own, and a downstream crate on a newer Rust can write such
//! a caller and call [`clear`] or drop a [`Wipe`] in it, or call any
//! `#[inline]` or generic function of this library that holds one. There
//! the undeclared writes could destroy a value the caller keeps in `zmm16`
//! or `k1`: undefined behaviour, which could miscompile the caller. So that
//! block is its own function, `clear_avx512_undeclared`, which is never
//! inlined, and [`clear`] calls it. Every caller, whatever its features,
//! treats a call as destroying `zmm16`..`zmm31` and `k0`..`k7`: both x86-64
//! calling conventions make them caller-saved (System V psABI, figure 3.4
//! "Register Usage": `%xmm16`-`%xmm31` and `%k0`-`%k7` "temporary
//! registers", not preserved across calls; Microsoft's "x64 calling
//! convention", "Caller/callee saved registers": registers 16-31 volatile;
//! it names no mask register, and LLVM's callee-saved list for it,
//! `CSR_Win64` in `X86CallingConv.td`, holds none, as `CSR_64` holds none for
//! System V). That rests on one more assumption: no interprocedural register
//! allocation, which would let a caller keep values across a call in
//! registers the callee's compiled code does not visibly write, and cannot
//! see writes inside an `asm!` string. LLVM's `-enable-ipra` is off by
//! default on x86 and rustc does not turn it on (checked with rustc 1.100.0:
//! a caller compiled with no flag and with `-C llvm-args=-enable-ipra=false`
//! is identical, and with `=true` keeps values in caller-saved registers
//! across a call; docs/CONSTANT_TIME.md, "AVX-512 writes the compiler was not
//! told about"). Where the build enables AVX-512F the registers are declared
//! and the clear is inlined like the rest.
//!
//! What it does not reach: copies the compiler made on the stack (spills),
//! values it moves through a vector register after the clear (a result
//! being copied out, which is the caller's anyway), and registers on a
//! Windows target that the ABI makes callee-saved (`xmm6`..`xmm15`), which the
//! enclosing function's epilogue reloads with its caller's values.
//!
//! Elsewhere (aarch64, 32-bit targets, or x86-64 without SSE such as
//! `x86_64-unknown-none`) it does nothing.

/// Zero `xmm0`..`xmm15` (and with AVX their `ymm` and `zmm` extensions), and
/// with AVX-512F `zmm16`..`zmm31` and `k1`..`k7`; see the module
/// documentation. Total: never fails, never panics.
///
/// Always inlined: on Windows `xmm6`..`xmm15` are callee-saved, so a clear
/// in a function of its own would save the caller's values on entry and
/// reload them on return, clearing nothing in those ten. Inlined, it clears
/// them in the caller's frame (and the caller's own epilogue, where it is a
/// Windows-convention function, then reloads its caller's values: either way
/// no value a kernel left survives the return). The AVX-512 part is the
/// exception where the build lacks AVX-512F: it is a call, to a function
/// never inlined (module documentation). Those registers are caller-saved in
/// both conventions, so clearing them in a frame of their own clears them.
#[inline(always)]
pub fn clear() {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
    {
        if crate::x86_state::has_avx512f() {
            #[cfg(target_feature = "avx512f")]
            clear_avx512();
            #[cfg(not(target_feature = "avx512f"))]
            clear_avx512_undeclared();
        }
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

/// `zmm16`..`zmm31` and `k1`..`k7`, where the build enables AVX-512F and so
/// can declare them; only where [`crate::x86_state::has_avx512f`].
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse",
    target_feature = "avx512f"
))]
#[inline(always)]
fn clear_avx512() {
    // SAFETY: the caller checked AVX-512F and that the OS saves the state of
    // these registers, so the instructions cannot fault. Each writes only the
    // register it names, and every one is declared clobbered, so this may be
    // inlined anywhere.
    unsafe {
        core::arch::asm!(
            "vpxord zmm16, zmm16, zmm16", "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18", "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20", "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22", "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24", "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26", "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28", "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30", "vpxord zmm31, zmm31, zmm31",
            "kxorw k1, k1, k1", "kxorw k2, k2, k2",
            "kxorw k3, k3, k3", "kxorw k4, k4, k4", "kxorw k5, k5, k5",
            "kxorw k6, k6, k6", "kxorw k7, k7, k7",
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
            out("k1") _, out("k2") _, out("k3") _, out("k4") _,
            out("k5") _, out("k6") _, out("k7") _,
            options(nostack, preserves_flags),
        )
    }
}

/// `zmm16`..`zmm31` and `k1`..`k7`, where the build does not enable
/// AVX-512F and so cannot declare them; only where
/// [`crate::x86_state::has_avx512f`].
///
/// Never inlined, and that is what makes it sound (module documentation):
/// compiled on its own, without AVX-512F, it runs in a frame where the
/// compiler holds nothing in these registers, and every caller, with
/// AVX-512F or without, treats the call as destroying them: `zmm16`..`zmm31`
/// and `k0`..`k7` are caller-saved under both System V and Win64, and the
/// caller's register allocation assumes a call clobbers them. Inlined into a
/// caller that has the feature it would write registers that caller's
/// allocator may be using. The argument holds only without interprocedural
/// register allocation, which can let a caller keep a value across a call in
/// a register the callee does not visibly write: building with
/// `-C llvm-args=-enable-ipra`, off by default in rustc, would void it.
/// `crates/ic-core/tests/avx512_clobbers.rs` fails if this, or any
/// other function whose `asm!` writes an AVX-512 register undeclared, loses
/// `#[inline(never)]`. Its symbol is also an IronProof target, reached
/// through the `ct_vregs_wipe` probe.
#[cfg(all(
    target_arch = "x86_64",
    target_feature = "sse",
    not(target_feature = "avx512f")
))]
#[inline(never)]
fn clear_avx512_undeclared() {
    // SAFETY: the caller checked AVX-512F and that the OS saves the state of
    // these registers, so the instructions cannot fault. Each writes only the
    // register it names. They cannot be declared at this Rust version; this
    // function is compiled without AVX-512F, so the compiler has no value in
    // them here, and it is never inlined, so no caller's value is in them at
    // the call either: they are caller-saved in both x86-64 conventions.
    unsafe {
        core::arch::asm!(
            "vpxord zmm16, zmm16, zmm16",
            "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18",
            "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20",
            "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22",
            "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24",
            "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26",
            "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28",
            "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k1, k1, k1",
            "kxorw k2, k2, k2",
            "kxorw k3, k3, k3",
            "kxorw k4, k4, k4",
            "kxorw k5, k5, k5",
            "kxorw k6, k6, k6",
            "kxorw k7, k7, k7",
            options(nostack, preserves_flags),
        )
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

/// What a function left in the vector and mask registers; from
/// [`residue_after`].
#[cfg(all(
    any(test, feature = "std"),
    target_arch = "x86_64",
    target_feature = "sse"
))]
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Residue {
    /// `ymm0`..`ymm15`, four 64-bit words each, low word first.
    pub ymm: [[u64; 4]; 16],
    /// `zmm16`..`zmm31`, all 512 bits, where the CPU has AVX-512F.
    pub zmm_hi: Option<[[u64; 8]; 16]>,
    /// `k1`..`k7`, where the CPU has AVX-512F: 64 bits with AVX-512BW, the
    /// low 16 (the rest zero) without.
    pub k: Option<[u64; 7]>,
}

/// What `f(ctx)` leaves in `ymm0`..`ymm15`, and with AVX-512F in
/// `zmm16`..`zmm31` and `k1`..`k7`, for tests that a clear is not missing;
/// `None` without AVX.
///
/// One `asm!` block zeroes the registers it will read (`VZEROALL`, and with
/// AVX-512F a `VPXORD` of each upper register and a `KXORW` of each mask),
/// calls `f` with `ctx` under the System V convention (in which every vector
/// and mask register is caller-saved, on Windows too), and stores the
/// registers as it finds them on return. No compiler-generated code runs
/// between `f`'s return and the stores, so a nonzero word is something `f` or
/// what it called left there. Copying `f`'s outputs may put them in a vector
/// register; pass them to [`stray_words`] as allowed. On Windows the
/// functions `f` calls follow the Windows convention and reload
/// `xmm6`..`xmm15` before they return, so there only `xmm0`..`xmm5`, the
/// upper halves and the AVX-512 registers (volatile in both conventions) can
/// show what they left; on other x86-64 targets all can. `k0` is not read:
/// [`clear`] cannot clear it.
#[cfg(all(
    any(test, feature = "std"),
    target_arch = "x86_64",
    target_feature = "sse"
))]
#[doc(hidden)]
#[inline(never)]
pub fn residue_after(f: extern "sysv64" fn(*mut ()), ctx: *mut ()) -> Option<Residue> {
    use crate::x86_state::{has_avx, has_avx512bw, has_avx512f};
    if !has_avx() {
        return None;
    }
    let mut ymm = [[0u64; 4]; 16];
    if !has_avx512f() {
        // SAFETY: AVX is present and enabled. The block calls `f`, a safe
        // function of the System V convention, with its one argument in rdi;
        // `clobber_abi("sysv64")` declares everything that convention lets
        // `f` change, and on entry to the block the stack is aligned for a
        // call. The stores write the 512 bytes of `ymm`, a live local,
        // through r12, which the convention makes callee-saved, so the call
        // leaves it intact.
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
                in("r12") ymm.as_mut_ptr(),
                in("rdi") ctx,
                clobber_abi("sysv64"),
            );
        }
        return Some(Residue {
            ymm,
            zmm_hi: None,
            k: None,
        });
    }
    let mut zmm = [[0u64; 8]; 16];
    let mut k = [0u64; 7];
    macro_rules! probe {
        ($k1:literal, $k2:literal, $k3:literal, $k4:literal, $k5:literal, $k6:literal, $k7:literal) => {
            core::arch::asm!(
                "vzeroall",
                "vpxord zmm16, zmm16, zmm16", "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18", "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20", "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22", "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24", "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26", "vpxord zmm27, zmm27, zmm27",
                "vpxord zmm28, zmm28, zmm28", "vpxord zmm29, zmm29, zmm29",
                "vpxord zmm30, zmm30, zmm30", "vpxord zmm31, zmm31, zmm31",
                "kxorw k1, k1, k1", "kxorw k2, k2, k2", "kxorw k3, k3, k3",
                "kxorw k4, k4, k4", "kxorw k5, k5, k5", "kxorw k6, k6, k6",
                "kxorw k7, k7, k7",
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
                "vmovdqu64 zmmword ptr [r13], zmm16",
                "vmovdqu64 zmmword ptr [r13 + 64], zmm17",
                "vmovdqu64 zmmword ptr [r13 + 128], zmm18",
                "vmovdqu64 zmmword ptr [r13 + 192], zmm19",
                "vmovdqu64 zmmword ptr [r13 + 256], zmm20",
                "vmovdqu64 zmmword ptr [r13 + 320], zmm21",
                "vmovdqu64 zmmword ptr [r13 + 384], zmm22",
                "vmovdqu64 zmmword ptr [r13 + 448], zmm23",
                "vmovdqu64 zmmword ptr [r13 + 512], zmm24",
                "vmovdqu64 zmmword ptr [r13 + 576], zmm25",
                "vmovdqu64 zmmword ptr [r13 + 640], zmm26",
                "vmovdqu64 zmmword ptr [r13 + 704], zmm27",
                "vmovdqu64 zmmword ptr [r13 + 768], zmm28",
                "vmovdqu64 zmmword ptr [r13 + 832], zmm29",
                "vmovdqu64 zmmword ptr [r13 + 896], zmm30",
                "vmovdqu64 zmmword ptr [r13 + 960], zmm31",
                $k1, $k2, $k3, $k4, $k5, $k6, $k7,
                "vpxord zmm16, zmm16, zmm16", "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18", "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20", "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22", "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24", "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26", "vpxord zmm27, zmm27, zmm27",
                "vpxord zmm28, zmm28, zmm28", "vpxord zmm29, zmm29, zmm29",
                "vpxord zmm30, zmm30, zmm30", "vpxord zmm31, zmm31, zmm31",
                "vzeroupper",
                f = in(reg) f,
                in("r12") ymm.as_mut_ptr(),
                in("r13") zmm.as_mut_ptr(),
                in("r14") k.as_mut_ptr(),
                in("rdi") ctx,
                clobber_abi("sysv64"),
            )
        };
    }
    // SAFETY: as above, and AVX-512F is present with the OS saving the
    // upper registers and the masks, so naming them cannot fault; `kmovq`
    // is used only with AVX-512BW. The extra stores write the 1024 bytes of
    // `zmm` through r13 and the 56 bytes of `k` through r14 (`kmovw` writes
    // two of each eight), both callee-saved. In a build without AVX-512F the
    // upper registers and masks are not in `clobber_abi` and are written
    // undeclared, which is sound because this function is compiled without
    // AVX-512F, so the compiler holds no value in them here, and is never
    // inlined into a caller that might (the module documentation, on
    // `clear_avx512_undeclared`); with it, `clobber_abi` declares them.
    unsafe {
        if has_avx512bw() {
            probe!(
                "kmovq qword ptr [r14], k1",
                "kmovq qword ptr [r14 + 8], k2",
                "kmovq qword ptr [r14 + 16], k3",
                "kmovq qword ptr [r14 + 24], k4",
                "kmovq qword ptr [r14 + 32], k5",
                "kmovq qword ptr [r14 + 40], k6",
                "kmovq qword ptr [r14 + 48], k7"
            );
        } else {
            probe!(
                "kmovw word ptr [r14], k1",
                "kmovw word ptr [r14 + 8], k2",
                "kmovw word ptr [r14 + 16], k3",
                "kmovw word ptr [r14 + 24], k4",
                "kmovw word ptr [r14 + 32], k5",
                "kmovw word ptr [r14 + 40], k6",
                "kmovw word ptr [r14 + 48], k7"
            );
        }
    }
    Some(Residue {
        ymm,
        zmm_hi: Some(zmm),
        k: Some(k),
    })
}

/// One word [`stray_words`] reports: `register` 0 to 15 is `ymm0`..`ymm15`
/// (words 0 to 3), 16 to 31 `zmm16`..`zmm31` (words 0 to 7), 33 to 39
/// `k1`..`k7` (word 0).
///
/// Its `Debug` names the register, `zmm22[3] = 0x...`, under `{:x?}` as
/// under `{:?}`. It was a tuple, and every test printed its list with
/// `{:x?}`, which printed the register number in hex too: `zmm22` read as
/// `16`, `zmm16` as `10`, six below, in a review of the RSA clear.
#[cfg(all(
    any(test, feature = "std"),
    target_arch = "x86_64",
    target_feature = "sse"
))]
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Stray {
    /// The register, numbered as above.
    pub register: usize,
    /// The 64-bit word within it, low word 0.
    pub word: usize,
    /// What it holds.
    pub value: u64,
}

#[cfg(all(
    any(test, feature = "std"),
    target_arch = "x86_64",
    target_feature = "sse"
))]
impl core::fmt::Debug for Stray {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, n) = match self.register {
            r @ 0..=15 => ("ymm", r),
            r @ 16..=31 => ("zmm", r),
            r => ("k", r - 32),
        };
        write!(f, "{kind}{n}[{}] = {:#018x}", self.word, self.value)
    }
}

/// The nonzero 64-bit words of `regs` that are not eight bytes found, at any
/// offset, in one of `allowed` (the public outputs the probed function
/// copied), and not an address on this thread's stack (within 16 MiB of a
/// local here: the compiler moves a slice's pointer through a vector
/// register as readily as data, and a stack address is not a secret), each
/// a [`Stray`]. Any nonzero value in `k1`..`k7` is reported except one of
/// the form `2^n - 1`.
///
/// That exception: on an AVX-512 CPU the C runtime's `memcpy` (seen with the
/// Windows one) leaves byte masks of the copy's length in `k1` and `k2`,
/// `0xff`, `0xffff`, `0xffffffff`, all ones, when the test copies an output
/// out, which is after any clear. A length is public; a secret mask of that
/// form is passed over too.
#[cfg(all(
    any(test, feature = "std"),
    target_arch = "x86_64",
    target_feature = "sse"
))]
#[doc(hidden)]
pub fn stray_words(regs: &Residue, allowed: &[&[u8]]) -> std::vec::Vec<Stray> {
    let marker = 0u8;
    let stack = core::ptr::addr_of!(marker) as u64;
    let mut stray = std::vec::Vec::new();
    let mut look = |r: usize, i: usize, w: u64| {
        if w == 0 || w.abs_diff(stack) < 1 << 24 {
            return;
        }
        let b = w.to_le_bytes();
        if !allowed.iter().any(|a| a.windows(8).any(|x| x == b)) {
            stray.push(Stray {
                register: r,
                word: i,
                value: w,
            });
        }
    };
    for (r, words) in regs.ymm.iter().enumerate() {
        for (i, &w) in words.iter().enumerate() {
            look(r, i, w);
        }
    }
    if let Some(zmm) = &regs.zmm_hi {
        for (r, words) in zmm.iter().enumerate() {
            for (i, &w) in words.iter().enumerate() {
                look(16 + r, i, w);
            }
        }
    }
    if let Some(k) = &regs.k {
        for (r, &w) in k.iter().enumerate() {
            if w & w.wrapping_add(1) != 0 {
                stray.push(Stray {
                    register: 33 + r,
                    word: 0,
                    value: w,
                });
            }
        }
    }
    stray
}

#[cfg(all(test, target_arch = "x86_64", target_feature = "sse"))]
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
        if crate::x86_state::has_avx512f() {
            dirty_avx512(w);
        }
        if wipe {
            clear();
        }
    }

    /// The pattern in `zmm16`..`zmm31`, all 512 bits, and in `k1`..`k7`, all
    /// 64 bits with AVX-512BW. Never inlined, as `clear_avx512_undeclared`
    /// is not: it writes them undeclared in every build.
    #[inline(never)]
    fn dirty_avx512(w: u64) {
        macro_rules! run {
            ($kmov:literal, $op:literal) => {
                core::arch::asm!(
                    "vpbroadcastq zmm16, {w}", "vpbroadcastq zmm17, {w}",
                    "vpbroadcastq zmm18, {w}", "vpbroadcastq zmm19, {w}",
                    "vpbroadcastq zmm20, {w}", "vpbroadcastq zmm21, {w}",
                    "vpbroadcastq zmm22, {w}", "vpbroadcastq zmm23, {w}",
                    "vpbroadcastq zmm24, {w}", "vpbroadcastq zmm25, {w}",
                    "vpbroadcastq zmm26, {w}", "vpbroadcastq zmm27, {w}",
                    "vpbroadcastq zmm28, {w}", "vpbroadcastq zmm29, {w}",
                    "vpbroadcastq zmm30, {w}", "vpbroadcastq zmm31, {w}",
                    concat!($kmov, " k1, ", $op), concat!($kmov, " k2, ", $op),
                    concat!($kmov, " k3, ", $op), concat!($kmov, " k4, ", $op),
                    concat!($kmov, " k5, ", $op), concat!($kmov, " k6, ", $op),
                    concat!($kmov, " k7, ", $op),
                    w = in(reg) w,
                    options(nomem, nostack, preserves_flags),
                )
            };
        }
        // SAFETY: called only where AVX-512F is present and enabled; `kmovq`
        // only with AVX-512BW, and `kmovw` takes the low 32 bits of the
        // operand register. The registers are written undeclared, as in
        // `clear_avx512_undeclared`, and for the same reason: this function
        // is never inlined, so its callers treat the call as destroying
        // them (caller-saved in both conventions), and where the test build
        // does not enable AVX-512F the compiler holds nothing in them here.
        // `dirty` runs only inside `residue_after`, whose block declares them
        // where it can.
        unsafe {
            if crate::x86_state::has_avx512bw() {
                run!("kmovq", "{w}");
            } else {
                run!("kmovw", "{w:e}");
            }
        }
    }

    /// The probe sees what a function leaves, and sees `clear` remove it:
    /// without the clear every register holds the pattern, in both halves of
    /// each `ymm`, in all of each `zmm16`..`zmm31`, and in `k1`..`k7`.
    #[test]
    fn the_probe_sees_residue_and_clear_removes_it() {
        const W: u64 = 0x5a5a_5a5a_5a5a_5a5a;
        let Some(dirty_regs) = residue_after(dirty, core::ptr::null_mut()) else {
            return;
        };
        assert!(dirty_regs.ymm.iter().all(|r| r[0] == W));
        assert!(dirty_regs.ymm.iter().all(|r| r[2] == W));
        if crate::x86_state::has_avx512f() {
            let zmm = dirty_regs.zmm_hi.unwrap();
            assert!(zmm.iter().all(|r| r.iter().all(|&x| x == W)), "{zmm:x?}");
            let k = dirty_regs.k.unwrap();
            let want = if crate::x86_state::has_avx512bw() {
                W
            } else {
                W & 0xFFFF
            };
            assert!(k.iter().all(|&x| x == want), "{k:x?}");
        }
        assert!(!stray_words(&dirty_regs, &[]).is_empty());
        let mut flag = 1u8;
        let clean = residue_after(dirty, (&mut flag as *mut u8).cast()).unwrap();
        assert_eq!(clean.ymm, [[0u64; 4]; 16]);
        if let Some(zmm) = clean.zmm_hi {
            assert_eq!(zmm, [[0u64; 8]; 16]);
        }
        if let Some(k) = clean.k {
            assert_eq!(k, [0u64; 7]);
        }
        assert!(stray_words(&clean, &[]).is_empty());
    }

    /// A value in `zmm22` alone, broadcast to all eight words.
    extern "sysv64" fn plant(_: *mut ()) {
        if crate::x86_state::has_avx512f() {
            plant_zmm22(0x5a5a_5a5a_5a5a_5a5a);
        }
    }

    /// Never inlined, as `dirty_avx512` is not, for the same reason.
    #[inline(never)]
    fn plant_zmm22(w: u64) {
        // SAFETY: called only where AVX-512F is present and enabled; writes
        // `zmm22` undeclared, sound for the reason `dirty_avx512` gives.
        unsafe {
            core::arch::asm!(
                "vpbroadcastq zmm22, {w}",
                w = in(reg) w,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// The report names the register the value was left in: `zmm22` is
    /// register 22, all eight words, and prints as `zmm22` under `{:x?}`,
    /// where the tuple this replaced printed `16`.
    #[test]
    fn a_planted_register_is_reported_by_its_own_number() {
        let Some(regs) = residue_after(plant, core::ptr::null_mut()) else {
            return;
        };
        if regs.zmm_hi.is_none() {
            return; // No AVX-512F: nothing was planted.
        }
        let stray = stray_words(&regs, &[]);
        let words: std::vec::Vec<usize> = stray.iter().map(|s| s.word).collect();
        assert!(stray.iter().all(|s| s.register == 22), "{stray:?}");
        assert_eq!(words, [0, 1, 2, 3, 4, 5, 6, 7]);
        // What the tuple printed: `{:x?}` puts every integer in hex.
        assert_eq!(std::format!("{:x?}", (22usize, 3usize)), "(16, 3)");
        let shown = std::format!("{:x?}", stray[3]);
        assert_eq!(shown, "zmm22[3] = 0x5a5a5a5a5a5a5a5a");
        let k = Stray {
            register: 35,
            word: 0,
            value: 0xf0,
        };
        assert_eq!(std::format!("{k:?}"), "k3[0] = 0x00000000000000f0");
        assert_eq!(
            std::format!(
                "{:?}",
                Stray {
                    register: 7,
                    word: 2,
                    value: 1
                }
            ),
            "ymm7[2] = 0x0000000000000001"
        );
    }
}
