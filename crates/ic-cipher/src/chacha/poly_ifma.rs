//! Poly1305 eight blocks per step, in eight 64-bit lanes, on AVX-512 IFMA.
//!
//! # The arithmetic
//!
//! Radix `2^44`: a value is three limbs `h0 + h1*2^44 + h2*2^88`, each limb
//! one 64-bit lane of a `zmm` register, eight independent accumulators to a
//! register. `vpmadd52luq` and `vpmadd52huq` add the low and the high 52 bits
//! of a 52-by-52-bit product to a lane, so one limb product is two
//! instructions and nothing is lost: `a*b = lo + hi*2^52`.
//!
//! Lane `i` absorbs every eighth block. Each step multiplies all eight
//! accumulators by `r^8` and adds the next eight blocks,
//!
//! ```text
//! H_i  <-  H_i * r^8 + m_(8t + i)
//! ```
//!
//! and the last step multiplies the lane holding block `8t + i` by `r^(8 - i)`
//! instead, after which the sum of the lanes is the Horner evaluation the
//! one-block code computes. The scalar accumulator enters as an addend to the
//! first block, as the AVX2 path's does. The step's eight products are
//! independent, so the loop-carried chain is one multiplication and one carry
//! round per 128 bytes.
//!
//! The loads put blocks `0, 4, 1, 5, 2, 6, 3, 7` of each group in lanes
//! `0..8` -- what `vpunpck[lh]qdq` gives without a cross-lane permute -- so
//! the last step's powers are `r^8, r^4, r^7, r^3, r^6, r^2, r^5, r` in that
//! lane order. [`Table::new`] converts `r`..`r^4` from the scalar code's
//! radix and lays them out as `r^4, r^4, r^3, r^3, r^2, r^2, r, r`; one
//! multiplication by `r^4` gives `r^8, r^8, r^7, r^7, r^6, r^6, r^5, r^5`, and
//! its even lanes beside the table's odd lanes are those final powers, with
//! `r^8` in lane 0 to broadcast for the step.
//!
//! The product, with `2^132 = 20 (mod 2^130 - 5)` folding the top back in:
//!
//! ```text
//! d0 = h0*r0 + h1*20r2 + h2*20r1
//! d1 = h0*r1 + h1*r0   + h2*20r2
//! d2 = h0*r2 + h1*r1   + h2*r0
//! ```
//!
//! Each `d_k` is a sum of low halves at `2^(44k)` and high halves at
//! `2^(44k + 52) = 2^(44(k+1)) * 2^8`, so the high halves of `d0` and `d1`
//! join `d1` and `d2` shifted left by 8, and those of `d2`, at `2^140 = 20 *
//! 2^8 (mod p)`, join `d0` multiplied by `5120 = 2^12 + 2^10`. Then one carry
//! round, all three limbs at once: `c_k = d_k >> 44`, `h_k = d_k mod 2^44`,
//! and `c0` joins `h1`, `c1` joins `h2`, `20 * c2` joins `h0`.
//!
//! # Bounds
//!
//! The invariant is that every limb entering a multiplication is below
//! `2^45.01`, which is far below the 52 bits IFMA reads of an operand (it
//! ignores bits 52 and up, so a limb that reached them would be cut short
//! silently). The multipliers have limbs below `2^44 + 2^14.2`: `r`..`r^4`
//! from [`to_radix44`] below `2^44`, and `r^5`..`r^8` as the output of one
//! multiplication (below). So `20 * r_j < 2^48.33`.
//!
//! * A product is below `2^45.01 * 2^48.33 = 2^93.34`: its low half below
//!   `2^52`, its high half below `2^41.34`.
//! * Each `d_k` has three low halves, below `3 * 2^52 = 2^53.59`. The high
//!   halves of `d0`'s products sum below `2^42.93`, and shifted by 8 below
//!   `2^50.93`; those of `d2`, whose products have no factor 20 and are below
//!   `2^89.02`, sum below `2^38.6`, and times 5120 below `2^50.93`. So `d_k <
//!   2^53.8`, nowhere near the top of a lane, and `c_k < 2^9.8`.
//! * After the carry round `h0 < 2^44 + 20 * 2^9.8 < 2^44 + 2^14.2` and `h1,
//!   h2 < 2^44 + 2^9.8`. A message limb is below `2^44` (`m2` below `2^41`,
//!   the `2^128` bit included), so a limb entering the next multiplication is
//!   below `2^45 + 2^14.2 < 2^45.01`: the invariant again.
//! * The scalar accumulator enters as limbs below `2^44` (`h2` below `2^42 +
//!   2^16`), and only on the first block, inside the same bound.
//! * The final lanes are below `2^44 + 2^14.2` each, so the lane sums are
//!   below `2^47.01`, which [`absorb`] carries in scalar code.
//!
//! # Trusting it
//!
//! `chacha::tests::the_ifma_poly1305_agrees_with_the_serial_one` compares it
//! with the one-block path over many random keys, accumulators, messages and
//! lengths, the largest clamped `r` and all-`0xff` messages among them, and
//! with `r = 1`, where the tag is the plain sum of the blocks and the
//! messages can be chosen to land the accumulator at and around `2^130 - 5`.
//!
//! # Constant-time properties
//!
//! Multiply-adds, adds, shifts, masks and fixed shuffles; no branch on a
//! value and no data-dependent address. The one branch is the loop over
//! 128-byte groups, whose count is the message length, which is public.
//! `ct_poly1305_ifma` in `scripts/ct-audit` holds the compiled loop to that.
//!
//! # Why `asm!`
//!
//! As in `zmm`: the workspace promises Rust 1.87, which has neither the
//! AVX-512 intrinsics nor a way to name a `zmm` register as an operand, so
//! the whole run is one `asm!` block on `zmm0`..`zmm15`, all declared
//! clobbered, everything passed through memory.

use core::arch::asm;

use ic_core::Zeroize;

/// Bytes absorbed per step.
pub const STRIDE: usize = 128;

const MASK44: u64 = (1 << 44) - 1;

/// What the assembly reads: `r`..`r^4` laid out for the final multipliers,
/// `r^4`, the scalar accumulator, and two constants. Holds powers of `r`, so
/// it is wiped on drop.
#[repr(C, align(64))]
pub struct Table {
    /// `r^4, r^4, r^3, r^3, r^2, r^2, r, r` by lane, limb `j` of lane `i` at
    /// `lanes[j][i]`. The assembly multiplies these by `r^4` for `r^8` and
    /// the final multipliers, and writes the final multipliers back here.
    lanes: [[u64; 8]; 3],
    /// `r^4`, broadcast.
    r4: [u64; 3],
    /// The scalar accumulator, which joins lane 0.
    acc: [u64; 3],
    /// `2^44 - 1`.
    mask: u64,
    /// `2^40`: the `2^128` bit of a whole block, in limb 2.
    pad: u64,
}

// Byte offsets into `Table`, which the assembly writes as literals.
//
// Read only by the `const _` assertions after `lanes`, which rustc before
// 1.89 does not count as a use: the declared rust-version, 1.87, warns that
// each is never used, and later compilers do not.
#[allow(dead_code)]
const LANES_AT: usize = 0;
#[allow(dead_code)]
const R4_AT: usize = 192;
#[allow(dead_code)]
const ACC_AT: usize = 216;
#[allow(dead_code)]
const MASK_AT: usize = 240;
#[allow(dead_code)]
const PAD_AT: usize = 248;

impl Drop for Table {
    fn drop(&mut self) {
        self.lanes.as_flattened_mut().zeroize();
        self.r4.zeroize();
        self.acc.zeroize();
    }
}

/// Radix `2^26` (five limbs, as `Poly1305` keeps them) to radix `2^44`.
///
/// The limbs may be a little over 26 bits -- `reduce` leaves limb 1 below
/// `2^26 + 2^15` -- so they are added, not or-ed, each at its offset in the
/// 44-bit limb it starts in, and the carries passed up. (Not through a
/// `u128`: five 26-bit limbs are 130 bits, and the top two would be lost.)
/// The value is below `2^130 + 2^42`, so `h0` and `h1` are below `2^44` and
/// `h2` below `2^42 + 2^16`. Nothing is reduced modulo `2^130 - 5`; the
/// multiplication does not need it.
pub fn to_radix44(a: &[u32; 5]) -> [u64; 3] {
    let a = a.map(u64::from);
    // Limbs 0 and 1 at 2^0 and 2^26: below 2^26 + 2^52.01.
    let x = a[0] + (a[1] << 26);
    let h0 = x & MASK44;
    // Limbs 2 and 3 at 2^52 = 2^44 * 2^8 and 2^78 = 2^44 * 2^34: below 2^60.1.
    let x = (x >> 44) + (a[2] << 8) + (a[3] << 34);
    let h1 = x & MASK44;
    // Limb 4 at 2^104 = 2^88 * 2^16.
    let h2 = (x >> 44) + (a[4] << 16);
    [h0, h1, h2]
}

/// The lane sums, each below `2^47.01`, carried back to five 26-bit limbs of
/// a value congruent to them, for the scalar `reduce`.
pub fn from_lanes(s: [u64; 3]) -> [u64; 5] {
    const M26: u64 = (1 << 26) - 1;
    let t0 = s[0] & MASK44;
    let s1 = s[1] + (s[0] >> 44);
    let t1 = s1 & MASK44;
    let s2 = s[2] + (s1 >> 44);
    // Bits 42 and up of the top limb are at 2^130 and up: 5 times over at the
    // bottom. Then t0 < 2^44 + 2^8, t1 < 2^44, t2 < 2^42.
    let t2 = s2 & ((1 << 42) - 1);
    let t0 = t0 + (s2 >> 42) * 5;
    // t1 at 2^44 = 2^26 * 2^18: below 2^62.1.
    let x = (t0 >> 26) + (t1 << 18);
    let a0 = t0 & M26;
    let a1 = x & M26;
    let x = x >> 26;
    let a2 = x & M26;
    // t2 at 2^88 = 2^78 * 2^10: below 2^52.1.
    let x = (x >> 26) + (t2 << 10);
    let a3 = x & M26;
    let a4 = x >> 26;
    [a0, a1, a2, a3, a4]
}

impl Table {
    /// The table for the key whose `r`, `r^2`, `r^3`, `r^4` are given in radix
    /// `2^26`, and the scalar accumulator `acc`.
    pub fn new(acc: &[u32; 5], r: &[u32; 5], powers: &[[u32; 5]; 3]) -> Table {
        let [r2, r3, r4] = powers;
        let mut t = Table {
            lanes: [[0; 8]; 3],
            r4: to_radix44(r4),
            acc: to_radix44(acc),
            mask: MASK44,
            pad: 1 << 40,
        };
        for (pair, p) in [r4, r3, r2, r].into_iter().enumerate() {
            let limbs = to_radix44(p);
            for (j, limb) in limbs.into_iter().enumerate() {
                t.lanes[j][2 * pair] = limb;
                t.lanes[j][2 * pair + 1] = limb;
            }
        }
        t
    }
}

/// Load the next eight blocks into limbs in `zmm8`..`zmm10`, lanes in block
/// order `0, 4, 1, 5, 2, 6, 3, 7`, through `zmm14` and `zmm15`.
macro_rules! load_blocks {
    () => {
        concat!(
            "vmovdqu64 zmm14, zmmword ptr [{p}]\n",
            "vmovdqu64 zmm15, zmmword ptr [{p} + 64]\n",
            // The low and the high eight bytes of each block.
            "vpunpcklqdq zmm11, zmm14, zmm15\n",
            "vpunpckhqdq zmm12, zmm14, zmm15\n",
            "vpandq zmm8, zmm11, qword ptr [{t} + 240] {{1to8}}\n",
            "vpsrlq zmm9, zmm11, 44\n",
            "vpsllq zmm14, zmm12, 20\n",
            "vporq zmm9, zmm9, zmm14\n",
            "vpandq zmm9, zmm9, qword ptr [{t} + 240] {{1to8}}\n",
            "vpsrlq zmm10, zmm12, 24\n",
            "vporq zmm10, zmm10, qword ptr [{t} + 248] {{1to8}}\n",
        )
    };
}

/// `20 * zmm4` into `zmm6` and `20 * zmm5` into `zmm7`, through `zmm14`.
macro_rules! times20 {
    () => {
        concat!(
            "vpsllq zmm6, zmm4, 4\n",
            "vpsllq zmm14, zmm4, 2\n",
            "vpaddq zmm6, zmm6, zmm14\n",
            "vpsllq zmm7, zmm5, 4\n",
            "vpsllq zmm14, zmm5, 2\n",
            "vpaddq zmm7, zmm7, zmm14\n",
        )
    };
}

/// `h <- h * r`, carried once: `h` in `zmm0`..`zmm2`, `r` in `zmm3`..`zmm5`,
/// `20 r1` and `20 r2` in `zmm6` and `zmm7`; `zmm8`..`zmm15` are scratch.
/// See the module's bounds.
macro_rules! mul {
    () => {
        concat!(
            "vpxorq zmm8, zmm8, zmm8\n",
            "vpxorq zmm9, zmm9, zmm9\n",
            "vpxorq zmm10, zmm10, zmm10\n",
            "vpxorq zmm11, zmm11, zmm11\n",
            "vpxorq zmm12, zmm12, zmm12\n",
            "vpxorq zmm13, zmm13, zmm13\n",
            // Low halves in zmm8..zmm10 (d0..d2), high halves in zmm11..zmm13.
            "vpmadd52luq zmm8, zmm0, zmm3\n",
            "vpmadd52huq zmm11, zmm0, zmm3\n",
            "vpmadd52luq zmm9, zmm0, zmm4\n",
            "vpmadd52huq zmm12, zmm0, zmm4\n",
            "vpmadd52luq zmm10, zmm0, zmm5\n",
            "vpmadd52huq zmm13, zmm0, zmm5\n",
            "vpmadd52luq zmm8, zmm1, zmm7\n",
            "vpmadd52huq zmm11, zmm1, zmm7\n",
            "vpmadd52luq zmm9, zmm1, zmm3\n",
            "vpmadd52huq zmm12, zmm1, zmm3\n",
            "vpmadd52luq zmm10, zmm1, zmm4\n",
            "vpmadd52huq zmm13, zmm1, zmm4\n",
            "vpmadd52luq zmm8, zmm2, zmm6\n",
            "vpmadd52huq zmm11, zmm2, zmm6\n",
            "vpmadd52luq zmm9, zmm2, zmm7\n",
            "vpmadd52huq zmm12, zmm2, zmm7\n",
            "vpmadd52luq zmm10, zmm2, zmm3\n",
            "vpmadd52huq zmm13, zmm2, zmm3\n",
            // The high halves: d0's and d1's up one limb, shifted by 8; d2's
            // round to the bottom, times 5120.
            "vpsllq zmm14, zmm11, 8\n",
            "vpaddq zmm9, zmm9, zmm14\n",
            "vpsllq zmm14, zmm12, 8\n",
            "vpaddq zmm10, zmm10, zmm14\n",
            "vpsllq zmm14, zmm13, 12\n",
            "vpsllq zmm15, zmm13, 10\n",
            "vpaddq zmm8, zmm8, zmm14\n",
            "vpaddq zmm8, zmm8, zmm15\n",
            // One carry round, the three limbs at once.
            "vpsrlq zmm14, zmm10, 44\n",
            "vpsrlq zmm15, zmm8, 44\n",
            "vpsrlq zmm11, zmm9, 44\n",
            "vpandq zmm0, zmm8, qword ptr [{t} + 240] {{1to8}}\n",
            "vpandq zmm1, zmm9, qword ptr [{t} + 240] {{1to8}}\n",
            "vpandq zmm2, zmm10, qword ptr [{t} + 240] {{1to8}}\n",
            "vpaddq zmm1, zmm1, zmm15\n",
            "vpaddq zmm2, zmm2, zmm11\n",
            "vpsllq zmm15, zmm14, 4\n",
            "vpsllq zmm14, zmm14, 2\n",
            "vpaddq zmm0, zmm0, zmm15\n",
            "vpaddq zmm0, zmm0, zmm14\n",
        )
    };
}

/// The sum of the eight lanes of `zmm{r}` into `[{o} + 8 * k]`, through
/// `zmm14`.
macro_rules! fold_lanes {
    ($r:literal, $k:literal) => {
        concat!(
            "vextracti64x4 ymm14, zmm",
            $r,
            ", 1\n",
            "vpaddq ymm",
            $r,
            ", ymm",
            $r,
            ", ymm14\n",
            "vextracti128 xmm14, ymm",
            $r,
            ", 1\n",
            "vpaddq xmm",
            $r,
            ", xmm",
            $r,
            ", xmm14\n",
            "vpunpckhqdq xmm14, xmm",
            $r,
            ", xmm",
            $r,
            "\n",
            "vpaddq xmm",
            $r,
            ", xmm",
            $r,
            ", xmm14\n",
            "vmovq qword ptr [{o} + ",
            $k,
            " * 8], xmm",
            $r,
            "\n",
        )
    };
}

/// Run the eight lanes over `groups` 128-byte groups at `data` from `t`'s
/// accumulator, and return the three lane sums.
///
/// The first group is added before the loop and each later one after a
/// multiplication by `r^8`, so the loop runs `groups - 1` times: with at
/// least two groups that is a loop whose only branch is its back edge, and
/// no branch skips it.
///
/// # Safety
///
/// The CPU must support AVX-512F and AVX-512 IFMA. `groups` must be at least
/// two, and `data` valid for reads of `128 * groups` bytes.
#[inline(never)]
pub unsafe fn lanes(t: &mut Table, data: *const u8, groups: usize) -> [u64; 3] {
    debug_assert!(groups >= 2);
    let mut out = [0u64; 3];
    // SAFETY: the caller has established AVX-512F and IFMA, `groups >= 2`,
    // and that `data` holds `128 * groups` bytes, which is what the loop
    // reads, 128 bytes a step, unaligned. The other addresses are `t` (256
    // bytes, 64-byte aligned for the aligned loads of `last`) plus constants
    // inside it, and `out`, 24 bytes. The block uses `zmm0`..`zmm15` only and
    // declares all sixteen clobbered (an `xmm` clobber covers the whole
    // register), so on Windows the callee-saved `xmm6`..`xmm15` are saved by
    // this function's prologue; it ends with `vzeroall`, which clears all of
    // them, so no accumulator or power of `r` is left in a register.
    // `zmm16`..`zmm31` and the mask registers are not used. The loop
    // counter's `dec` writes the flags, which are declared clobbered by
    // leaving out `preserves_flags`.
    unsafe {
        asm!(
            // r^4, r^4, r^3, r^3, r^2, r^2, r, r times r^4: r^8, r^8, r^7,
            // r^7, r^6, r^6, r^5, r^5.
            "vmovdqa64 zmm0, zmmword ptr [{t}]",
            "vmovdqa64 zmm1, zmmword ptr [{t} + 64]",
            "vmovdqa64 zmm2, zmmword ptr [{t} + 128]",
            "vpbroadcastq zmm3, qword ptr [{t} + 192]",
            "vpbroadcastq zmm4, qword ptr [{t} + 200]",
            "vpbroadcastq zmm5, qword ptr [{t} + 208]",
            times20!(),
            mul!(),
            // The even lanes of that beside the odd lanes of the table: r^8,
            // r^4, r^7, r^3, r^6, r^2, r^5, r, the final multipliers, back
            // into the table for the end.
            "vpunpcklqdq zmm8, zmm0, zmmword ptr [{t}]",
            "vpunpcklqdq zmm9, zmm1, zmmword ptr [{t} + 64]",
            "vpunpcklqdq zmm10, zmm2, zmmword ptr [{t} + 128]",
            "vmovdqa64 zmmword ptr [{t}], zmm8",
            "vmovdqa64 zmmword ptr [{t} + 64], zmm9",
            "vmovdqa64 zmmword ptr [{t} + 128], zmm10",
            // r^8 in every lane, and 20 r^8_1, 20 r^8_2.
            "vpbroadcastq zmm3, xmm0",
            "vpbroadcastq zmm4, xmm1",
            "vpbroadcastq zmm5, xmm2",
            times20!(),
            // The first group, and the accumulator into lane 0 (vmovq clears
            // the other lanes).
            load_blocks!(),
            "vmovq xmm0, qword ptr [{t} + 216]",
            "vmovq xmm1, qword ptr [{t} + 224]",
            "vmovq xmm2, qword ptr [{t} + 232]",
            "vpaddq zmm0, zmm0, zmm8",
            "vpaddq zmm1, zmm1, zmm9",
            "vpaddq zmm2, zmm2, zmm10",
            "add {p}, 128",
            "2:",
            mul!(),
            load_blocks!(),
            "vpaddq zmm0, zmm0, zmm8",
            "vpaddq zmm1, zmm1, zmm9",
            "vpaddq zmm2, zmm2, zmm10",
            "add {p}, 128",
            "dec {n}",
            "jnz 2b",
            // The last multiplication, by each lane's own power.
            "vmovdqa64 zmm3, zmmword ptr [{t}]",
            "vmovdqa64 zmm4, zmmword ptr [{t} + 64]",
            "vmovdqa64 zmm5, zmmword ptr [{t} + 128]",
            times20!(),
            mul!(),
            fold_lanes!(0, 0),
            fold_lanes!(1, 1),
            fold_lanes!(2, 2),
            "vzeroall",
            t = in(reg) t as *mut Table,
            p = inout(reg) data => _,
            n = inout(reg) groups - 1 => _,
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
    out
}

// The offsets the assembly writes as literals.
const _: () = {
    assert!(core::mem::offset_of!(Table, lanes) == LANES_AT);
    assert!(core::mem::offset_of!(Table, r4) == R4_AT);
    assert!(core::mem::offset_of!(Table, acc) == ACC_AT);
    assert!(core::mem::offset_of!(Table, mask) == MASK_AT);
    assert!(core::mem::offset_of!(Table, pad) == PAD_AT);
    assert!(core::mem::size_of::<Table>() == 256);
};

/// Absorb `data`, a whole number of 128-byte groups and at least two, into the
/// scalar accumulator `acc`; returns five unreduced 26-bit limbs of the
/// result for the scalar `reduce`.
///
/// `powers` are `r^2, r^3, r^4`, as `Poly1305` keeps them.
///
/// # Safety
///
/// The CPU must support AVX-512F and AVX-512 IFMA.
pub unsafe fn absorb(
    acc: &[u32; 5],
    r: &[u32; 5],
    powers: &[[u32; 5]; 3],
    data: &[u8],
) -> [u64; 5] {
    let groups = data.len() / STRIDE;
    debug_assert!(groups >= 2 && data.len().is_multiple_of(STRIDE));
    // Unreachable from `Poly1305`, which hands over at least `POLY_IFMA_MIN`
    // bytes; refused rather than run, since the loop counts `groups - 1`.
    assert!(groups >= 2, "IFMA Poly1305 needs two groups");
    let mut t = Table::new(acc, r, powers);
    // SAFETY: AVX-512F and IFMA, as the caller guarantees; `groups >= 2` and
    // `data` holds `128 * groups` bytes.
    let mut s = unsafe { lanes(&mut t, data.as_ptr(), groups) };
    let d = from_lanes(s);
    s.zeroize();
    d
}
