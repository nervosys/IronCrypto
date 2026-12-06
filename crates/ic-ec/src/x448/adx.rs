//! X448's ladder on `MULX`, `ADCX` and `ADOX`, each step one block of
//! assembly over saturated 64-bit words.
//!
//! # Why
//!
//! The portable field (`crate::ed448::Fe`) is eight 56-bit limbs, Karatsuba
//! over the halves at 2^224, and on a Zen 5 core it is not slower than seven
//! saturated words multiplied with `MULX`/`ADCX`/`ADOX`, timed one operation
//! at a time: its 128-bit column sums are independent, which the compiler
//! schedules well, while a saturated product is a chain of carries, and its
//! fold at 2^448 = 2^224 + 1 crosses a word at bit 32. Timed as chains of
//! dependent operations, a product was 22 to 28 ns either way and a square
//! 13 to 19 ns portable against 21 to 25 ns saturated; four independent
//! products at a time, 20 ns saturated against 24 ns portable.
//!
//! What the saturated form wins is the step as a whole. Written as one
//! block over a workspace (`kernels::x448_ladder_step`), as verified-garbage
//! writes its ladder, no value goes through compiler glue between the
//! operations and the core overlaps the step's independent products: 194 to
//! 233 ns a step against 232 to 260 ns for the portable step, timed
//! alternately in one process. One assembly block per field operation, with
//! the additions in Rust, was slower than the portable step (254 to 300 ns).
//!
//! # What runs here
//!
//! The 448 steps of RFC 7748's ladder, in the order and with the swaps of
//! `super::ladder_portable`; the inversion and the encoding after them are
//! the portable field's. Values in the workspace are any seven words,
//! congruent to the coordinate they stand for, so the decoded u-coordinate
//! goes in as its 448 bits unreduced, as RFC 7748 section 5 allows.
//!
//! # Constant time
//!
//! The step is straight-line: no branch, no table, no address that depends
//! on data. The swap is a mask, made from the secret bit by [`mask`] behind
//! a barrier the optimizer cannot see through. The loop runs 448 times for
//! every scalar. The workspace and the two coordinates taken out of it are
//! cleared before the function returns. `scripts/check-ct.py` reads the
//! compiled step (`ct_x448_adx_step`) and the whole ladder
//! (`ct_x448_adx_ladder`).

mod kernels;

use crate::ed448::Fe;
use core::arch::asm;
use ic_core::Zeroize;
use kernels::{X1, X2, X3, X448_WS, Z2, Z3};

/// Whether this CPU runs the kernels: BMI2 and ADX. It depends only on the
/// CPU, never on data.
#[inline]
pub(super) fn available() -> bool {
    ic_core::cpu::has_bmi2_adx()
}

/// The all-ones mask when `bit` is 1, zero when it is 0: `0 - bit` in a
/// block the optimizer cannot see into, so it cannot learn the result is
/// one of two values and branch on it (as `crate::fe64::mask`).
#[inline(always)]
fn mask(bit: u64) -> u64 {
    let mut m = bit;
    // SAFETY: one register instruction, present on every x86-64 CPU.
    unsafe {
        asm!("neg {m}", m = inout(reg) m, options(pure, nomem, nostack));
    }
    m
}

/// One step, out of line, so that the loop around it keeps its counter in
/// a register the call preserves: the step writes every other register.
///
/// # Safety
///
/// The CPU must support BMI2 and ADX.
#[inline(never)]
unsafe fn step(ws: &mut [u64; X448_WS], swap: u64) {
    // SAFETY: the caller guarantees the instructions exist.
    unsafe { kernels::x448_ladder_step(ws, swap) }
}

/// Seven words from 56 little-endian bytes: all 448 bits.
fn words(b: &[u8; 56]) -> [u64; 7] {
    let mut w = [0u64; 7];
    for (i, x) in w.iter_mut().enumerate() {
        let mut t = [0u8; 8];
        t.copy_from_slice(&b[8 * i..8 * i + 8]);
        *x = u64::from_le_bytes(t);
    }
    w
}

/// The portable field's form of seven words: eight limbs of 56 bits, each
/// below the 2^57 it allows.
pub(super) fn to_fe(w: &[u64; 7]) -> Fe {
    Fe::from_words(w)
}

/// RFC 7748 section 5's ladder, `scalar * u` for a clamped `scalar`, or
/// `None` when this CPU lacks BMI2 or ADX.
pub(super) fn ladder(scalar: &[u8; 56], u: &[u8; 56]) -> Option<[u8; 56]> {
    if !available() {
        return None;
    }
    // SAFETY: the instructions were just found present.
    Some(unsafe { ladder_unchecked(scalar, u) })
}

/// [`ladder`] without the check.
///
/// # Safety
///
/// The CPU must support BMI2 and ADX.
pub(super) unsafe fn ladder_unchecked(scalar: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
    let mut ws = [0u64; X448_WS];
    let x1 = words(u);
    ws[X1..X1 + 7].copy_from_slice(&x1);
    ws[X2] = 1;
    ws[X3..X3 + 7].copy_from_slice(&x1);
    ws[Z3] = 1;
    // `swap` in `super::Ladder` is the bit before; each step swaps by its
    // bit xor that one.
    let mut prev = 0u64;
    for pos in (0..448).rev() {
        let bit = u64::from((scalar[pos / 8] >> (pos & 7)) & 1);
        // SAFETY: the caller guarantees the instructions exist.
        unsafe { step(&mut ws, mask(bit ^ prev)) };
        prev = bit;
    }
    // The swap still pending after the last bit selects (x2, z2).
    let m = mask(prev);
    let mut x = [0u64; 7];
    let mut z = [0u64; 7];
    for i in 0..7 {
        x[i] = ws[X2 + i] ^ (m & (ws[X2 + i] ^ ws[X3 + i]));
        z[i] = ws[Z2 + i] ^ (m & (ws[Z2 + i] ^ ws[Z3 + i]));
    }
    ws.zeroize();
    let mut xf = to_fe(&x);
    let mut zf = to_fe(&z);
    x.zeroize();
    z.zeroize();
    let out = xf.mul(&zf.invert()).to_bytes();
    xf.0.zeroize();
    zf.0.zeroize();
    out
}

/// One step, for `super`'s tests, which skip themselves on a CPU without
/// the instructions; this asserts that they did.
#[cfg(test)]
pub(super) fn test_step(ws: &mut [u64; X448_WS], mask: u64) {
    assert!(available());
    // SAFETY: just asserted.
    unsafe { kernels::x448_ladder_step(ws, mask) }
}

/// The compiled step and ladder, for `scripts/check-ct.py` through
/// `crate::ct_probes`.
#[cfg(feature = "ct-probes")]
pub mod probes {
    use super::kernels;

    /// Words in the workspace.
    pub const WS: usize = kernels::X448_WS;

    /// One ladder step over `ws` under the swap `mask`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn step(ws: &mut [u64; WS], mask: u64) {
        // SAFETY: the caller guarantees the instructions exist.
        unsafe { kernels::x448_ladder_step(ws, mask) }
    }

    /// The whole ladder for a clamped scalar.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn ladder(scalar: &[u8; 56], u: &[u8; 56]) -> [u8; 56] {
        // SAFETY: the caller guarantees the instructions exist.
        unsafe { super::ladder_unchecked(scalar, u) }
    }

    /// The field's multiplication on its own.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn mul(a: &[u64; 7], b: &[u64; 7]) -> [u64; 7] {
        let mut o = [0u64; 7];
        // SAFETY: the caller guarantees the instructions exist.
        unsafe { kernels::p448_mul(&mut o, a, b) };
        o
    }

    /// The field's squaring on its own.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn sqr(a: &[u64; 7]) -> [u64; 7] {
        let mut o = [0u64; 7];
        // SAFETY: the caller guarantees the instructions exist.
        unsafe { kernels::p448_sqr(&mut o, a) };
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    /// p = 2^448 - 2^224 - 1 as words.
    const P: [u64; 7] = [
        u64::MAX,
        u64::MAX,
        u64::MAX,
        0xffff_fffe_ffff_ffff,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    ];

    fn add_small(w: &[u64; 7], k: u64) -> [u64; 7] {
        let mut o = *w;
        let mut c = k;
        for x in o.iter_mut() {
            let (s, f) = x.overflowing_add(c);
            *x = s;
            c = u64::from(f);
        }
        o
    }

    /// Operands: zero, one, p - 1, p, p + 1 and the values above p up to
    /// 2^448 - 1 (the redundant forms), 2^224 and 2^224 - 1, 2^447, each
    /// word at all ones alone, the 32-bit halves of the fold's word, and
    /// random words.
    fn operands(random: usize) -> Vec<[u64; 7]> {
        let mut v = vec![
            [0; 7],
            add_small(&[0; 7], 1),
            add_small(&[0; 7], 2),
            add_small(&P, u64::MAX), // p - 1, wrapped
            P,
            add_small(&P, 1),
            add_small(&P, 2),
            add_small(&P, 1 << 32),
            [u64::MAX; 7],
            [
                u64::MAX - 1,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
                u64::MAX,
            ],
            [0, 0, 0, 1 << 32, 0, 0, 0],
            [u64::MAX, u64::MAX, u64::MAX, 0xffff_ffff, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 1 << 63],
            [0, 0, 0, 0xffff_ffff_0000_0000, u64::MAX, u64::MAX, u64::MAX],
        ];
        // p - 1 computed directly (the wrap above is p + 2^64 - 1).
        v[3] = [
            u64::MAX - 1,
            u64::MAX,
            u64::MAX,
            0xffff_fffe_ffff_ffff,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        ];
        for i in 0..7 {
            let mut w = [0u64; 7];
            w[i] = u64::MAX;
            v.push(w);
        }
        let mut s = 0x5851_f42d_4c95_7f2du64;
        for _ in 0..random {
            let mut w = [0u64; 7];
            for x in w.iter_mut() {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                *x = s;
            }
            v.push(w);
        }
        v
    }

    fn canon(w: &[u64; 7]) -> [u8; 56] {
        to_fe(w).to_bytes()
    }

    /// The kernels' product and square agree with the portable field's in
    /// every pairing of 300 operands, extremes among them.
    #[test]
    fn the_kernels_agree_with_the_portable_field() {
        if !available() {
            return;
        }
        let ops = operands(279);
        let fes: Vec<Fe> = ops.iter().map(to_fe).collect();
        for (a, fa) in ops.iter().zip(fes.iter()) {
            // SAFETY: available() said yes.
            let s = unsafe { probes_mul::sqr(a) };
            assert_eq!(canon(&s), fa.square().to_bytes(), "square of {a:x?}");
            for (b, fb) in ops.iter().zip(fes.iter()) {
                // SAFETY: as above.
                let m = unsafe { probes_mul::mul(a, b) };
                assert_eq!(canon(&m), fa.mul(fb).to_bytes(), "{a:x?} * {b:x?}");
            }
        }
    }

    /// The test's own access to the field kernels, without `ct-probes`.
    mod probes_mul {
        use super::super::kernels;

        /// # Safety
        ///
        /// The CPU must support BMI2 and ADX.
        pub unsafe fn mul(a: &[u64; 7], b: &[u64; 7]) -> [u64; 7] {
            let mut o = [0u64; 7];
            // SAFETY: the caller checked the CPU.
            unsafe { kernels::p448_mul(&mut o, a, b) };
            o
        }

        /// # Safety
        ///
        /// The CPU must support BMI2 and ADX.
        pub unsafe fn sqr(a: &[u64; 7]) -> [u64; 7] {
            let mut o = [0u64; 7];
            // SAFETY: the caller checked the CPU.
            unsafe { kernels::p448_sqr(&mut o, a) };
            o
        }
    }

    /// The conversion to limbs keeps the value.
    #[test]
    fn to_fe_keeps_the_value() {
        for w in operands(20) {
            let fe = to_fe(&w);
            // Every limb below 2^56, and the limbs spell the same bytes.
            let mut b = [0u8; 56];
            for (i, x) in w.iter().enumerate() {
                b[8 * i..8 * i + 8].copy_from_slice(&x.to_le_bytes());
            }
            for (i, l) in fe.0.iter().enumerate() {
                assert!(*l < 1 << 56);
                assert_eq!(&l.to_le_bytes()[..7], &b[7 * i..7 * i + 7]);
            }
        }
    }

    /// The mask is all ones for 1 and zero for 0.
    #[test]
    fn mask_is_the_negation() {
        assert_eq!(mask(0), 0);
        assert_eq!(mask(1), u64::MAX);
    }
}
