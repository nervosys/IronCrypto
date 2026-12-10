//! P-521's variable-base scalar multiplications on a second form of its
//! field: nine limbs of 58 bits, the top one 57, unsaturated.
//!
//! `Fp` is canonical Montgomery residues in nine full words, and every
//! multiplication runs nine serial carry chains through `mul_wide` before
//! the Mersenne fold. Here a limb holds 58 bits in 64, so a product is 81
//! independent 128-bit products summed by column -- `2^522 = 2 mod p`, so a
//! column past the top folds back doubled -- and one carry pass at the end;
//! a sum or difference needs no carry at all until the next product. That is
//! the shape the compiler can schedule, and the one the serial chains of the
//! saturated form deny it.
//!
//! Only [`mul_scalar`] (`Point::mul_scalar`, which ECDH runs: constant
//! time) and [`mul_double_vartime`] (verification's joint chain: variable
//! time, on public values) use it. Each converts into this form once and
//! back once: since `2^576 = 2^55 mod p`, a Montgomery residue is the plain
//! value rotated left by 55 bits within 521, and the conversion is that
//! rotation, a permutation of bits that maps canonical values to canonical
//! values. The digits, the multiples, the doublings and the formulas are
//! the generic code's, in this field's operations; the one difference is
//! that [`mul_scalar`]'s multiples are made affine once, so each digit's
//! addition is mixed.
//!
//! # Bounds
//!
//! A value is *tight* when limbs 0 and 2 to 7 are below `2^58`, limb 1 is
//! below `2^59` and limb 8 below `2^57`: what [`Fe::mul`], [`Fe::square`],
//! [`Fe::sub`], [`Fe::scale`] and [`Fe::neg`] return. [`Fe::add`] returns
//! the limbwise sum of two tight values, every limb below `2^60`, and may
//! only feed a multiplication or a square. A product accepts any limbs below
//! `2^61`: a column is at most nine terms of `2^61 * 2^62`, under `2^127`.

use super::arith::{Encoded, Field, ScanMasks, Secret};
use super::gentable::{digit_count, WIDTH};
use super::point::{AffinePoint, Point};
use crate::p521::{Fn, Fp, P521};

// The doubling and the mixed addition on MULX/ADCX/ADOX, each one block of
// assembly, where the CPU has BMI2 and ADX; the gates are `crate::fe64`'s.
#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
pub(crate) mod adx;

// Four-lane AVX-512 IFMA P-521 scalar multiplication (11 limbs at radix 2^52
// in ymm0..ymm15, zero opmask registers, zero spills).
#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
pub(crate) mod ifma;

const M58: u64 = (1 << 58) - 1;
const M57: u64 = (1 << 57) - 1;

/// `4p` as limbs: each one at least `2^59`, every tight limb's bound, so
/// `a + 4p - b` stays nonnegative limb by limb for tight `b`.
const P4: [u64; 9] = [
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M58,
    4 * M57,
];

/// An element of the field in nine limbs at radix `2^58`; see the module
/// for the bounds each operation keeps.
#[derive(Clone, Copy)]
pub(crate) struct Fe(pub(crate) [u64; 9]);

#[inline(always)]
fn m(a: u64, b: u64) -> u128 {
    u128::from(a) * u128::from(b)
}

impl Fe {
    pub(crate) const ZERO: Fe = Fe([0; 9]);
    pub(crate) const ONE: Fe = Fe([1, 0, 0, 0, 0, 0, 0, 0, 0]);

    /// One carry pass over limbs below `2^63`, the top folded into limb 0
    /// (`2^521 = 1`): tight.
    #[inline(always)]
    fn carry(mut l: [u64; 9]) -> Fe {
        for k in 0..8 {
            l[k + 1] += l[k] >> 58;
            l[k] &= M58;
        }
        let top = l[8] >> 57;
        l[8] &= M57;
        l[0] += top;
        l[1] += l[0] >> 58;
        l[0] &= M58;
        Fe(l)
    }

    /// The carry pass over nine columns below `2^127`: tight. The top
    /// carry is below `2^71`, so limb 1 gains less than `2^13`.
    #[inline(always)]
    fn carry_wide(mut c: [u128; 9]) -> Fe {
        for k in 0..8 {
            c[k + 1] += c[k] >> 58;
        }
        let mut l = [0u64; 9];
        for k in 0..8 {
            l[k] = (c[k] as u64) & M58;
        }
        l[8] = (c[8] as u64) & M57;
        let c0 = u128::from(l[0]) + (c[8] >> 57);
        l[0] = (c0 as u64) & M58;
        l[1] += (c0 >> 58) as u64;
        Fe(l)
    }

    /// `self * b`, for limbs below `2^61`: tight.
    #[inline(always)]
    pub(crate) fn mul(&self, b: &Fe) -> Fe {
        let (a, b) = (&self.0, &b.0);
        // Column k + 9 is 2^522 = 2 times column k: those terms take b
        // doubled. Written out, so the compiled code is straight-line.
        let b2 = [
            0,
            b[1] << 1,
            b[2] << 1,
            b[3] << 1,
            b[4] << 1,
            b[5] << 1,
            b[6] << 1,
            b[7] << 1,
            b[8] << 1,
        ];
        #[rustfmt::skip]
        let c = [
            m(a[0], b[0]) + m(a[1], b2[8]) + m(a[2], b2[7]) + m(a[3], b2[6]) + m(a[4], b2[5]) + m(a[5], b2[4]) + m(a[6], b2[3]) + m(a[7], b2[2]) + m(a[8], b2[1]),
            m(a[0], b[1]) + m(a[1], b[0]) + m(a[2], b2[8]) + m(a[3], b2[7]) + m(a[4], b2[6]) + m(a[5], b2[5]) + m(a[6], b2[4]) + m(a[7], b2[3]) + m(a[8], b2[2]),
            m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + m(a[3], b2[8]) + m(a[4], b2[7]) + m(a[5], b2[6]) + m(a[6], b2[5]) + m(a[7], b2[4]) + m(a[8], b2[3]),
            m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + m(a[4], b2[8]) + m(a[5], b2[7]) + m(a[6], b2[6]) + m(a[7], b2[5]) + m(a[8], b2[4]),
            m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]) + m(a[5], b2[8]) + m(a[6], b2[7]) + m(a[7], b2[6]) + m(a[8], b2[5]),
            m(a[0], b[5]) + m(a[1], b[4]) + m(a[2], b[3]) + m(a[3], b[2]) + m(a[4], b[1]) + m(a[5], b[0]) + m(a[6], b2[8]) + m(a[7], b2[7]) + m(a[8], b2[6]),
            m(a[0], b[6]) + m(a[1], b[5]) + m(a[2], b[4]) + m(a[3], b[3]) + m(a[4], b[2]) + m(a[5], b[1]) + m(a[6], b[0]) + m(a[7], b2[8]) + m(a[8], b2[7]),
            m(a[0], b[7]) + m(a[1], b[6]) + m(a[2], b[5]) + m(a[3], b[4]) + m(a[4], b[3]) + m(a[5], b[2]) + m(a[6], b[1]) + m(a[7], b[0]) + m(a[8], b2[8]),
            m(a[0], b[8]) + m(a[1], b[7]) + m(a[2], b[6]) + m(a[3], b[5]) + m(a[4], b[4]) + m(a[5], b[3]) + m(a[6], b[2]) + m(a[7], b[1]) + m(a[8], b[0]),
        ];
        Self::carry_wide(c)
    }

    /// `self^2`, for limbs below `2^61`: tight. 45 products against 81.
    #[inline(always)]
    pub(crate) fn square(&self) -> Fe {
        let a = &self.0;
        // Each cross product once, against a doubled factor; a column past
        // the top folds back doubled again.
        let d = [
            a[0] << 1,
            a[1] << 1,
            a[2] << 1,
            a[3] << 1,
            a[4] << 1,
            a[5] << 1,
            a[6] << 1,
            a[7] << 1,
            a[8] << 1,
        ];
        #[rustfmt::skip]
        let c = [
            m(a[0], a[0]) + m(d[1], d[8]) + m(d[2], d[7]) + m(d[3], d[6]) + m(d[4], d[5]),
            m(d[0], a[1]) + m(d[2], d[8]) + m(d[3], d[7]) + m(d[4], d[6]) + m(a[5], d[5]),
            m(d[0], a[2]) + m(a[1], a[1]) + m(d[3], d[8]) + m(d[4], d[7]) + m(d[5], d[6]),
            m(d[0], a[3]) + m(d[1], a[2]) + m(d[4], d[8]) + m(d[5], d[7]) + m(a[6], d[6]),
            m(d[0], a[4]) + m(d[1], a[3]) + m(a[2], a[2]) + m(d[5], d[8]) + m(d[6], d[7]),
            m(d[0], a[5]) + m(d[1], a[4]) + m(d[2], a[3]) + m(d[6], d[8]) + m(a[7], d[7]),
            m(d[0], a[6]) + m(d[1], a[5]) + m(d[2], a[4]) + m(a[3], a[3]) + m(d[7], d[8]),
            m(d[0], a[7]) + m(d[1], a[6]) + m(d[2], a[5]) + m(d[3], a[4]) + m(a[8], d[8]),
            m(d[0], a[8]) + m(d[1], a[7]) + m(d[2], a[6]) + m(d[3], a[5]) + m(a[4], a[4]),
        ];
        Self::carry_wide(c)
    }

    /// `self + b`, uncarried: only for a multiplication or a square.
    #[inline(always)]
    pub(crate) fn add(&self, b: &Fe) -> Fe {
        let mut l = [0u64; 9];
        for (i, li) in l.iter_mut().enumerate() {
            *li = self.0[i] + b.0[i];
        }
        Fe(l)
    }

    /// `self - b`, for tight `self` and `b`: tight.
    #[inline(always)]
    pub(crate) fn sub(&self, b: &Fe) -> Fe {
        let mut l = [0u64; 9];
        for (i, li) in l.iter_mut().enumerate() {
            *li = self.0[i] + P4[i] - b.0[i];
        }
        Self::carry(l)
    }

    /// `-self`, for tight `self`: tight.
    #[inline(always)]
    pub(crate) fn neg(&self) -> Fe {
        Fe::ZERO.sub(self)
    }

    /// `k * self` for tight `self` and `k` at most 8: tight.
    #[inline(always)]
    pub(crate) fn scale(&self, k: u64) -> Fe {
        let mut l = [0u64; 9];
        for (i, li) in l.iter_mut().enumerate() {
            *li = self.0[i] * k;
        }
        Self::carry(l)
    }

    /// The canonical value as nine words, for a tight `self`.
    pub(crate) fn to_words(self) -> [u64; 9] {
        // The integer the limbs spell, below 2^522: limb 1 may exceed 58
        // bits, so the limbs are added at their offsets, not or-ed.
        let mut w = [0u64; 9];
        let mut acc = 0u128;
        let mut bits = 0u32;
        let mut o = 0;
        for limb in self.0 {
            acc += u128::from(limb) << bits;
            bits += 58;
            if bits >= 64 {
                w[o] = acc as u64;
                acc >>= 64;
                bits -= 64;
                o += 1;
            }
        }
        // 9 * 58 = 522 bits: eight words written, the rest in acc.
        w[8] = acc as u64;
        // Fold at 2^521 = 1; the high part is at most 1 more after.
        let hi = w[8] >> 9;
        w[8] &= 0x1ff;
        let mut c = hi;
        for x in w.iter_mut() {
            let (s, o1) = x.overflowing_add(c);
            *x = s;
            c = u64::from(o1);
        }
        // Now below 2^521 + 1. Subtract p where the value is at least p:
        // v + 1 reaches 2^521 exactly then, and (v + 1) mod 2^521 = v - p.
        let mut u = [0u64; 9];
        let mut c = 1u64;
        for (ui, x) in u.iter_mut().zip(w.iter()) {
            let (s, o1) = x.overflowing_add(c);
            *ui = s;
            c = u64::from(o1);
        }
        let reduce = core::hint::black_box((u[8] >> 9).wrapping_neg());
        u[8] &= 0x1ff;
        let mut out = [0u64; 9];
        for i in 0..9 {
            out[i] = (u[i] & reduce) | (w[i] & !reduce);
        }
        out
    }

    /// Nine canonical words, as limbs.
    pub(crate) fn from_words(w: &[u64; 9]) -> Fe {
        let mut l = [0u64; 9];
        for (k, lk) in l.iter_mut().enumerate() {
            let bit = 58 * k;
            let (q, r) = (bit / 64, bit % 64);
            let mut v = w[q] >> r;
            if r > 6 {
                v |= w[q + 1] << (64 - r);
            }
            *lk = v & if k < 8 { M58 } else { M57 };
        }
        Fe(l)
    }

    /// `Fp`'s residue `v * 2^576 = v * 2^55` as the value `v`: the 521 bits
    /// rotated right by 55.
    pub(crate) fn from_fp(x: &Fp) -> Fe {
        Fe::from_words(&fp_to_words(x))
    }

    /// Back to `Fp`'s form, canonical: rotated left by 55.
    pub(crate) fn to_fp(self) -> Fp {
        words_to_fp(&self.to_words())
    }

    /// All ones when the value is zero modulo p, without a barrier.
    #[inline(always)]
    fn zero_mask(&self) -> u64 {
        let acc = self.to_words().iter().fold(0, |a, w| a | w);
        ((acc | acc.wrapping_neg()) >> 63).wrapping_sub(1)
    }

    #[inline(always)]
    fn select_mask(mask: u64, a: &Fe, b: &Fe) -> Fe {
        let mut l = [0u64; 9];
        for (i, li) in l.iter_mut().enumerate() {
            *li = (a.0[i] & mask) | (b.0[i] & !mask);
        }
        Fe(l)
    }
}

/// `Fp`'s residue `v * 2^576 = v * 2^55` as canonical plain words `v`: the
/// 521 bits rotated right by 55.
#[inline(always)]
pub(super) fn fp_to_words(x: &Fp) -> [u64; 9] {
    let w = &x.0;
    let mut v = [0u64; 9];
    for i in 0..8 {
        v[i] = (w[i] >> 55) | (w[i + 1] << 9);
    }
    v[8] = w[8] >> 55;
    let low = w[0] & ((1 << 55) - 1);
    // Bits 466 to 520: word 7 from bit 18, then word 8.
    v[7] |= low << 18;
    v[8] |= low >> 46;
    v
}

/// Canonical plain words `v` (< p) back to `Fp`'s Montgomery form: rotated
/// left by 55 within 521 bits.
#[inline(always)]
pub(super) fn words_to_fp(v: &[u64; 9]) -> Fp {
    let mut w = [0u64; 9];
    w[0] = v[0] << 55;
    for i in 1..9 {
        w[i] = (v[i] << 55) | (v[i - 1] >> 9);
    }
    w[8] &= 0x1ff;
    // Bits 466 and up of v come round to the bottom.
    w[0] |= (v[7] >> 18) | (v[8] << 46);
    Fp(w)
}

/// A point in Jacobian coordinates over [`Fe`], every coordinate tight.
#[derive(Clone, Copy)]
pub(crate) struct Jac {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl Jac {
    fn from_point(p: &Point<P521>) -> Jac {
        Jac {
            x: Fe::from_fp(&p.x()),
            y: Fe::from_fp(&p.y()),
            z: Fe::from_fp(&p.z()),
        }
    }

    fn to_point(self) -> Point<P521> {
        Point::from_coordinates(self.x.to_fp(), self.y.to_fp(), self.z.to_fp())
    }

    /// `Point::double_formula` (`dbl-2001-b`, `a = -3`), operation for
    /// operation.
    #[inline(never)]
    fn double(&self) -> Jac {
        self.double_formula()
    }

    /// [`Jac::double`] in place, out of line, a coordinate at a time: the
    /// constant-time loop's form, which moves no point whole.
    #[inline(never)]
    fn double_assign(&mut self) {
        let d = self.double_formula();
        self.x = d.x;
        self.y = d.y;
        self.z = d.z;
    }

    #[inline(always)]
    fn double_formula(&self) -> Jac {
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(&gamma);
        let alpha = self.x.sub(&delta).mul(&self.x.add(&delta)).scale(3);
        let beta4 = beta.scale(4);
        let beta8 = beta.scale(8);
        let x3 = alpha.square().sub(&beta8);
        let z3 = self.y.add(&self.z).square().sub(&gamma).sub(&delta);
        let y3 = alpha.mul(&beta4.sub(&x3)).sub(&gamma.square().scale(8));
        Jac {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `Point::add_formula_generic` (`add-2007-bl`), with `h` and `r`.
    #[inline(never)]
    fn add_formula(&self, o: &Jac) -> (Jac, Fe, Fe) {
        let z1z1 = self.z.square();
        let z2z2 = o.z.square();
        let u1 = self.x.mul(&z2z2);
        let u2 = o.x.mul(&z1z1);
        let s1 = self.y.mul(&o.z).mul(&z2z2);
        let s2 = o.y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&u1);
        let r = s2.sub(&s1).scale(2);
        let i = h.scale(2).square();
        let j = h.mul(&i);
        let v = u1.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.scale(2));
        let y3 = r.mul(&v.sub(&x3)).sub(&s1.mul(&j).scale(2));
        let z3 = self.z.add(&o.z).square().sub(&z1z1).sub(&z2z2).mul(&h);
        (
            Jac {
                x: x3,
                y: y3,
                z: z3,
            },
            h,
            r,
        )
    }

    /// `Point::add_affine_formula_generic`, with `h` and `r`.
    #[inline(never)]
    fn add_affine_formula(&self, x2: &Fe, y2: &Fe) -> (Jac, Fe, Fe) {
        let z1z1 = self.z.square();
        let u2 = x2.mul(&z1z1);
        let s2 = y2.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let hh = h.square();
        let i = hh.scale(4);
        let j = h.mul(&i);
        let r = s2.sub(&self.y).scale(2);
        let v = self.x.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.scale(2));
        let y3 = r.mul(&v.sub(&x3)).sub(&self.y.mul(&j).scale(2));
        let z3 = self.z.add(&h).square().sub(&z1z1).sub(&hh);
        (
            Jac {
                x: x3,
                y: y3,
                z: z3,
            },
            h,
            r,
        )
    }

    /// `Point::add_unequal` in place, out of line, a coordinate at a time:
    /// constant time, right when either input is the identity and for
    /// `P + (-P)`, wrong for `P + P`.
    #[inline(never)]
    fn add_unequal_assign(&mut self, o: &Jac) {
        let (sum, _, _) = self.add_formula(o);
        let [other_inf, self_inf] = core::hint::black_box([o.z.zero_mask(), self.z.zero_mask()]);
        let x = Fe::select_mask(other_inf, &self.x, &sum.x);
        let y = Fe::select_mask(other_inf, &self.y, &sum.y);
        let z = Fe::select_mask(other_inf, &self.z, &sum.z);
        self.x = Fe::select_mask(self_inf, &o.x, &x);
        self.y = Fe::select_mask(self_inf, &o.y, &y);
        self.z = Fe::select_mask(self_inf, &o.z, &z);
    }

    fn identity() -> Jac {
        Jac {
            x: Fe::ONE,
            y: Fe::ONE,
            z: Fe::ZERO,
        }
    }

    /// `Point::add_affine_vartime`: complete, branching on the cases, for
    /// public points only.
    fn add_affine_vartime(&self, x2: &Fe, y2: &Fe) -> Jac {
        if self.z.zero_mask() != 0 {
            return Jac {
                x: *x2,
                y: *y2,
                z: Fe::ONE,
            };
        }
        let (sum, h, r) = self.add_affine_formula(x2, y2);
        if h.zero_mask() != 0 {
            return if r.zero_mask() != 0 {
                self.double()
            } else {
                Jac::identity()
            };
        }
        sum
    }
}

// The constant-time loop below is written for WIDTH = 5: sixteen entries,
// and 106 digits for 66 bytes.
const _: () = assert!(WIDTH == 5 && digit_count(66, WIDTH) == 106);

/// `gentable::signed_digits_w` at five bits for P-521's 66 bytes: the same
/// digits, each in `[-16, 16)` but the top one, in `[0, 16]`. Written for
/// the compiled-code gate: every window is read at a public position as two
/// words shifted together, with no test of whether it straddles them, and
/// the top digit is outside the loop. Branch-free in the scalar.
///
/// Into the caller's slot, a [`Secret`] it wipes, and the scalar's words
/// held in one of this frame's: returned by value, the digits were copied
/// out of a frame that nothing cleared, and so were the words, and without
/// `std` an ECDSA nonce stayed in dead stack (docs/CONSTANT_TIME.md,
/// "Residue follow-ups").
fn digits5(bytes: &[u8; 66], digits: &mut [i8; 106]) {
    let mut limbs = Secret::new([0u64; 10]);
    for (i, byte) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= u64::from(*byte) << (8 * (i % 8));
    }
    let mut carry = 0i16;
    for (i, digit) in digits.iter_mut().take(105).enumerate() {
        let bit = 5 * i;
        let pair = u128::from(limbs[bit / 64]) | (u128::from(limbs[bit / 64 + 1]) << 64);
        let v = ((pair >> (bit % 64)) & 31) as i16 + carry;
        carry = (v + 16) >> 5;
        *digit = (v - (carry << 5)) as i8;
    }
    // Bits 525 to 529: the scalar's top three, and the last carry.
    digits[105] = (((limbs[8] >> 13) & 31) as i16 + carry) as i8;
}

/// `1..=16` times the base, affine, into `xs` and `ys`:
/// `gentable::Window`'s multiples, by the same doublings and incomplete
/// additions, then brought to `Z = 1` with one inversion for all sixteen
/// (Montgomery's trick), so that each digit costs a mixed addition instead
/// of a full one. The base is public (ECDH's peer key), but the inversion
/// is the constant-time one anyway.
///
/// A base at infinity has no affine multiples: every `Z` is zero, the
/// product inverts to zero, and the entries come out as `(0, 0)`, which
/// [`mul_scalar`] computes with and then discards.
#[inline(never)]
fn window(base: &Jac, xs: &mut [Fe; 16], ys: &mut [Fe; 16]) {
    let mut zs = [Fe::ONE; 16];
    let put = |t: &Jac, i: usize, xs: &mut [Fe; 16], ys: &mut [Fe; 16], zs: &mut [Fe; 16]| {
        xs[i] = t.x;
        ys[i] = t.y;
        zs[i] = t.z;
    };
    put(base, 0, xs, ys, &mut zs);
    // Entry i is (i + 1) times the base: 2k times it doubles entry k - 1,
    // and 2k + 1 times it adds the base to that, never equal to it.
    for k in 1..8 {
        let mut t = Jac {
            x: xs[k - 1],
            y: ys[k - 1],
            z: zs[k - 1],
        };
        t.double_assign();
        put(&t, 2 * k - 1, xs, ys, &mut zs);
        t.add_unequal_assign(base);
        put(&t, 2 * k, xs, ys, &mut zs);
    }
    let mut t = Jac {
        x: xs[7],
        y: ys[7],
        z: zs[7],
    };
    t.double_assign();
    put(&t, 15, xs, ys, &mut zs);

    // prefix[i] = z_0 * .. * z_i, then one inversion, then back down. The
    // loops' bodies are out of line, so that their counters stay in
    // registers.
    let mut prefix = [Fe::ONE; 16];
    prefix[0] = zs[0];
    for i in 1..16 {
        prefix[i] = mul_out(&prefix[i - 1], &zs[i]);
    }
    let mut inv = Fe::from_fp(&prefix[15].to_fp().invert());
    for i in (1..16).rev() {
        normalize(&mut inv, &prefix[i - 1], &zs[i], &mut xs[i], &mut ys[i]);
    }
    normalize(&mut inv, &Fe::ONE, &Fe::ONE, &mut xs[0], &mut ys[0]);
}

/// `a * b`, out of line.
#[inline(never)]
fn mul_out(a: &Fe, b: &Fe) -> Fe {
    a.mul(b)
}

/// One entry to `Z = 1`: with `inv` the inverse of `z_0 * .. * z_i` and
/// `prev` the product below `z_i`, `1 / z_i = inv * prev`; `(x, y)` becomes
/// `(x / z_i^2, y / z_i^3)`, and `inv` drops `z_i`.
#[inline(never)]
fn normalize(inv: &mut Fe, prev: &Fe, z: &Fe, x: &mut Fe, y: &mut Fe) {
    let zi = inv.mul(prev);
    *inv = inv.mul(z);
    let zi2 = zi.square();
    *x = x.mul(&zi2);
    *y = y.mul(&zi2.mul(&zi));
}

/// `digit * base` for `digit` in `[-16, 16]`, affine, reading every entry,
/// and all ones where the digit is zero (and the point `(0, 0)`
/// meaningless).
#[inline(never)]
fn select(xs: &[Fe; 16], ys: &[Fe; 16], digit: i8) -> (Fe, Fe, u64) {
    let negative = ((digit as u8) >> 7) as u64;
    let magnitude = ((digit as i16 ^ (digit as i16 >> 7)) - (digit as i16 >> 7)) as u8;
    let mut x = [0u64; 9];
    let mut y = [0u64; 9];
    let mut found = 0u64;
    {
        // Wiped where they are as the block ends (`ScanMasks`).
        let mut masks = ScanMasks::<16>::zeroed();
        masks.set(u32::from(magnitude), 1);
        for ((ex, ey), &mask) in xs.iter().zip(ys.iter()).zip(masks.get()) {
            for (w, l) in x.iter_mut().zip(ex.0.iter()) {
                *w |= l & mask;
            }
            for (w, l) in y.iter_mut().zip(ey.0.iter()) {
                *w |= l & mask;
            }
            found |= mask;
        }
    }
    let y = Fe(y);
    let neg = ic_core::ct::value_barrier(negative.wrapping_neg());
    (Fe(x), Fe::select_mask(neg, &y.neg(), &y), !found)
}

impl Jac {
    /// `Point::add_affine_unequal_or_keep` in place: `self + (x2, y2)`, or
    /// `self` where `keep` is all ones; right when `self` is the identity,
    /// and for `P + (-P)`, wrong for `P + P`. Constant time.
    #[inline(always)]
    fn add_affine_or_keep(&mut self, x2: &Fe, y2: &Fe, keep: u64) {
        let (sum, _, _) = self.add_affine_formula(x2, y2);
        let [self_inf, keep] = super::arith::barrier2([self.z.zero_mask(), keep]);
        let x = Fe::select_mask(self_inf, x2, &sum.x);
        let y = Fe::select_mask(self_inf, y2, &sum.y);
        let z = Fe::select_mask(self_inf, &Fe::ONE, &sum.z);
        self.x = Fe::select_mask(keep, &self.x, &x);
        self.y = Fe::select_mask(keep, &self.y, &y);
        self.z = Fe::select_mask(keep, &self.z, &z);
    }

    /// One digit's addition: the entry read, then the mixed addition.
    #[inline(never)]
    fn add_digit(&mut self, xs: &[Fe; 16], ys: &[Fe; 16], digit: i8) {
        let (x, y, zero) = select(xs, ys, digit);
        self.add_affine_or_keep(&x, &y, zero);
    }

    /// One digit of the loop: five doublings, then the digit's addition.
    /// Out of line so that the loop over the digits keeps its counter in a
    /// register.
    #[inline(never)]
    fn step(&mut self, xs: &[Fe; 16], ys: &[Fe; 16], digit: i8) {
        for _ in 0..WIDTH {
            self.double_assign();
        }
        self.add_digit(xs, ys, digit);
    }
}

/// `Point::mul_scalar_generic` on this field: the same signed digits and
/// the same multiples, the same doublings, an incomplete addition per digit
/// as there (mixed here, the window being affine), and the same complete
/// addition at the end, done on `Point` after converting back. Constant
/// time: the digits only reach [`select`]'s masks.
///
/// The scalar's encoding is held in a [`Secret`]: a temporary, it was left
/// in this frame, the whole ECDSA nonce without `std`.
pub(crate) fn mul_scalar(p: &Point<P521>, scalar: &Fn) -> Point<P521> {
    let bytes = Secret::new(Encoded(scalar.to_bytes()));
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(r) = ifma::mul_scalar_bytes(p, &bytes.0) {
        return r;
    }
    mul_scalar_bytes(p, &bytes.0)
}

/// [`mul_scalar`] from the scalar's 66 bytes, big-endian, on the fastest
/// form of the field this CPU runs: `adx`'s blocks take the same steps in
/// the same order, and the tests hold the two to the same answers.
///
/// Out of line so its fallback frames do not inflate [`mul_scalar`]'s stack
/// frame when `ifma::mul_scalar_bytes` handles the call.
#[inline(never)]
fn mul_scalar_bytes(p: &Point<P521>, scalar: &[u8; 66]) -> Point<P521> {
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(r) = adx::mul_scalar_bytes(p, scalar) {
        return r;
    }
    mul_scalar_bytes_portable(p, scalar)
}

/// [`mul_scalar_bytes`] on the portable field.
fn mul_scalar_bytes_portable(p: &Point<P521>, scalar: &[u8; 66]) -> Point<P521> {
    let mut digits = Secret::new([0i8; 106]);
    digits5(scalar, &mut digits);
    let base = Jac::from_point(p);
    let mut xs = [Fe::ONE; 16];
    let mut ys = [Fe::ONE; 16];
    window(&base, &mut xs, &mut ys);

    let mut acc = Jac::identity();
    acc.add_digit(&xs, &ys, digits[105]);
    for digit in digits[1..105].iter().rev() {
        acc.step(&xs, &ys, *digit);
    }
    for _ in 0..WIDTH {
        acc.double_assign();
    }
    let (x, y, zero) = select(&xs, &ys, digits[0]);
    let z = Fe::select_mask(ic_core::ct::value_barrier(zero), &Fe::ZERO, &Fe::ONE);
    let last = Jac { x, y, z }.to_point();
    let mut out = acc.to_point().add(&last);
    // A base at infinity: the window was meaningless, the answer is too.
    Point::cmov(&mut out, &Point::identity(), p.is_identity());
    out
}

/// Recode a canonical 521-bit P-521 scalar (big-endian 66 bytes, below 2^521)
/// into 87 six-bit signed digits: `digits[0..86]` in `[-32, 31]` and
/// `digits[86]` in `[0, 32]`. Branch-free in the scalar.
///
/// Since every canonical P-521 scalar has its top seven bits zero, bit 516
/// through 520 is five bits (`0..=31`), so adding the carry from digit 85
/// stays in `[0, 32]`, which fits window 86's 32-entry table without needing
/// windows 87 or 88.
#[cfg(any(feature = "std", feature = "ct-probes"))]
pub(super) fn digits6_p521(bytes: &[u8; 66], digits: &mut [i8; 87]) {
    let mut limbs = Secret::new([0u64; 10]);
    for (i, byte) in bytes.iter().rev().enumerate() {
        limbs[i / 8] |= u64::from(*byte) << (8 * (i % 8));
    }
    let mut carry = 0i16;
    for (i, digit) in digits.iter_mut().take(86).enumerate() {
        let bit = 6 * i;
        let (word, shift) = (bit / 64, bit % 64);
        let lo = limbs[word] >> shift;
        let hi = (limbs[word + 1] << 1) << (63 - shift);
        let v = ((lo | hi) & 63) as i16 + carry;
        carry = (v + 32) >> 6;
        *digit = (v - (carry << 6)) as i8;
    }
    digits[86] = (((limbs[8] >> 4) & 63) as i16 + carry) as i8;
}

/// `scalar * G` over P-521's 32-entry generator table, constant time: on the
/// MULX/ADX mixed-addition kernel where the CPU has BMI2 and ADX, else on
/// the 58-bit unsaturated field.
#[cfg(feature = "std")]
pub(crate) fn table_mul<const E: usize>(
    windows: &super::gentable::Windows<P521, E>,
    scalar: &Fn,
) -> Option<Point<P521>> {
    if E != 32 {
        return None;
    }
    // SAFETY-free length check: `E == 32` is P-521's generator table, so
    // `windows` has `digit_count(66, 6) == 89 >= 87` slots.
    if windows.len() < 87 {
        return None;
    }
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(p) = adx::table_mul(windows, scalar) {
        return Some(p);
    }
    Some(table_mul_portable(windows, scalar))
}

/// [`table_mul`] on the 58-bit unsaturated field (`Fe`), for 64-bit targets
/// without BMI2 and ADX.
#[cfg(feature = "std")]
fn table_mul_portable<const E: usize>(
    windows: &super::gentable::Windows<P521, E>,
    scalar: &Fn,
) -> Point<P521> {
    let bytes = Secret::new(Encoded(scalar.to_bytes()));
    let mut digits = Secret::new([0i8; 87]);
    digits6_p521(&bytes.0, &mut digits);
    let mut xy = Secret::new(AffinePoint::<P521> {
        x: Fp::ZERO,
        y: Fp::ZERO,
    });
    let mut acc = Jac::identity();
    for (i, &digit) in digits.iter().enumerate().take(86) {
        super::gentable::window(windows, i).select_into(digit, &mut xy);
        let zero = (u64::from(digit as u8).wrapping_sub(1) >> 63).wrapping_neg();
        let x = Fe::from_fp(&xy.x);
        let y = Fe::from_fp(&xy.y);
        acc.add_affine_or_keep(&x, &y, zero);
    }
    let acc = acc.to_point();
    super::gentable::window(windows, 86).add_to(&acc, digits[86], true, &mut xy)
}

/// `verify::joint_vartime` on this field. **Variable time**: it branches
/// on the digits and on the points, so it is for verification's public
/// values only.
pub(crate) fn mul_double_vartime(
    g: &[AffinePoint<P521>],
    q: &[AffinePoint<P521>],
    g_naf: &[i16],
    q_naf: &[i16],
) -> Option<Point<P521>> {
    if g.len() > 64 || q.len() > 64 || g_naf.len() != q_naf.len() {
        return None;
    }
    // The tables in this form, converted once each per call.
    let convert = |t: &[AffinePoint<P521>], out: &mut [(Fe, Fe)]| {
        for (o, e) in out.iter_mut().zip(t) {
            *o = (Fe::from_fp(&e.x), Fe::from_fp(&e.y));
        }
    };
    let mut gt = [(Fe::ZERO, Fe::ZERO); 64];
    let mut qt = [(Fe::ZERO, Fe::ZERO); 64];
    let (gn, qn) = (g.len(), q.len());
    convert(&g[..gn], &mut gt[..gn]);
    convert(&q[..qn], &mut qt[..qn]);
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(r) = adx::joint(&gt[..gn], &qt[..qn], g_naf, q_naf) {
        return Some(r);
    }
    Some(joint_portable(&gt[..gn], &qt[..qn], g_naf, q_naf))
}

/// [`mul_double_vartime`]'s chain on the portable field, over the converted
/// tables. **Variable time**, as that.
fn joint_portable(gt: &[(Fe, Fe)], qt: &[(Fe, Fe)], g_naf: &[i16], q_naf: &[i16]) -> Point<P521> {
    let mut acc = Jac::identity();
    let mut started = false;
    for i in (0..g_naf.len()).rev() {
        if started {
            acc = acc.double();
        }
        for (naf, table) in [(g_naf, gt), (q_naf, qt)] {
            let digit = naf[i];
            if digit != 0 {
                let Some(&(x, y)) = table.get((digit.unsigned_abs() >> 1) as usize) else {
                    continue;
                };
                let y = if digit > 0 { y } else { y.neg() };
                acc = acc.add_affine_vartime(&x, &y);
                started = true;
            }
        }
    }
    acc.to_point()
}

/// Words in and out, for the compiled-code gate (`scripts/check-ct.py`):
/// the field's product and square on limbs, a doubling and a mixed addition
/// on limbs, and the whole constant-time multiplication on `Fp`'s words.
#[cfg(feature = "ct-probes")]
pub(crate) mod probes {
    use super::{Fe, Jac, Point, P521};
    use crate::p521::Fp;

    fn jac(p: &[[u64; 9]; 3]) -> Jac {
        Jac {
            x: Fe(p[0]),
            y: Fe(p[1]),
            z: Fe(p[2]),
        }
    }

    pub(crate) fn mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
        Fe(*a).mul(&Fe(*b)).0
    }

    pub(crate) fn square(a: &[u64; 9]) -> [u64; 9] {
        Fe(*a).square().0
    }

    pub(crate) fn double(p: &[[u64; 9]; 3]) -> [[u64; 9]; 3] {
        let mut r = jac(p);
        r.double_assign();
        [r.x.0, r.y.0, r.z.0]
    }

    pub(crate) fn add_affine(p: &[[u64; 9]; 3], q: &[[u64; 9]; 2], keep: u64) -> [[u64; 9]; 3] {
        let mut r = jac(p);
        r.add_affine_or_keep(&Fe(q[0]), &Fe(q[1]), keep);
        [r.x.0, r.y.0, r.z.0]
    }

    pub(crate) fn mul_scalar(p: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
        let p = Point::<P521>::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]));
        let r = super::mul_scalar_bytes_portable(&p, k);
        [r.x().0, r.y().0, r.z().0]
    }

    pub(crate) fn digits6(bytes: &[u8; 66], digits: &mut [i8; 87]) {
        super::digits6_p521(bytes, digits);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::gentable::signed_digits_w;
    use crate::nist::point::Curve;

    /// SplitMix64, for operands.
    fn next(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    const P: [u64; 9] = [
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        0x1ff,
    ];

    /// Limb vectors at and around every bound the module states, as `Fe`,
    /// with the value `Fp` gives them (from the canonical words of the
    /// limbs' integer modulo p, computed independently by `to_words`'s
    /// arithmetic in `Fp` terms: the sum of `limb * 2^(58k)`).
    fn operands() -> std::vec::Vec<Fe> {
        let mut v = std::vec::Vec::new();
        v.push(Fe::ZERO);
        v.push(Fe::ONE);
        // p and p - 1 as limbs, and p + 1 (non-canonical forms of 0 and 1).
        let p = Fe::from_words(&P);
        v.push(p);
        let mut pm1 = p;
        pm1.0[0] -= 1;
        v.push(pm1);
        let mut pp1 = p;
        pp1.0[0] += 1;
        v.push(pp1);
        // Every limb at the tight bound, at 2^58 - 1, at 2^58, and 2^57.
        let mut t = [M58; 9];
        t[1] = (1 << 59) - 1;
        t[8] = M57;
        v.push(Fe(t));
        v.push(Fe([M58, M58, M58, M58, M58, M58, M58, M58, M57]));
        v.push(Fe([
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 58,
            1 << 56,
        ]));
        v.push(Fe([1 << 57; 9]));
        // Each limb at its bound alone.
        for k in 0..9 {
            let mut l = [0u64; 9];
            l[k] = t[k];
            v.push(Fe(l));
        }
        // 2^520 and 2^521 - 2^k edges as words.
        let mut w = [0u64; 9];
        w[8] = 0x100;
        v.push(Fe::from_words(&w));
        // Random tight values, including limb 1 above 2^58.
        let mut s = 0x5eed_0521;
        for _ in 0..200 {
            let mut l = [0u64; 9];
            for (k, x) in l.iter_mut().enumerate() {
                *x = next(&mut s) & t[k];
            }
            v.push(Fe(l));
        }
        // Random canonical values through the conversion.
        for _ in 0..60 {
            let mut w = [0u64; 9];
            for x in w.iter_mut() {
                *x = next(&mut s);
            }
            w[8] &= 0x1ff;
            if w == P {
                continue;
            }
            v.push(Fe::from_words(&w));
        }
        v
    }

    /// The `Fp` value of limbs, by `Fp` arithmetic alone: the sum of
    /// `limb * 2^(58k)`, each power built by doubling.
    fn fp_of(a: &Fe) -> Fp {
        let mut acc = Fp::ZERO;
        let mut pow = Fp::ONE;
        let two58 = {
            let mut t = Fp::ONE;
            for _ in 0..58 {
                t = t.add(&t);
            }
            t
        };
        for limb in a.0 {
            // As two 32-bit halves, so each is a small integer for to_mont.
            let lo = Fp::to_mont([limb & ((1 << 32) - 1), 0, 0, 0, 0, 0, 0, 0, 0]);
            let hi = Fp::to_mont([limb >> 32, 0, 0, 0, 0, 0, 0, 0, 0]);
            let two32 = Fp::to_mont([1 << 32, 0, 0, 0, 0, 0, 0, 0, 0]);
            acc = acc.add(&lo.add(&hi.mul(&two32)).mul(&pow));
            pow = pow.mul(&two58);
        }
        acc
    }

    fn tight(a: &Fe) -> bool {
        let l = &a.0;
        (0..9).all(|k| match k {
            1 => l[k] < 1 << 59,
            8 => l[k] < 1 << 57,
            _ => l[k] < 1 << 58,
        })
    }

    /// The new field against `Fp` in every pairing of ~280 operands: the
    /// product, the square, the uncarried sum into a product, the
    /// difference, the negation, the small multiples, and the conversions
    /// both ways, with every result checked tight.
    #[test]
    fn the_58_bit_field_agrees_with_fp() {
        let ops = operands();
        let fps: std::vec::Vec<Fp> = ops.iter().map(fp_of).collect();
        for (a, fa) in ops.iter().zip(&fps) {
            // Conversions: the limbs' value round-trips through Fp's form.
            assert_eq!(a.to_fp(), *fa, "to_fp");
            let back = Fe::from_fp(fa);
            assert!(tight(&back));
            assert_eq!(back.to_fp(), *fa, "from_fp");
            assert_eq!(a.to_words(), back.to_words(), "canonical words");
            let sq = a.square();
            assert!(tight(&sq), "square bound");
            assert_eq!(sq.to_fp(), fa.square(), "square");
            assert_eq!(a.neg().to_fp(), fa.neg(), "neg");
            assert!(tight(&a.neg()));
            for k in 1..=8u64 {
                let s = a.scale(k);
                assert!(tight(&s));
                let mut e = Fp::ZERO;
                for _ in 0..k {
                    e = e.add(fa);
                }
                assert_eq!(s.to_fp(), e, "scale {k}");
            }
            assert_eq!(a.zero_mask() == u64::MAX, fa.is_zero().into(), "zero");
            for (b, fb) in ops.iter().zip(&fps) {
                let p = a.mul(b);
                assert!(tight(&p), "mul bound");
                assert_eq!(p.to_fp(), fa.mul(fb), "mul");
                let d = a.sub(b);
                assert!(tight(&d), "sub bound");
                assert_eq!(d.to_fp(), fa.sub(fb), "sub");
                let s = a.add(b);
                assert_eq!(s.mul(&s).to_fp(), fa.add(fb).square(), "sum into mul");
                assert_eq!(s.square().to_fp(), fa.add(fb).square(), "sum into square");
            }
        }
    }

    /// Scalars: the edges and pseudo-random ones.
    fn scalars() -> std::vec::Vec<Fn> {
        let mut out = std::vec![Fn::ZERO, Fn::ONE, Fn::ONE.add(&Fn::ONE)];
        out.push(Fn::ZERO.sub(&Fn::ONE));
        out.push(Fn::ZERO.sub(&Fn::ONE).sub(&Fn::ONE));
        let mut s = 0x0521_5ca1;
        for i in 0..24 {
            let mut b = [0u8; 66];
            for x in b.iter_mut() {
                *x = next(&mut s) as u8;
            }
            if i % 3 == 0 {
                // Runs of equal digits.
                b[10..40].fill(0xff);
            }
            out.push(P521::scalar_reduce_slice(&b));
        }
        out
    }

    #[test]
    fn digits5_are_the_generic_recoding() {
        for k in scalars() {
            let b = k.to_bytes();
            let generic = signed_digits_w(&b, WIDTH);
            let mut digits = [0i8; 106];
            digits5(&b, &mut digits);
            assert_eq!(&digits[..], &generic[..106]);
        }
        // The largest 66-byte string too, beyond the ring.
        let b = [0xff; 66];
        let mut digits = [0i8; 106];
        digits5(&b, &mut digits);
        assert_eq!(&digits[..], &signed_digits_w(&b, WIDTH)[..106]);
    }

    #[test]
    fn mul_scalar_agrees_with_the_generic_loop() {
        let g = Point::<P521>::generator();
        let bases = [g, g.double(), g.mul_scalar_generic(&scalars()[7])];
        for base in bases {
            for k in scalars() {
                let fast = mul_scalar(&base, &k).to_affine();
                let generic = base.mul_scalar_generic(&k).to_affine();
                assert_eq!(fast.map(|p| (p.x, p.y)), generic.map(|p| (p.x, p.y)));
            }
        }
        // The identity as a base.
        let id = Point::<P521>::identity();
        assert!(mul_scalar(&id, &scalars()[9]).to_affine().is_none());
    }

    #[cfg(feature = "std")]
    #[test]
    fn table_mul_agrees_with_generic_table() {
        use crate::nist::gentable::HasGeneratorTable;
        let mut ks = scalars();
        // Boundary scalars around bit 516 and bit 520 (where digit 86 reaches
        // 32 and carry propagates out of digit 85).
        for bit in [0usize, 5, 6, 515, 516, 519, 520] {
            let mut p = Fn::ONE;
            for _ in 0..bit {
                p = p.add(&p);
            }
            ks.push(p);
            ks.push(p.sub(&Fn::ONE));
            ks.push(p.neg());
        }
        // Specific scalar with digit 86 == 32: bits 516..520 all 1s (31) +
        // carry 1 from digit 85 (bit 515 == 1).
        let mut max_top = [0u8; 66];
        max_top[0] = 0x01;
        max_top[1] = 0xf8; // bits 515..520 all 1 (0x01f8 = 0b1_1111_1000)
        if let Some(k) = P521::scalar_from_slice(&max_top) {
            ks.push(k);
        }
        for k in &ks {
            let b = k.to_bytes();
            let mut d = [0i8; 87];
            digits6_p521(&b, &mut d);
            for (i, &di) in d.iter().enumerate() {
                if i < 86 {
                    assert!((-32..=31).contains(&di), "digit {i} = {di}");
                } else {
                    assert!((0..=32).contains(&di), "top digit = {di}");
                }
            }
            let want = P521::table_mul_generic_for_tests(k);
            let got = Point::<P521>::mul_generator(k);
            assert!(
                bool::from(got.ct_eq(&want)),
                "P521 table_mul disagrees with generic for k={k:?}"
            );
        }
    }
}
