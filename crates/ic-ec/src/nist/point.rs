//! Group arithmetic for the NIST prime curves, in Jacobian coordinates.
//!
//! A Jacobian point `(X : Y : Z)` represents the affine point
//! `(X/Z^2, Y/Z^3)`, with `Z = 0` reserved for the point at infinity. Every
//! NIST prime curve has `a = -3`, which is what makes the specialized doubling
//! formula below applicable to all of them — so this module is written once and
//! instantiated per curve through [`Curve`].
//!
//! # Exceptional cases
//!
//! The Jacobian addition formula fails when its inputs are equal or opposite,
//! which a scalar multiplication loop *will* hit — `acc + P` is a doubling on
//! the first set bit of the scalar. Rather than branch on that (which would
//! leak the scalar), [`Point::add`] always computes both the addition and the
//! doubling and selects between them, together with the identity cases, using
//! constant-time moves. The cost is one extra doubling per addition; the
//! benefit is a group law with no input that misbehaves and no timing signal.

use super::arith::{Encoded, Field, Secret, Wipe};
use ic_core::ct::Choice;

/// How a curve's coefficient `a` enters the doubling formula.
///
/// Every NIST prime curve has `a = -3`, which the doubling exploits
/// (`dbl-2001-b`); secp256k1 has `a = 0`; the Brainpool `r1` curves have a
/// pseudo-random `a`. The group law, the mixed addition and everything built on
/// them do not involve `a` at all: only the doubling and the curve equation do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ACoefficient {
    /// `a = -3`: `alpha = 3 (X - Z^2)(X + Z^2)`.
    MinusThree,
    /// `a = 0`: `alpha = 3 X^2`.
    Zero,
    /// Any other `a`, which the curve supplies as [`Curve::A`]:
    /// `alpha = 3 X^2 + a Z^4`.
    General,
}

/// A short Weierstrass curve `y^2 = x^3 + a x + b` over a prime field, with
/// `a = -3` unless the curve says otherwise ([`Curve::A_FORM`]).
pub trait Curve: Sized {
    /// The coordinate field, GF(p).
    type Field: Field;
    /// The scalar ring, Z/nZ.
    type Scalar: Field;

    /// Display name, e.g. `"P-256"`.
    const NAME: &'static str;
    /// Width of an encoded field element.
    const FIELD_BYTES: usize;
    /// Width of an encoded scalar.
    const SCALAR_BYTES: usize;
    /// Bit length of the group order, `qlen` in RFC 6979.
    ///
    /// Not always `8 * SCALAR_BYTES`: P-521's order is 521 bits in a 66-byte
    /// encoding. RFC 6979's `bits2int` needs the true bit length, because that
    /// is how many leading bits it keeps.
    const ORDER_BITS: usize;

    /// The curve coefficient `b`.
    const B: Self::Field;
    /// How `a` enters the doubling; `a = -3` unless the curve says otherwise.
    const A_FORM: ACoefficient = ACoefficient::MinusThree;
    /// The curve coefficient `a`, read only where [`Self::A_FORM`] is
    /// [`ACoefficient::General`].
    const A: Self::Field = <Self::Field as Field>::ZERO;
    /// The base point x-coordinate.
    const GX: Self::Field;
    /// The base point y-coordinate.
    const GY: Self::Field;

    /// The right-hand side of the curve equation, `x^3 + a x + b`.
    #[inline]
    fn curve_rhs(x: &Self::Field) -> Self::Field {
        let x3 = x.square().mul(x);
        match Self::A_FORM {
            ACoefficient::MinusThree => x3.sub(&x.triple()).add(&Self::B),
            ACoefficient::Zero => x3.add(&Self::B),
            ACoefficient::General => x3.add(&x.mul(&Self::A)).add(&Self::B),
        }
    }

    /// Square root in the coordinate field.
    ///
    /// Every supported curve has `p = 3 mod 4`, so this is `x^((p+1)/4)`. The
    /// result is a candidate: the caller squares it to confirm the input was a
    /// quadratic residue.
    fn sqrt(x: &Self::Field) -> Self::Field;

    /// Decode a field element from exactly [`Self::FIELD_BYTES`] bytes.
    fn field_from_slice(bytes: &[u8]) -> Option<Self::Field>;

    /// Decode a **public** field element (e.g. a public key coordinate or
    /// ECDSA signature `r`), skipping secret stack scrubbing.
    #[inline]
    fn field_from_slice_public(bytes: &[u8]) -> Option<Self::Field> {
        Self::field_from_slice(bytes)
    }

    /// Decode a scalar from exactly [`Self::SCALAR_BYTES`] bytes, rejecting a
    /// non-canonical encoding.
    fn scalar_from_slice(bytes: &[u8]) -> Option<Self::Scalar>;

    /// Decode a **public** scalar (e.g. ECDSA signature `r` or `s`), skipping
    /// secret stack scrubbing.
    #[inline]
    fn scalar_from_slice_public(bytes: &[u8]) -> Option<Self::Scalar> {
        Self::scalar_from_slice(bytes)
    }

    /// Decode a scalar, reducing rather than rejecting.
    ///
    /// Used where a specification calls for reduction, such as turning a hash
    /// or an x-coordinate into a scalar.
    fn scalar_reduce_slice(bytes: &[u8]) -> Self::Scalar;

    /// This curve's own doubling of Jacobian `(x, y, z)`, where it has one
    /// faster than [`Point::double`]'s formula, computing exactly the same
    /// thing; `None` to use the formula. P-256 on x86-64 with BMI2 and ADX
    /// has one: the whole formula as one block of assembly.
    #[inline(always)]
    fn double_fast(
        _x: &Self::Field,
        _y: &Self::Field,
        _z: &Self::Field,
    ) -> Option<[Self::Field; 3]> {
        None
    }

    /// The same for the Jacobian addition formula: the sum, then `h` and `r`.
    #[inline(always)]
    #[allow(clippy::type_complexity)]
    fn add_fast(
        _p: [&Self::Field; 3],
        _q: [&Self::Field; 3],
    ) -> Option<([Self::Field; 3], Self::Field, Self::Field)> {
        None
    }

    /// A faster table scan, where the curve has one: the `OR` over `entries`
    /// of each entry masked by its mask, written into `out`, which `gentable`
    /// uses to read one entry of a window without indexing by the digit.
    /// `false`, and `out` untouched, to use the portable loop. P-256 and
    /// P-384 on x86-64 have one, in SSE2 or AVX2.
    ///
    /// Into `out` rather than returned, so that the entry is stored once,
    /// where the caller keeps it: returned, the AVX2 scan's result was
    /// written to a buffer in the scan's frame and copied out.
    #[inline(always)]
    fn scan_affine(
        _entries: &[AffinePoint<Self>],
        _masks: &[u64],
        _out: &mut AffinePoint<Self>,
    ) -> bool {
        false
    }

    /// The same over Jacobian points.
    #[inline(always)]
    fn scan_point(_entries: &[Point<Self>], _masks: &[u64], _out: &mut Point<Self>) -> bool {
        false
    }

    /// The same for the mixed addition formula, with `q` affine.
    #[inline(always)]
    #[allow(clippy::type_complexity)]
    fn add_affine_fast(
        _p: [&Self::Field; 3],
        _q: [&Self::Field; 2],
    ) -> Option<([Self::Field; 3], Self::Field, Self::Field)> {
        None
    }

    /// The whole of [`Point::mul_scalar`], where the curve has a faster way
    /// to the same point (not necessarily the same coordinates); `None` to
    /// use the loop there. P-256 and P-384 on x86-64 have one: on AVX-512
    /// IFMA (`nist::ifma`), and otherwise with BMI2 and ADX the same loop on
    /// one buffer (`nist::p256_x86`, `nist::p384_x86`). P-256's generator
    /// table has both too ([`Self::table_mul_fast`]).
    #[inline(always)]
    fn mul_scalar_fast(_p: &Point<Self>, _scalar: &Self::Scalar) -> Option<Point<Self>> {
        None
    }

    /// The same for a prepared key's comb, `gentable::Comb::mul`.
    #[inline(always)]
    fn comb_mul_fast(
        _windows: &[super::gentable::AffineWindow<Self, { super::gentable::ENTRIES }>;
             super::gentable::TEETH],
        _scalar: &Self::Scalar,
    ) -> Option<Point<Self>> {
        None
    }

    /// The same for the generator table, `gentable::mul`, after the table
    /// is built.
    #[cfg(feature = "std")]
    #[inline(always)]
    fn table_mul_fast<const E: usize>(
        _windows: &super::gentable::Windows<Self, E>,
        _scalar: &Self::Scalar,
    ) -> Option<Point<Self>> {
        None
    }

    /// The joint chain of [`super::verify::mul_double_vartime`], `a*G + b*Q`
    /// from two tables of odd multiples and the two scalars' non-adjacent
    /// forms, where the curve has a faster way to run it; `None` to use the
    /// loop there. P-256 and P-384 on x86-64 with BMI2 and ADX have one
    /// (`nist::verify_x86`). **Variable time**: for verification's public
    /// values only.
    #[inline(always)]
    fn mul_double_vartime_fast(
        _g: &[AffinePoint<Self>],
        _q: &[AffinePoint<Self>],
        _g_naf: &[i16],
        _q_naf: &[i16],
    ) -> Option<Point<Self>> {
        None
    }

    /// Whether [`Self::mul_double_vartime_lanes`] is active on this CPU, so
    /// [`super::verify::mul_double_vartime`] only builds compact wNAF event
    /// lists when the lanes backend will consume them.
    #[inline(always)]
    fn has_mul_double_vartime_lanes() -> bool {
        false
    }

    /// The same chain from the point `p` itself rather than its affine
    /// odd multiples, which the curve builds its own way, taking compact
    /// non-zero `(bit_pos, signed_digit)` wNAF events; tried before
    /// those are built, and `None` to build them and go on. P-256 and P-384
    /// on x86-64 with AVX-512 IFMA have one (`nist::ifma::joint_vartime`),
    /// which may also decline an input. **Variable time**: for
    /// verification's public values only.
    #[inline(always)]
    fn mul_double_vartime_lanes(
        _g: &[AffinePoint<Self>],
        _p: &Point<Self>,
        _g_events: &[(u16, i16)],
        _q_events: &[(u16, i16)],
    ) -> Option<Point<Self>> {
        None
    }
}

/// A point in Jacobian coordinates.
#[repr(C)]
pub struct Point<C: Curve> {
    x: C::Field,
    y: C::Field,
    z: C::Field,
}

// Implemented by hand so that `Point<C>` is `Copy` without requiring `C: Copy`.
impl<C: Curve> Clone for Point<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C: Curve> Copy for Point<C> {}

/// A point in affine coordinates, as produced by decoding or normalization.
#[repr(C)]
pub struct AffinePoint<C: Curve> {
    /// The x-coordinate.
    pub x: C::Field,
    /// The y-coordinate.
    pub y: C::Field,
}

impl<C: Curve> Clone for AffinePoint<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C: Curve> Copy for AffinePoint<C> {}

/// A selected entry in a [`Secret`] slot: each coordinate by
/// [`Field::wipe`].
impl<C: Curve> Wipe for Point<C> {
    #[inline]
    fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
        self.z.wipe();
    }
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool {
        [self.x, self.y, self.z]
            .iter()
            .all(|c| *c == C::Field::ZERO)
    }
}

/// An affine entry in a [`Secret`] slot, as [`Point`]'s.
impl<C: Curve> Wipe for AffinePoint<C> {
    #[inline]
    fn wipe(&mut self) {
        self.x.wipe();
        self.y.wipe();
    }
    #[cfg(all(test, feature = "std"))]
    fn is_clear(&self) -> bool {
        self.x == C::Field::ZERO && self.y == C::Field::ZERO
    }
}

impl<C: Curve> Point<C> {
    /// The point at infinity, the group identity.
    pub fn identity() -> Self {
        Point {
            x: C::Field::ONE,
            y: C::Field::ONE,
            z: C::Field::ZERO,
        }
    }

    /// The standard base point `G`.
    pub fn generator() -> Self {
        Point {
            x: C::GX,
            y: C::GY,
            z: C::Field::ONE,
        }
    }

    /// Lift an affine point into Jacobian coordinates.
    pub fn from_affine(p: &AffinePoint<C>) -> Self {
        Point {
            x: p.x,
            y: p.y,
            z: C::Field::ONE,
        }
    }

    /// Whether this is the point at infinity.
    #[inline]
    pub fn is_identity(&self) -> Choice {
        self.z.is_zero()
    }

    /// Point doubling (`dbl-2001-b`, specialized for `a = -3`; for other `a`
    /// the same formula with `alpha = 3 X^2 + a Z^4`, the general `dbl-2001-b`
    /// of the Explicit-Formulas Database, which `dbl-2001-b` is the `a = -3`
    /// case of).
    #[inline]
    pub fn double(&self) -> Self {
        if let Some([x, y, z]) = C::double_fast(&self.x, &self.y, &self.z) {
            return Point { x, y, z };
        }
        self.double_formula()
    }

    /// [`Self::double`] in field operations, which [`Curve::double_fast`]
    /// must match.
    #[inline(never)]
    pub(crate) fn double_formula(&self) -> Self {
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(&gamma);

        // alpha = 3*X^2 + a*Z^4. For a = -3 that is 3*(X - delta)*(X + delta),
        // where the saving comes from; for a = 0 it is 3*X^2.
        let alpha = match C::A_FORM {
            ACoefficient::MinusThree => self.x.sub(&delta).mul(&self.x.add(&delta)).triple(),
            ACoefficient::Zero => self.x.square().triple(),
            ACoefficient::General => self.x.square().triple().add(&delta.square().mul(&C::A)),
        };

        let beta4 = beta.double().double();
        let beta8 = beta4.double();
        let x3 = alpha.square().sub(&beta8);

        // Z3 = (Y + Z)^2 - gamma - delta, avoiding a multiplication.
        let z3 = self.y.add(&self.z).square().sub(&gamma).sub(&delta);

        let gamma2_8 = gamma.square().double().double().double();
        let y3 = alpha.mul(&beta4.sub(&x3)).sub(&gamma2_8);

        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// The Jacobian addition formula (`add-2007-bl`), without case handling.
    ///
    /// Also returns `h` and `r`, whose being zero says the inputs had equal
    /// `x` and equal `y`, which [`Point::add`] uses to pick the right answer.
    ///
    /// Of the cases the formula gets wrong, one is right by accident: for
    /// `P + (-P)`, `h = 0` makes `Z3 = 0`, which is the identity. The others
    /// are an input at infinity, and `P + P`, where `r = 0` as well and the
    /// formula returns the identity instead of `2P`.
    #[inline]
    fn add_formula(&self, other: &Self) -> (Self, C::Field, C::Field) {
        if let Some(([x, y, z], h, r)) =
            C::add_fast([&self.x, &self.y, &self.z], [&other.x, &other.y, &other.z])
        {
            return (Point { x, y, z }, h, r);
        }
        self.add_formula_generic(other)
    }

    /// [`Self::add_formula`] in field operations, which [`Curve::add_fast`]
    /// must match.
    #[inline(never)]
    pub(crate) fn add_formula_generic(&self, other: &Self) -> (Self, C::Field, C::Field) {
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let u1 = self.x.mul(&z2z2);
        let u2 = other.x.mul(&z1z1);
        let s1 = self.y.mul(&other.z).mul(&z2z2);
        let s2 = other.y.mul(&self.z).mul(&z1z1);

        let h = u2.sub(&u1);
        let r = s2.sub(&s1).double();

        let i = h.double().square();
        let j = h.mul(&i);
        let v = u1.mul(&i);

        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&s1.mul(&j).double());
        let z3 = self.z.add(&other.z).square().sub(&z1z1).sub(&z2z2).mul(&h);

        (
            Point {
                x: x3,
                y: y3,
                z: z3,
            },
            h,
            r,
        )
    }

    /// `self + other` for inputs that are not the same point, in constant
    /// time: correct when either is the identity, and for `P + (-P)`, but
    /// **not** for `P + P`, which returns the identity.
    ///
    /// Only for a caller that can show its inputs are never equal. Half the
    /// price of [`Point::add`], which computes a doubling beside every
    /// addition in case they are; see [`Point::mul_scalar`] for the argument
    /// that makes its loop such a caller.
    pub(crate) fn add_unequal(&self, other: &Self) -> Self {
        let (sum, _, _) = self.add_formula(other);
        // Both identity tests behind register barriers.
        let [other_inf, self_inf] =
            super::arith::barrier2([other.z.zero_mask(), self.z.zero_mask()]);
        let result = Self::select_masked(other_inf, self, &sum);
        Self::select_masked(self_inf, other, &result)
    }

    /// `a` where `mask` is all ones, `b` where it is zero; the mask must
    /// already be behind a barrier.
    #[inline]
    fn select_masked(mask: u64, a: &Self, b: &Self) -> Self {
        Point {
            x: C::Field::select_mask(mask, &a.x, &b.x),
            y: C::Field::select_mask(mask, &a.y, &b.y),
            z: C::Field::select_mask(mask, &a.z, &b.z),
        }
    }

    /// `self + other`, complete, branching on the cases: for public points
    /// only, as in verification.
    pub(crate) fn add_vartime(&self, other: &Self) -> Self {
        if bool::from(self.is_identity()) {
            return *other;
        }
        if bool::from(other.is_identity()) {
            return *self;
        }
        let (sum, h, r) = self.add_formula(other);
        if bool::from(h.is_zero()) {
            return if bool::from(r.is_zero()) {
                self.double()
            } else {
                Self::identity()
            };
        }
        sum
    }

    /// `self + (x2, y2)` for an affine point (`madd-2007-bl`, `Z2 = 1`):
    /// seven multiplications and four squarings, where the general addition
    /// takes eleven and five.
    ///
    /// Constant time, and correct when `self` is the identity or `-(x2, y2)`,
    /// but not when it is `(x2, y2)` itself; the same contract as
    /// [`Point::add_unequal`].
    #[cfg(test)]
    pub(crate) fn add_affine_unequal(&self, x2: &C::Field, y2: &C::Field) -> Self {
        self.add_affine_unequal_or_keep(x2, y2, 0)
    }

    /// [`Point::add_affine_unequal`], or `self` unchanged where `keep` is
    /// all ones: the generator table's zero digit, whose identity has no
    /// affine form. `keep` need not be behind a barrier yet; it is put behind
    /// one together with the identity test.
    pub(crate) fn add_affine_unequal_or_keep(
        &self,
        x2: &C::Field,
        y2: &C::Field,
        keep: u64,
    ) -> Self {
        let (sum, _, _) = self.add_affine_formula(x2, y2);
        let lifted = Point {
            x: *x2,
            y: *y2,
            z: C::Field::ONE,
        };
        let [self_inf, keep] = super::arith::barrier2([self.z.zero_mask(), keep]);
        let result = Self::select_masked(self_inf, &lifted, &sum);
        Self::select_masked(keep, self, &result)
    }

    /// [`Point::add_affine_unequal`], complete, branching on the cases: for
    /// public points only.
    #[cfg(feature = "std")]
    pub(crate) fn add_affine_vartime(&self, x2: &C::Field, y2: &C::Field) -> Self {
        let lifted = Point {
            x: *x2,
            y: *y2,
            z: C::Field::ONE,
        };
        if bool::from(self.is_identity()) {
            return lifted;
        }
        let (sum, h, r) = self.add_affine_formula(x2, y2);
        if bool::from(h.is_zero()) {
            return if bool::from(r.is_zero()) {
                self.double()
            } else {
                Self::identity()
            };
        }
        sum
    }

    /// The mixed addition formula, without case handling; `h` and `r` as in
    /// [`Point::add_formula`].
    #[inline]
    fn add_affine_formula(&self, x2: &C::Field, y2: &C::Field) -> (Self, C::Field, C::Field) {
        if let Some(([x, y, z], h, r)) = C::add_affine_fast([&self.x, &self.y, &self.z], [x2, y2]) {
            return (Point { x, y, z }, h, r);
        }
        self.add_affine_formula_generic(x2, y2)
    }

    /// [`Self::add_affine_formula`] in field operations, which
    /// [`Curve::add_affine_fast`] must match.
    #[inline(never)]
    pub(crate) fn add_affine_formula_generic(
        &self,
        x2: &C::Field,
        y2: &C::Field,
    ) -> (Self, C::Field, C::Field) {
        let z1z1 = self.z.square();
        let u2 = x2.mul(&z1z1);
        let s2 = y2.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let hh = h.square();
        let i = hh.double().double();
        let j = h.mul(&i);
        let r = s2.sub(&self.y).double();
        let v = self.x.mul(&i);
        let x3 = r.square().sub(&j).sub(&v.double());
        let y3 = r.mul(&v.sub(&x3)).sub(&self.y.mul(&j).double());
        let z3 = self.z.add(&h).square().sub(&z1z1).sub(&hh);
        (
            Point {
                x: x3,
                y: y3,
                z: z3,
            },
            h,
            r,
        )
    }

    /// The complete group law: correct for every pair of inputs.
    pub fn add(&self, other: &Self) -> Self {
        let (sum, h, r) = self.add_formula(other);
        let (h_zero, r_zero) = (h.is_zero(), r.is_zero());
        let doubled = self.double();

        let self_inf = self.is_identity();
        let other_inf = other.is_identity();

        // Equal x and equal y means the inputs are the same point, so the
        // answer is the doubling. Equal x with opposite y means they cancel.
        let same_point = h_zero.and(r_zero);
        let opposite = h_zero.and(r_zero.not());

        let mut result = sum;
        Self::cmov(&mut result, &doubled, same_point);
        Self::cmov(&mut result, &Self::identity(), opposite);
        // The identity cases are applied last so they take precedence: the
        // formula above produces nonsense when either input has Z = 0.
        Self::cmov(&mut result, self, other_inf);
        Self::cmov(&mut result, other, self_inf);
        result
    }

    /// Negate in place where `mask` is all ones, keep where it is zero; the
    /// mask must already be behind a register barrier.
    ///
    /// On a short Weierstrass curve `-(x, y, z)` is `(x, -y, z)`, so this is
    /// one masked field negation in place ([`Field::negate_masked`]). Used
    /// by the signed-digit windows, which store only positive multiples.
    #[inline]
    pub(crate) fn negate_y_masked(&mut self, mask: u64) {
        self.y.negate_masked(mask);
    }

    /// Constant-time conditional move.
    ///
    /// Always inlined, as the optimiser inlined it everywhere while the
    /// field's `cmov` used `black_box`: out of line, P-521's complete
    /// addition copied its result out through a call to `memcpy`, which
    /// `scripts/check-ct.py` rejects in `ct_p521_58_mul_scalar`.
    #[inline(always)]
    pub(crate) fn cmov(a: &mut Self, b: &Self, choice: Choice) {
        C::Field::cmov(&mut a.x, &b.x, choice);
        C::Field::cmov(&mut a.y, &b.y, choice);
        C::Field::cmov(&mut a.z, &b.z, choice);
    }

    /// The point with these Jacobian coordinates, for a table scan.
    ///
    /// Gated on its callers: the x86-64 backends, P-521's 58-bit field on
    /// 64-bit targets, and the probes. A 32-bit build has none of them.
    #[cfg(any(
        target_arch = "x86_64",
        all(target_pointer_width = "64", not(ic_limb32)),
        feature = "ct-probes"
    ))]
    #[inline]
    pub(crate) fn from_coordinates(x: C::Field, y: C::Field, z: C::Field) -> Self {
        Point { x, y, z }
    }

    /// All coordinates zero: a point at infinity, since `Z = 0`, and the
    /// starting value of a table scan by [`Self::or_masked`].
    pub(crate) fn zero() -> Self {
        Point {
            x: C::Field::ZERO,
            y: C::Field::ZERO,
            z: C::Field::ZERO,
        }
    }

    /// `a |= b & mask`, coordinate by coordinate; see [`Field::or_masked`].
    #[inline]
    pub(crate) fn or_masked(a: &mut Self, b: &Self, mask: u64) {
        C::Field::or_masked(&mut a.x, &b.x, mask);
        C::Field::or_masked(&mut a.y, &b.y, mask);
        C::Field::or_masked(&mut a.z, &b.z, mask);
    }

    /// Point negation.
    pub fn neg(&self) -> Self {
        Point {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }

    /// Scalar multiplication, constant-time in the scalar.
    ///
    /// Five bits at a time. The scalar becomes signed digits in `[-16, 16]`,
    /// `1..=16` times this point are computed once per call, and each digit
    /// selects one of them by reading all sixteen with conditional moves, then
    /// negates it or not the same way. Every scalar of a curve has the same
    /// digit count, and every digit costs five doublings, one selection and
    /// one addition, so the trace does not depend on the scalar.
    ///
    /// ECDH is one of these, so this is most of its cost; under `no_std` it is
    /// also what multiplies the generator, since there is no stored table
    /// there. The window is sixteen points on the stack, freed on return.
    /// Four-bit windows cost thirteen more additions on P-256 and eight
    /// fewer entries to build; five measured faster.
    ///
    /// # Which additions can be incomplete
    ///
    /// Every addition but the last is [`Self::add_unequal`], which skips the
    /// doubling [`Self::add`] computes in case its inputs are equal, because
    /// they cannot be. `self` is a point of prime order `n` (every point of
    /// a NIST curve is: the cofactor is 1), or the identity. Before digit `i`
    /// is added, the accumulator is `32 * S * P`, where `S` is the integer
    /// the digits above `i` spell, and the entry is `d * P` with `|d| <= 16`.
    /// They are equal only if `32 * S - d = 0 mod n`. The scalar is below
    /// `n`, so for `i >= 1`, `|32 * S - d| <= k / 32 + 48 < n`, which makes
    /// that `32 * S = d` exactly, and with `|d| <= 16` that is `S = d = 0`:
    /// an identity on both sides, which `add_unequal` handles. At `i = 0` the
    /// bound fails -- `k = n - 2` makes the accumulator `-P` and the last
    /// digit `-1` -- so the last addition is the complete one. Selected
    /// identities, and `P + (-P)`, are handled by `add_unequal` as well.
    ///
    /// The scalars at that edge, `n - 1 .. n - 40` and `1 .. 40`, are in the
    /// tests, as is a comparison with the ladder over random scalars.
    ///
    /// Where the curve has its own ([`Curve::mul_scalar_fast`]) that runs
    /// instead: the same digits, window and additions in another form.
    pub fn mul_scalar(&self, scalar: &C::Scalar) -> Self {
        if let Some(p) = C::mul_scalar_fast(self, scalar) {
            return p;
        }
        self.mul_scalar_generic(scalar)
    }

    /// [`Self::mul_scalar`] on the `Fp` form.
    ///
    /// The scalar's bytes, its digits and the selected entry are each held
    /// in one guarded slot ([`Secret`]) and wiped as this returns: without
    /// `std`, where nothing scrubs the stack afterwards, the whole scalar
    /// stayed here, as bytes and as digits, and the last digit's entry. The
    /// entry is assigned through its guard, not rebound, so that the one
    /// copy kept is the one wiped. The accumulator is not guarded: each
    /// doubling's result reaches it through a temporary the compiler places
    /// in this frame (`*acc = acc.double()` reads what it writes), which a
    /// guard on the slot would not reach, and the formulas' own frames hold
    /// as much (docs/CONSTANT_TIME.md, "The scalar and the entry in the
    /// multiplications' frames").
    pub(crate) fn mul_scalar_generic(&self, scalar: &C::Scalar) -> Self {
        use super::gentable::{digit_count, signed_digits_into, Window, MAX_DIGITS_W, WIDTH};

        let secret_bytes = Secret::new(Encoded(scalar.to_bytes()));
        let bytes = secret_bytes.as_ref();
        let mut digits = Secret::new([0i8; MAX_DIGITS_W]);
        signed_digits_into(bytes, WIDTH, &mut digits);
        let n = digit_count(bytes.len(), WIDTH);
        let window = Window::new(self);

        let mut acc = Self::zero();
        window.select_into(digits[n - 1], &mut acc);
        let mut entry = Secret::new(Self::zero());
        // Digits `n - 2` down to 1, the counter stepped last and tested
        // against zero: written as `(1..n - 1).rev()`, the loop compiled on
        // aarch64 to a test of `i + 1` computed into another register (`add
        // x8, x21, #1; cmp x8, #2; b.hi`), which `scripts/check-ct.py` cannot
        // read as a counter, in a multiplication the
        // `ct_p256_mul_scalar_generic` probe reads whole. The same digits, in
        // the same order; `n` is at least 3 on every curve.
        let mut i = n - 2;
        while i != 0 {
            for _ in 0..WIDTH {
                acc = acc.double();
            }
            window.select_into(digits[i], &mut entry);
            acc = acc.add_unequal(&entry);
            i -= 1;
        }
        for _ in 0..WIDTH {
            acc = acc.double();
        }
        window.select_into(digits[0], &mut entry);
        acc.add(&entry)
    }

    /// The double-and-add-always ladder [`Self::mul_scalar`] replaced, kept as
    /// the reference it is tested against: one bit at a time, sharing nothing
    /// with the windowed method but the group law.
    #[cfg(test)]
    pub(crate) fn mul_scalar_ladder(&self, scalar: &C::Scalar) -> Self {
        let bytes = scalar.to_bytes();
        let bytes = bytes.as_ref();
        let mut acc = Self::identity();
        for byte in bytes.iter() {
            for bit in (0..8).rev() {
                acc = acc.double();
                let sum = acc.add(self);
                let b = Choice::from_u8((byte >> bit) & 1);
                Self::cmov(&mut acc, &sum, b);
            }
        }
        acc
    }

    /// Negate: on a short Weierstrass curve `-(x, y, z)` is `(x, -y, z)`.
    fn negate(&self) -> Self {
        Self {
            x: self.x,
            y: self.y.neg(),
            z: self.z,
        }
    }

    /// Scalar multiplication that is **not** constant time.
    ///
    /// # When this is allowed
    ///
    /// Only on values an attacker already has. Verification is the case: the
    /// signature, the public key and the message are public, so there is no
    /// secret whose timing could leak. ECDH and signing must never call this --
    /// their scalars are private keys.
    ///
    /// # What it does instead
    ///
    /// A width-5 non-adjacent form, as [`crate::ed25519`] uses. Roughly one
    /// digit in six is non-zero, so the additions drop from one per bit to
    /// about a sixth of that. The doublings remain: an arbitrary point has no
    /// precomputed table to remove them, and the generator -- which does -- is
    /// handled by [`Self::mul_generator`].
    pub fn mul_scalar_vartime(&self, scalar: &C::Scalar) -> Self {
        // 1P, 3P, 5P .. 15P.
        let twice = self.double();
        let mut odd = [*self; 8];
        for i in 1..8 {
            odd[i] = odd[i - 1].add_vartime(&twice);
        }

        let bytes = scalar.to_bytes();
        let (naf, len) = wnaf5(bytes.as_ref());

        let mut acc = Self::identity();
        for i in (0..len).rev() {
            acc = acc.double();
            let digit = naf[i];
            if digit != 0 {
                let entry = &odd[(digit.unsigned_abs() as usize) / 2];
                acc = if digit > 0 {
                    acc.add_vartime(entry)
                } else {
                    acc.add_vartime(&entry.negate())
                };
            }
        }
        acc
    }

    /// `a*G + b*P`, for signature verification.
    ///
    /// **Variable time** in `a`, `b` and `p`: verification operates entirely
    /// on public values, and this branches and indexes on all three. Never
    /// call it with a secret scalar or point.
    pub fn mul_double(a: &C::Scalar, p: &Self, b: &C::Scalar) -> Self
    where
        C: super::gentable::HasGeneratorTable,
    {
        // Both halves are public here: one chain of doublings for both, the
        // generator's odd multiples in a static table, `p`'s built per call;
        // see `nist::verify`.
        #[cfg(feature = "std")]
        {
            super::verify::mul_double_vartime(a, p, b)
        }
        // No table, so the generator costs a full chain of doublings like any
        // other point -- and the two chains can be one.
        #[cfg(not(feature = "std"))]
        {
            Self::mul_double_vartime(&Self::generator(), a, p, b)
        }
    }

    /// `a*Q + b*P` over one chain of doublings, variable time in both scalars.
    ///
    /// What `no_std` verification uses. Computing the two multiplications
    /// separately runs two chains of doublings, and the doublings are most of
    /// the cost; here each scalar contributes an addition at the positions
    /// where its own width-5 recoding is non-zero, and they share the rest.
    /// Under `std`, `nist::verify` runs the same chain with a wider static
    /// table for the generator and affine entries for `P`; this stays as the
    /// tests' reference there.
    #[cfg(any(not(feature = "std"), test))]
    pub(crate) fn mul_double_vartime(q: &Self, a: &C::Scalar, p: &Self, b: &C::Scalar) -> Self {
        let odd = |base: &Self| {
            let twice = base.double();
            let mut odd = [*base; 8];
            for i in 1..8 {
                odd[i] = odd[i - 1].add_vartime(&twice);
            }
            odd
        };
        let (odd_q, odd_p) = (odd(q), odd(p));
        let (a_bytes, b_bytes) = (a.to_bytes(), b.to_bytes());
        let (naf_a, len_a) = wnaf5(a_bytes.as_ref());
        let (naf_b, len_b) = wnaf5(b_bytes.as_ref());

        let mut acc = Self::identity();
        for i in (0..len_a.max(len_b)).rev() {
            acc = acc.double();
            for (naf, table) in [(&naf_a, &odd_q), (&naf_b, &odd_p)] {
                let digit = naf[i];
                if digit != 0 {
                    let entry = &table[(digit.unsigned_abs() as usize) / 2];
                    acc = if digit > 0 {
                        acc.add_vartime(entry)
                    } else {
                        acc.add_vartime(&entry.negate())
                    };
                }
            }
        }
        acc
    }

    /// `scalar * G`, through the precomputed table where there is one.
    ///
    /// Every generator multiplication goes through here rather than calling
    /// `mul_scalar` on the generator, so the two cannot drift apart and no
    /// caller takes the slow path by accident; `ironcrypto`'s
    /// `fixed_base_multiplication_goes_through_its_funnel` holds that, after
    /// public-key derivation was found skipping it. Only the generator half of
    /// verification benefits; the other multiplication is against the public
    /// key and uses the non-adjacent form.
    pub fn mul_generator(scalar: &C::Scalar) -> Self
    where
        C: super::gentable::HasGeneratorTable,
    {
        C::mul_generator(scalar)
    }

    /// `scalar * G` for a public scalar, **not** constant time: the table's
    /// entries are read by index. For verification only, like
    /// [`Self::mul_scalar_vartime`].
    pub fn mul_generator_vartime(scalar: &C::Scalar) -> Self
    where
        C: super::gentable::HasGeneratorTable,
    {
        C::mul_generator_vartime(scalar)
    }

    /// The Jacobian coordinates, for the generator table's normalisation.
    pub(super) fn x(&self) -> C::Field {
        self.x
    }
    pub(super) fn y(&self) -> C::Field {
        self.y
    }
    pub(super) fn z(&self) -> C::Field {
        self.z
    }
}

/// Limbs for the widest scalar, plus one for the carry.
///
/// P-521's scalar is 66 bytes, so nine limbs hold it and a tenth holds the
/// carry a negative digit can push out of the top. The Ed25519 version of this
/// shipped without that tenth limb and lost the carry for scalars near the top
/// of the range; the scalars arriving here are reduced modulo the group order
/// and could not trigger it, which is the same argument that was false for the
/// generator table's recoding. So the room is given rather than argued for.
const WNAF_LIMBS: usize = 10;

/// Digits for the widest scalar: `8 * 66`, with room for the carry out of
/// the top, which lands up to `w <= 12` places above the last digit.
pub(crate) const WNAF_DIGITS: usize = 8 * 66 + 12;

/// Maximum non-zero digits in [`wnaf_events_vartime`] for `w >= 5` on scalars
/// up to 66 bytes (`ceil(528 / 5) + 1 = 107`).
#[cfg(feature = "std")]
pub(crate) const WNAF_EVENTS: usize = 112;

/// Width-5 non-adjacent form, and how many digits of it are used.
///
/// `bytes` is big-endian, as `Field::to_bytes` produces. Each non-zero digit is
/// odd and in `[-15, 15]`, and no two are adjacent.
///
/// Variable time by construction: the loop length and digit pattern depend on
/// the scalar. See [`Point::mul_scalar_vartime`] for when that is allowed.
fn wnaf5(bytes: &[u8]) -> ([i16; WNAF_DIGITS], usize) {
    wnaf_vartime(bytes, 5)
}

/// Width-`w` non-adjacent form, for `w` from 2 to 12, and how many digits of
/// it are used: each non-zero digit odd and in `[-(2^(w-1) - 1),
/// 2^(w-1) - 1]`, with at least `w - 1` zeros after each. `bytes` is
/// big-endian.
///
/// **Variable time**, for public scalars only, as [`wnaf5`]: the loop length
/// and the digit pattern depend on the scalar.
///
/// The scalar is read in place with a carry rather than rewritten: where the
/// bit at a position plus the carry is even, the digit is zero and the carry
/// moves up one; otherwise the next `w` bits plus the carry make an odd `v`,
/// the digit is `v`, or `v - 2^w` with a carry of one when `v` is at least
/// `2^(w-1)`, and the `w - 1` positions above it are zero. That is the same
/// recoding as subtracting each digit from the scalar and shifting, which
/// the tests keep as the reference ([`wnaf_by_subtraction`]); that one took
/// a microsecond of a P-256 verification for its two recodings.
pub(crate) fn wnaf_vartime(bytes: &[u8], w: u32) -> ([i16; WNAF_DIGITS], usize) {
    debug_assert!((2..=12).contains(&w));
    let w = w as usize;
    let mut naf = [0i16; WNAF_DIGITS];
    let mut k = [0u64; WNAF_LIMBS];
    for (i, byte) in bytes.iter().rev().enumerate() {
        k[i / 8] |= (*byte as u64) << ((i % 8) * 8);
    }
    let bits = 8 * bytes.len();
    let mut carry = 0u64;
    let mut bit = 0;
    let mut len = 0;
    while bit < bits {
        let (word, shift) = (bit / 64, bit % 64);
        if (k[word] >> shift) & 1 == carry {
            bit += 1;
            continue;
        }
        // The `w` bits from `bit`, which may straddle two limbs; above the
        // scalar they are zero.
        let mut v = k[word] >> shift;
        if shift + w > 64 {
            v |= k[word + 1] << (64 - shift);
        }
        let v = (v & ((1 << w) - 1)) + carry;
        carry = v >> (w - 1);
        naf[bit] = (v as i64 - (carry << w) as i64) as i16;
        len = bit + 1;
        bit += w;
    }
    if carry != 0 {
        naf[bit] = 1;
        len = bit + 1;
    }
    (naf, len)
}

/// Compact width-`w` non-adjacent form for `5 <= w <= 12`: returns the
/// non-zero `(bit_pos, signed_digit)` pairs in strictly ascending `bit_pos`
/// order and the count of entries written. Avoids zero-filling and later
/// scanning a full `WNAF_DIGITS` array on verification's fast IFMA path.
///
/// **Variable time**, for public scalars only.
#[cfg(feature = "std")]
pub(crate) fn wnaf_events_vartime(bytes: &[u8], w: u32) -> ([(u16, i16); WNAF_EVENTS], usize) {
    debug_assert!((5..=12).contains(&w));
    let w = w as usize;
    let mut events = [(0u16, 0i16); WNAF_EVENTS];
    let mut k = [0u64; WNAF_LIMBS];
    for (i, byte) in bytes.iter().rev().enumerate() {
        k[i / 8] |= (*byte as u64) << ((i % 8) * 8);
    }
    let bits = 8 * bytes.len();
    let mut carry = 0u64;
    let mut bit = 0usize;
    let mut count = 0usize;
    while bit < bits {
        let (word, shift) = (bit / 64, bit % 64);
        if (k[word] >> shift) & 1 == carry {
            bit += 1;
            continue;
        }
        let mut v = k[word] >> shift;
        if shift + w > 64 {
            v |= k[word + 1] << (64 - shift);
        }
        let v = (v & ((1 << w) - 1)) + carry;
        carry = v >> (w - 1);
        events[count] = (bit as u16, (v as i64 - (carry << w) as i64) as i16);
        count += 1;
        bit += w;
    }
    if carry != 0 {
        events[count] = (bit as u16, 1);
        count += 1;
    }
    (events, count)
}

/// The recoding [`wnaf_vartime`] must match, as it was computed before it:
/// take `d = k mods 2^w` where `k` is odd, subtract it, shift.
#[cfg(test)]
pub(crate) fn wnaf_by_subtraction(bytes: &[u8], w: u32) -> ([i16; WNAF_DIGITS], usize) {
    let window = 1u64 << w;
    let half = window >> 1;
    let mut naf = [0i16; WNAF_DIGITS];
    let mut k = [0u64; WNAF_LIMBS];
    for (i, byte) in bytes.iter().rev().enumerate() {
        k[i / 8] |= (*byte as u64) << ((i % 8) * 8);
    }

    let mut i = 0;
    while k.iter().any(|&x| x != 0) {
        if k[0] & 1 == 1 {
            let mut d = (k[0] & (window - 1)) as i64;
            if d >= half as i64 {
                d -= window as i64;
            }
            naf[i] = d as i16;
            if d > 0 {
                wnaf_sub(&mut k, d as u64);
            } else {
                wnaf_add(&mut k, d.unsigned_abs());
            }
        }
        wnaf_shr1(&mut k);
        i += 1;
    }
    (naf, i)
}

/// `k -= v`.
#[cfg(test)]
fn wnaf_sub(k: &mut [u64; WNAF_LIMBS], v: u64) {
    let (d, mut borrow) = k[0].overflowing_sub(v);
    k[0] = d;
    for limb in k.iter_mut().skip(1) {
        if !borrow {
            break;
        }
        let (d, b) = limb.overflowing_sub(1);
        *limb = d;
        borrow = b;
    }
}

/// `k += v`.
#[cfg(test)]
fn wnaf_add(k: &mut [u64; WNAF_LIMBS], v: u64) {
    let (d, mut carry) = k[0].overflowing_add(v);
    k[0] = d;
    for limb in k.iter_mut().skip(1) {
        if !carry {
            break;
        }
        let (d, c) = limb.overflowing_add(1);
        *limb = d;
        carry = c;
    }
}

/// `k >>= 1`.
#[cfg(test)]
fn wnaf_shr1(k: &mut [u64; WNAF_LIMBS]) {
    for i in 0..WNAF_LIMBS - 1 {
        k[i] = (k[i] >> 1) | (k[i + 1] << 63);
    }
    k[WNAF_LIMBS - 1] >>= 1;
}

impl<C: Curve> Point<C> {
    /// Convert to affine coordinates, or `None` for the identity.
    pub fn to_affine(self) -> Option<AffinePoint<C>> {
        if bool::from(self.is_identity()) {
            return None;
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        let z_inv3 = z_inv2.mul(&z_inv);
        Some(AffinePoint {
            x: self.x.mul(&z_inv2),
            y: self.y.mul(&z_inv3),
        })
    }

    /// Whether this point's affine x-coordinate is one of `xs`, compared as
    /// `X == x * Z^2`, without an inversion; `false` for the identity.
    /// **Variable time**: for verification, where every value is public.
    pub(crate) fn x_is_one_of_vartime(&self, xs: &[C::Field]) -> bool {
        if bool::from(self.is_identity()) {
            return false;
        }
        let z2 = self.z.square();
        xs.iter().any(|x| x.mul(&z2) == self.x)
    }

    /// The affine x-coordinate alone, or `None` for the identity: what
    /// ECDSA's `r` needs, two multiplications fewer than [`Self::to_affine`].
    /// The identity test is the same one, on the same value.
    pub fn to_affine_x(self) -> Option<C::Field> {
        if bool::from(self.is_identity()) {
            return None;
        }
        let z_inv = self.z.invert();
        Some(self.x.mul(&z_inv.square()))
    }

    /// Constant-time equality, comparing through the projective scaling.
    pub fn ct_eq(&self, other: &Self) -> Choice {
        // X1*Z2^2 == X2*Z1^2 and Y1*Z2^3 == Y2*Z1^3
        let z1z1 = self.z.square();
        let z2z2 = other.z.square();
        let x_eq = self.x.mul(&z2z2).ct_eq(&other.x.mul(&z1z1));
        let y_eq = self
            .y
            .mul(&z2z2.mul(&other.z))
            .ct_eq(&other.y.mul(&z1z1.mul(&self.z)));
        let both_inf = self.is_identity().and(other.is_identity());
        let neither_inf = self.is_identity().or(other.is_identity()).not();
        both_inf.or(neither_inf.and(x_eq).and(y_eq))
    }
}

impl<C: Curve> AffinePoint<C> {
    /// Whether this point satisfies `y^2 = x^3 + a x + b`.
    pub fn is_on_curve(&self) -> Choice {
        let lhs = self.y.square();
        let rhs = C::curve_rhs(&self.x);
        lhs.ct_eq(&rhs)
    }

    /// Write the SEC1 uncompressed encoding `0x04 || X || Y` into `out`.
    ///
    /// `out` must be `1 + 2 * FIELD_BYTES` bytes.
    #[must_use = "a false return means nothing was written"]
    pub fn write_uncompressed(&self, out: &mut [u8]) -> bool {
        if out.len() != 1 + 2 * C::FIELD_BYTES {
            return false;
        }
        out[0] = 0x04;
        out[1..1 + C::FIELD_BYTES].copy_from_slice(self.x.to_bytes().as_ref());
        out[1 + C::FIELD_BYTES..].copy_from_slice(self.y.to_bytes().as_ref());
        true
    }

    /// Write the SEC1 compressed encoding into `out`, which must be
    /// `1 + FIELD_BYTES` bytes.
    #[must_use = "a false return means nothing was written"]
    pub fn write_compressed(&self, out: &mut [u8]) -> bool {
        if out.len() != 1 + C::FIELD_BYTES {
            return false;
        }
        out[0] = 0x02 | self.y.is_odd().unwrap_u8();
        out[1..].copy_from_slice(self.x.to_bytes().as_ref());
        true
    }

    /// Decode a SEC1 point encoding, rejecting anything not on the curve.
    ///
    /// Accepts both the uncompressed and compressed forms. The identity has no
    /// SEC1 encoding here, so it can never be decoded — a peer cannot force a
    /// shared secret by sending one.
    pub fn from_sec1(bytes: &[u8]) -> Option<Self> {
        let f = C::FIELD_BYTES;
        if bytes.len() == 1 + 2 * f && bytes[0] == 0x04 {
            let x = C::field_from_slice_public(&bytes[1..1 + f])?;
            let y = C::field_from_slice_public(&bytes[1 + f..])?;
            let p = AffinePoint { x, y };
            return bool::from(p.is_on_curve()).then_some(p);
        }
        if bytes.len() == 1 + f && (bytes[0] == 0x02 || bytes[0] == 0x03) {
            let x = C::field_from_slice_public(&bytes[1..])?;

            // y^2 = x^3 + a x + b
            let y2 = C::curve_rhs(&x);
            let y = C::sqrt(&y2);
            // Squaring the candidate root is what detects a non-residue, i.e.
            // an x that is not on the curve at all.
            if y.square() != y2 {
                return None;
            }
            // Pick the root whose parity matches the sign byte.
            let want_odd = Choice::from_u8(bytes[0] & 1);
            let flip = Choice::from_u8(y.is_odd().unwrap_u8() ^ want_odd.unwrap_u8());
            let mut chosen = y;
            C::Field::cmov(&mut chosen, &y.neg(), flip);
            return Some(AffinePoint { x, y: chosen });
        }
        None
    }
}

/// Words in and out, for the compiled-code gate (`scripts/check-ct.py`):
/// the generic incomplete additions on P-256, each with its pair of
/// identity masks behind register barriers (`arith::barrier2`).
#[cfg(feature = "ct-probes")]
pub(crate) mod probes {
    use super::Point;
    use crate::p256::{Fp, P256};

    fn point(p: &[[u64; 4]; 3]) -> Point<P256> {
        Point::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]))
    }

    fn words(r: &Point<P256>) -> [[u64; 4]; 3] {
        [r.x().0, r.y().0, r.z().0]
    }

    /// [`Point::add_unequal`]: what the generic `Point::mul_scalar` adds
    /// each digit's entry with.
    pub(crate) fn add_unequal(p: &[[u64; 4]; 3], q: &[[u64; 4]; 3]) -> [[u64; 4]; 3] {
        words(&point(p).add_unequal(&point(q)))
    }

    /// [`Point::add_affine_unequal_or_keep`]: the generator table's and a
    /// prepared key's additions, `p` kept where `keep` is all ones.
    pub(crate) fn add_affine_or_keep(
        p: &[[u64; 4]; 3],
        q: &[[u64; 4]; 2],
        keep: u64,
    ) -> [[u64; 4]; 3] {
        words(&point(p).add_affine_unequal_or_keep(&Fp(q[0]), &Fp(q[1]), keep))
    }

    /// [`Point::mul_scalar_generic`] on P-256, `k * p`, the scalar secret:
    /// what P-256's ECDH runs wherever neither assembly multiplication
    /// applies. `k` the scalar ring's Montgomery-form words.
    pub(crate) fn mul_scalar_generic(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
        words(&point(p).mul_scalar_generic(&crate::p256::Fn(*k)))
    }

    /// The same on P-384.
    pub(crate) fn p384_mul_scalar_generic(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
        use crate::p384::{Fn, Fp, P384};
        let p = Point::<P384>::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]));
        let r = p.mul_scalar_generic(&Fn(*k));
        [r.x().0, r.y().0, r.z().0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::gentable::HasGeneratorTable;
    use crate::p256::P256;
    use crate::p384::P384;
    use crate::p521::P521;

    /// Scalars chosen for the signed radix-16 recoding rather than at random:
    /// zero and one; `n - 1`, whose top nibble is 15 and so exercises the
    /// extra carry digit; and whole-scalar runs of 8, which carry at every
    /// digit, and of 7 and 9 either side of that.
    fn scalars<C: Curve>() -> std::vec::Vec<C::Scalar> {
        let mut out = std::vec![C::Scalar::ZERO, C::Scalar::ONE, C::Scalar::ONE.neg()];
        for fill in [0x88u8, 0x77, 0x99, 0xff, 0x0f, 0xf0, 0x5a] {
            let mut bytes = C::Scalar::zero_bytes();
            for b in bytes.as_mut() {
                *b = fill;
            }
            out.push(C::Scalar::from_bytes_reduced(&bytes));
        }
        let mut eight = C::Scalar::zero_bytes();
        let last = eight.as_ref().len() - 1;
        eight.as_mut()[last] = 8;
        out.push(C::Scalar::from_bytes_reduced(&eight));
        out
    }

    fn some_point<C: Curve>() -> Point<C> {
        let mut bytes = C::Scalar::zero_bytes();
        let last = bytes.as_ref().len() - 1;
        bytes.as_mut()[last] = 7;
        Point::<C>::generator().mul_scalar_ladder(&C::Scalar::from_bytes_reduced(&bytes))
    }

    /// The windowed multiplication against the ladder it replaced, on the
    /// generator, another point, and the identity. The generator is also
    /// checked against the table, which shares the recoding and the lookup
    /// with the windowed method but not the windows.
    fn windowed_agrees_with_the_ladder<C: Curve + HasGeneratorTable>() -> usize {
        let mut checked = 0;
        for point in [
            Point::<C>::generator(),
            some_point::<C>(),
            Point::identity(),
        ] {
            for k in scalars::<C>() {
                let windowed = point.mul_scalar(&k);
                assert!(
                    bool::from(windowed.ct_eq(&point.mul_scalar_ladder(&k))),
                    "windowed and ladder differ"
                );
                checked += 1;
            }
        }
        for k in scalars::<C>() {
            let g = Point::<C>::generator();
            assert!(bool::from(
                Point::<C>::mul_generator(&k).ct_eq(&g.mul_scalar(&k))
            ));
        }
        checked
    }

    /// The shared-doubling verification path against two independent ladders,
    /// and against the `std` path of table plus non-adjacent form.
    fn shared_doublings_agree<C: Curve + HasGeneratorTable>() -> usize {
        let g = Point::<C>::generator();
        let p = some_point::<C>();
        let mut checked = 0;
        for a in scalars::<C>() {
            for b in [C::Scalar::ONE, C::Scalar::ONE.neg(), a.square()] {
                let shared = Point::mul_double_vartime(&g, &a, &p, &b);
                let ladders = g.mul_scalar_ladder(&a).add(&p.mul_scalar_ladder(&b));
                assert!(
                    bool::from(shared.ct_eq(&ladders)),
                    "shared and ladders differ"
                );
                assert!(bool::from(shared.ct_eq(&Point::mul_double(&a, &p, &b))));
                checked += 1;
            }
        }
        checked
    }

    /// Affine point arithmetic from the textbook formulas, with the identity
    /// as `None`. It shares nothing with the complete projective formulas it
    /// checks: slopes, a field inversion per operation, and each exceptional
    /// case written out as its own branch.
    fn affine_add<C: Curve>(
        p: Option<(C::Field, C::Field)>,
        q: Option<(C::Field, C::Field)>,
    ) -> Option<(C::Field, C::Field)> {
        let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
            return p.or(q);
        };
        let lambda = if bool::from(x1.ct_eq(&x2)) {
            if !bool::from(y1.ct_eq(&y2)) || bool::from(y1.is_zero()) {
                return None; // P + (-P)
            }
            // Doubling: (3x^2 + a) / 2y.
            let a = match C::A_FORM {
                ACoefficient::MinusThree => C::Field::ONE.triple().neg(),
                ACoefficient::Zero => C::Field::ZERO,
                ACoefficient::General => C::A,
            };
            x1.square().triple().add(&a).mul(&y1.double().invert())
        } else {
            y2.sub(&y1).mul(&x2.sub(&x1).invert())
        };
        let x3 = lambda.square().sub(&x1).sub(&x2);
        let y3 = lambda.mul(&x1.sub(&x3)).sub(&y1);
        Some((x3, y3))
    }

    fn affine_of<C: Curve>(p: &Point<C>) -> Option<(C::Field, C::Field)> {
        p.to_affine().map(|a| (a.x, a.y))
    }

    /// The complete formulas against the affine reference, on every case a
    /// complete formula exists to handle: distinct points, a point plus
    /// itself through `add` and through `double`, a point plus its negative,
    /// and the identity on either side and on both.
    fn the_group_law_agrees_with_affine<C: Curve>() -> usize {
        let g = Point::<C>::generator();
        let o = Point::<C>::identity();
        // P_1 .. P_12, built by the reference alone.
        let mut multiples = std::vec::Vec::new();
        let mut acc = None;
        for _ in 0..12 {
            acc = affine_add::<C>(acc, affine_of(&g));
            let (x, y) = acc.unwrap();
            multiples.push(Point::<C>::from_affine(&AffinePoint { x, y }));
        }
        let mut checked = 0;
        for p in &multiples {
            let ap = affine_of(p);
            let ok =
                |got: &Point<C>, want: Option<(C::Field, C::Field)>| match (affine_of(got), want) {
                    (None, None) => true,
                    (Some((a, b)), Some((c, d))) => bool::from(a.ct_eq(&c).and(b.ct_eq(&d))),
                    _ => false,
                };
            assert!(ok(&p.add(p), affine_add::<C>(ap, ap)), "P + P");
            assert!(ok(&p.double(), affine_add::<C>(ap, ap)), "2P");
            assert!(ok(&p.add(&p.neg()), None), "P + (-P)");
            assert!(ok(&p.add(&o), ap), "P + O");
            assert!(ok(&o.add(p), ap), "O + P");
            for q in &multiples {
                assert!(ok(&p.add(q), affine_add::<C>(ap, affine_of(q))), "P + Q");
                // An addition fed a non-normalised input, as a loop feeds it.
                let q2 = q.double().add(&q.neg());
                assert!(
                    ok(&p.add(&q2), affine_add::<C>(ap, affine_of(q))),
                    "P + (2Q - Q)"
                );
            }
            checked += 1;
        }
        assert!(
            ok_identity::<C>(&o.add(&o)) && ok_identity::<C>(&o.double()),
            "O + O, 2O"
        );
        checked
    }

    fn ok_identity<C: Curve>(p: &Point<C>) -> bool {
        bool::from(p.is_identity())
    }

    #[test]
    fn the_complete_formulas_agree_with_affine_arithmetic() {
        let checked = the_group_law_agrees_with_affine::<P256>()
            + the_group_law_agrees_with_affine::<P384>()
            + the_group_law_agrees_with_affine::<P521>();
        assert_eq!(checked, 36);
    }

    /// The scalars where the windowed loop's incomplete additions would go
    /// wrong if the argument in `mul_scalar` did not hold, and where its last,
    /// complete one is needed: `n - 1 .. n - 40` and `1 .. 40`, on the
    /// generator and another point, each against the ladder. The constant-time
    /// and variable-time multiplications, and the generator table, are all
    /// compared, since each has its own incomplete additions.
    fn edge_scalars_agree<C: Curve + HasGeneratorTable>() -> usize {
        let mut checked = 0;
        let mut small = C::Scalar::ZERO;
        let mut minus = C::Scalar::ZERO;
        for _ in 0..40 {
            small = small.add(&C::Scalar::ONE);
            minus = minus.sub(&C::Scalar::ONE);
            for k in [small, minus] {
                for p in [Point::<C>::generator(), some_point::<C>()] {
                    let want = p.mul_scalar_ladder(&k);
                    assert!(bool::from(p.mul_scalar(&k).ct_eq(&want)), "mul_scalar");
                    assert!(bool::from(p.mul_scalar_vartime(&k).ct_eq(&want)), "vartime");
                    checked += 1;
                }
                let g = Point::<C>::generator().mul_scalar_ladder(&k);
                assert!(bool::from(Point::<C>::mul_generator(&k).ct_eq(&g)), "table");
                assert!(
                    bool::from(Point::<C>::mul_generator_vartime(&k).ct_eq(&g)),
                    "table, variable time"
                );
            }
        }
        checked
    }

    /// A curve's own formulas against the field-operation ones, coordinate
    /// for coordinate and including `h` and `r`: on points with `Z` far from
    /// one, on the identity, and on `P + P` and `P + (-P)`, where the formulas
    /// are wrong in the same way and must still agree. On P-256 under x86-64
    /// with BMI2 and ADX these are the assembly; elsewhere both sides are the
    /// formula and the comparison is trivially true.
    fn own_formulas_agree<C: Curve>() -> usize {
        let same = |a: &Point<C>, b: &Point<C>| a.x == b.x && a.y == b.y && a.z == b.z;
        let mut points = std::vec![Point::<C>::identity(), Point::<C>::generator()];
        let mut p = some_point::<C>();
        for _ in 0..40 {
            points.push(p);
            p = p.double().add(&Point::generator());
        }
        let mut checked = 0;
        for a in &points {
            assert!(same(&a.double(), &a.double_formula()), "double");
            let affine = a.to_affine();
            for b in points.iter().chain([a.neg(), *a].iter()) {
                let (s1, h1, r1) = a.add_formula(b);
                let (s2, h2, r2) = a.add_formula_generic(b);
                assert!(same(&s1, &s2) && h1 == h2 && r1 == r2, "add");
                if let Some(q) = affine {
                    let (s1, h1, r1) = b.add_affine_formula(&q.x, &q.y);
                    let (s2, h2, r2) = b.add_affine_formula_generic(&q.x, &q.y);
                    assert!(same(&s1, &s2) && h1 == h2 && r1 == r2, "add_affine");
                }
                checked += 1;
            }
        }
        checked
    }

    /// The same comparison on arbitrary coordinates rather than curve points:
    /// the formulas are polynomials, so they agree on any input, and random
    /// field elements reach the reductions' edges -- a top word of every
    /// value in the small multiples, a sum just above `p` -- far more often
    /// than multiples of a point do. Coordinates near zero and near `p` are
    /// mixed in.
    #[test]
    fn own_point_formulas_agree_on_arbitrary_coordinates() {
        arbitrary_coordinates::<P256>();
        arbitrary_coordinates::<P384>();
    }

    fn arbitrary_coordinates<C: Curve>() {
        let mut state = 0x0b1d_u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        type F<C> = <C as Curve>::Field;
        let edges = [
            F::<C>::ZERO,
            F::<C>::ONE,
            F::<C>::ONE.neg(),
            F::<C>::ONE.double().neg(),
        ];
        let mut field = |i: usize| -> F<C> {
            if i.is_multiple_of(7) {
                return edges[(i / 7) % edges.len()];
            }
            let mut bytes = F::<C>::zero_bytes();
            for chunk in bytes.as_mut().chunks_mut(8) {
                let word = next().to_be_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            F::<C>::from_bytes_reduced(&bytes)
        };
        let same = |a: &Point<C>, b: &Point<C>| a.x == b.x && a.y == b.y && a.z == b.z;
        for i in 0..50_000 {
            let p = Point::<C> {
                x: field(3 * i),
                y: field(3 * i + 1),
                z: field(3 * i + 2),
            };
            let q = Point::<C> {
                x: field(3 * i + 5),
                y: field(3 * i + 6),
                z: field(3 * i + 9),
            };
            assert!(same(&p.double(), &p.double_formula()), "double");
            let (s1, h1, r1) = p.add_formula(&q);
            let (s2, h2, r2) = p.add_formula_generic(&q);
            assert!(same(&s1, &s2) && h1 == h2 && r1 == r2, "add");
            let (s1, h1, r1) = p.add_affine_formula(&q.x, &q.y);
            let (s2, h2, r2) = p.add_affine_formula_generic(&q.x, &q.y);
            assert!(same(&s1, &s2) && h1 == h2 && r1 == r2, "add_affine");
        }
    }

    #[test]
    fn own_point_formulas_agree_with_the_field_operations() {
        #[cfg(target_arch = "x86_64")]
        std::println!(
            "P-256 point formulas in assembly: {}",
            crate::nist::p256_x86::has_adx()
        );
        let checked = own_formulas_agree::<P256>() + own_formulas_agree::<P384>();
        assert_eq!(checked, 2 * 42 * 44);
    }

    #[test]
    fn edge_scalars_agree_with_the_ladder() {
        let checked = edge_scalars_agree::<P256>()
            + edge_scalars_agree::<P384>()
            + edge_scalars_agree::<P521>();
        assert_eq!(checked, 3 * 160);
    }

    /// Random scalars, against the ladder, through every multiplication.
    #[test]
    fn random_scalars_agree_with_the_ladder() {
        fn run<C: Curve + HasGeneratorTable>(seed: u8) {
            let mut state = [seed; 66];
            for round in 0..24u8 {
                // A simple byte stream: enough to vary every digit.
                for (i, b) in state.iter_mut().enumerate() {
                    *b = b
                        .wrapping_mul(167)
                        .wrapping_add(round ^ (i as u8))
                        .rotate_left(3);
                }
                let mut bytes = C::Scalar::zero_bytes();
                let len = bytes.as_ref().len();
                bytes.as_mut().copy_from_slice(&state[..len]);
                let k = C::Scalar::from_bytes_reduced(&bytes);
                let p = some_point::<C>();
                let want = p.mul_scalar_ladder(&k);
                assert!(bool::from(p.mul_scalar(&k).ct_eq(&want)));
                assert!(bool::from(p.mul_scalar_vartime(&k).ct_eq(&want)));
                let g = Point::<C>::generator().mul_scalar_ladder(&k);
                assert!(bool::from(Point::<C>::mul_generator(&k).ct_eq(&g)));
                assert!(bool::from(Point::<C>::mul_generator_vartime(&k).ct_eq(&g)));
                let both = Point::<C>::mul_double(&k, &p, &k.square());
                let want2 = g.add(&p.mul_scalar_ladder(&k.square()));
                assert!(bool::from(both.ct_eq(&want2)));
            }
        }
        run::<P256>(1);
        run::<P384>(2);
        run::<P521>(3);
    }

    #[test]
    fn the_windowed_multiplication_agrees_with_the_ladder() {
        let checked = windowed_agrees_with_the_ladder::<P256>()
            + windowed_agrees_with_the_ladder::<P384>()
            + windowed_agrees_with_the_ladder::<P521>();
        assert!(checked >= 90, "only {checked} comparisons ran");
    }

    #[test]
    fn the_shared_doubling_verification_agrees() {
        let checked = shared_doublings_agree::<P256>()
            + shared_doublings_agree::<P384>()
            + shared_doublings_agree::<P521>();
        assert!(checked >= 90, "only {checked} comparisons ran");
    }

    // secp256k1 (a = 0) and the Brainpool r1 curves (general a) through the
    // same checks as the NIST curves: the doubling is the one formula that
    // involves `a`, and the affine reference above uses the textbook slope.
    #[cfg(not(ic_approved_only))]
    mod other_curves {
        use super::*;
        use crate::brainpool::p256r1::BrainpoolP256r1;
        use crate::brainpool::p384r1::BrainpoolP384r1;
        use crate::brainpool::p512r1::BrainpoolP512r1;
        use crate::secp256k1::Secp256k1;

        #[test]
        fn the_group_law_agrees_with_affine_on_the_other_curves() {
            assert!(the_group_law_agrees_with_affine::<Secp256k1>() == 12);
            assert!(the_group_law_agrees_with_affine::<BrainpoolP256r1>() == 12);
            assert!(the_group_law_agrees_with_affine::<BrainpoolP384r1>() == 12);
            assert!(the_group_law_agrees_with_affine::<BrainpoolP512r1>() == 12);
        }

        #[test]
        fn the_windowed_multiplication_agrees_with_the_ladder_on_the_other_curves() {
            assert!(windowed_agrees_with_the_ladder::<Secp256k1>() >= 30);
            assert!(windowed_agrees_with_the_ladder::<BrainpoolP256r1>() >= 30);
            assert!(windowed_agrees_with_the_ladder::<BrainpoolP384r1>() >= 30);
            assert!(windowed_agrees_with_the_ladder::<BrainpoolP512r1>() >= 30);
        }

        #[test]
        fn the_shared_doubling_verification_agrees_on_the_other_curves() {
            assert!(shared_doublings_agree::<Secp256k1>() >= 30);
            assert!(shared_doublings_agree::<BrainpoolP256r1>() >= 30);
            assert!(shared_doublings_agree::<BrainpoolP384r1>() >= 30);
            assert!(shared_doublings_agree::<BrainpoolP512r1>() >= 30);
        }

        #[test]
        fn edge_scalars_agree_on_the_other_curves() {
            assert!(edge_scalars_agree::<Secp256k1>() > 0);
            assert!(edge_scalars_agree::<BrainpoolP256r1>() > 0);
            assert!(edge_scalars_agree::<BrainpoolP384r1>() > 0);
            assert!(edge_scalars_agree::<BrainpoolP512r1>() > 0);
        }
    }

    /// The recoding read in place with a carry is the recoding by
    /// subtraction it replaced, digit for digit and in length, at every
    /// width from 2 to 8 and every scalar width here, on unreduced bytes too:
    /// all ones, which carries out of the top, single bits, runs, and
    /// pseudo-random strings.
    #[test]
    fn the_carry_recoding_is_the_subtraction_recoding() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for len in [32usize, 48, 66, 5, 1] {
            let mut cases = std::vec![
                std::vec![0u8; len],
                std::vec![0xff; len],
                std::vec![0x80; len]
            ];
            for i in 0..len * 8 {
                let mut b = std::vec![0u8; len];
                b[len - 1 - i / 8] = 1 << (i % 8);
                cases.push(b.clone());
                // Ones from bit i down.
                for (j, x) in b.iter_mut().enumerate() {
                    let lo = (len - 1 - j) * 8;
                    for bit in 0..8 {
                        if lo + bit <= i {
                            *x |= 1 << bit;
                        }
                    }
                }
                cases.push(b);
            }
            for _ in 0..300 {
                let mut b = std::vec![0u8; len];
                for x in b.iter_mut() {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *x = (state >> 24) as u8;
                }
                cases.push(b);
            }
            for bytes in &cases {
                for w in 2..=10 {
                    let (got, got_len) = wnaf_vartime(bytes, w);
                    let (want, want_len) = wnaf_by_subtraction(bytes, w);
                    assert_eq!(got_len, want_len, "{bytes:02x?} width {w}");
                    assert!(got == want, "{bytes:02x?} width {w}");
                    #[cfg(feature = "std")]
                    if w >= 5 {
                        let (events, count) = wnaf_events_vartime(bytes, w);
                        let mut expanded = [0i16; WNAF_DIGITS];
                        for &(pos, digit) in &events[..count] {
                            expanded[pos as usize] = digit;
                        }
                        assert!(expanded == got, "events {bytes:02x?} width {w}");
                    }
                }
            }
        }
    }

    /// The portable multiplication and the prepared key's hold the scalar's
    /// bytes, its digits and the selected entry in [`Secret`] slots, wiped as
    /// each returns, and the recoding its words of the scalar
    /// (`gentable::signed_digits_into`): four drops each, every one clear, on
    /// every curve. Fails with the wipe removed from `Secret`'s
    /// `Drop` (the second count), or with a guard removed (the first).
    #[cfg(feature = "std")]
    #[test]
    fn the_portable_multiplications_wipe_their_temporaries() {
        use crate::nist::arith::secret_probe;
        use crate::nist::gentable::Comb;
        fn check<C: Curve>() {
            let p = some_point::<C>();
            let comb = Comb::new(&p);
            for k in scalars::<C>() {
                secret_probe::reset();
                let got = p.mul_scalar_generic(&k);
                assert_eq!(
                    secret_probe::snapshot(),
                    (4, 0),
                    "{} mul_scalar_generic",
                    C::NAME
                );
                secret_probe::reset();
                let comb_got = comb.mul_generic(&k);
                assert_eq!(
                    secret_probe::snapshot(),
                    (4, 0),
                    "{} Comb::mul_generic",
                    C::NAME
                );
                assert!(bool::from(got.ct_eq(&comb_got)), "{}", C::NAME);
            }
        }
        check::<P256>();
        check::<P384>();
        check::<P521>();
    }

    /// Decoding a scalar holds its plain limbs in a [`Secret`] and wipes
    /// them on both ways out: one drop, clear, for an encoding in range and
    /// for one that is not, on every curve `mont_field!` builds. Fails with
    /// the guard removed from `from_bytes` (the first count) or with the wipe
    /// removed from the limbs' `Wipe` (the second).
    #[cfg(feature = "std")]
    #[test]
    fn decoding_a_scalar_wipes_its_limbs() {
        use crate::nist::arith::secret_probe;
        fn check<C: Curve>() {
            for k in scalars::<C>() {
                let bytes = k.to_bytes();
                secret_probe::reset();
                let got = C::scalar_from_slice(bytes.as_ref());
                assert_eq!(secret_probe::snapshot(), (1, 0), "{} in range", C::NAME);
                assert!(got == Some(k), "{}", C::NAME);
            }
            let mut high = C::Scalar::zero_bytes();
            high.as_mut().fill(0xff);
            secret_probe::reset();
            assert!(C::scalar_from_slice(high.as_ref()).is_none(), "{}", C::NAME);
            assert_eq!(secret_probe::snapshot(), (1, 0), "{} out of range", C::NAME);
        }
        check::<P256>();
        check::<P384>();
        check::<P521>();
        // Outside the approved set, so absent from `ic_approved_only` builds.
        #[cfg(not(ic_approved_only))]
        {
            check::<crate::secp256k1::Secp256k1>();
            check::<crate::brainpool::p256r1::BrainpoolP256r1>();
        }
    }

    /// Decoding a scalar leaves none of its plain limbs in the dead stack
    /// below the caller. The conversion into Montgomery form keeps its own
    /// copy of them in its frame, and the caller's callee-saved registers
    /// hold them; `from_bytes` decodes in a call of its own and scrubs the
    /// stack it used. Without that, P-384's conversion left all six words,
    /// so that ECDSA signing without `std` left its nonce, and a scrub from
    /// the decoding's own frame kept one of P-521's in its save of `rdi`
    /// (docs/CONSTANT_TIME.md, "Residue follow-ups"). Each full limb is
    /// looked for as the eight bytes it has in memory. Optimised builds
    /// only, with `std` or without: unoptimised, `from_bytes` keeps
    /// temporaries of its own.
    #[cfg(all(not(debug_assertions), not(miri)))]
    #[test]
    #[allow(unsafe_code)]
    fn decoding_a_scalar_leaves_no_limbs_in_dead_stack() {
        const REGION: usize = 8192;
        #[inline(never)]
        fn paint() {
            let mut buf = [0xa5u8; REGION + 1024];
            core::hint::black_box(&mut buf);
        }
        #[inline(never)]
        fn here() -> usize {
            let marker = 0u8;
            core::hint::black_box(&marker) as *const u8 as usize
        }
        /// Paint, decode `bytes`, and read back the `REGION` bytes below.
        #[inline(never)]
        fn image<C: Curve>(bytes: &[u8]) -> std::vec::Vec<u8> {
            let mut out = std::vec![0u8; REGION];
            let top = here();
            paint();
            core::hint::black_box(C::scalar_from_slice(core::hint::black_box(bytes)));
            let base = top - REGION;
            for (i, o) in out.iter_mut().enumerate() {
                // SAFETY: the address lies in this thread's stack, below the
                // current frame and inside the bytes `paint` wrote, so it is
                // mapped and readable; nothing else writes it meanwhile.
                *o = unsafe { core::ptr::read_volatile((base + i) as *const u8) };
            }
            out
        }
        fn check<C: Curve>(failures: &mut std::vec::Vec<std::string::String>) {
            let mut state = 0x5eed_u64;
            for _ in 0..4 {
                let mut bytes = C::Scalar::zero_bytes();
                for b in bytes.as_mut() {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    *b = (state >> 56) as u8;
                }
                // Below the order: the top byte cleared.
                bytes.as_mut()[0] = 0;
                let bytes = bytes.as_ref();
                assert!(C::scalar_from_slice(bytes).is_some(), "{}", C::NAME);
                let img = image::<C>(bytes);
                for limb in bytes.rchunks_exact(8) {
                    let mut word = [0u8; 8];
                    word.copy_from_slice(limb);
                    word.reverse();
                    if img.windows(8).any(|w| w == word) {
                        failures.push(std::format!("{}: limb {word:02x?}", C::NAME));
                    }
                }
            }
        }
        let mut failures = std::vec::Vec::new();
        check::<P256>(&mut failures);
        check::<P384>(&mut failures);
        check::<P521>(&mut failures);
        // Outside the approved set, so absent from `ic_approved_only` builds.
        #[cfg(not(ic_approved_only))]
        {
            check::<crate::secp256k1::Secp256k1>(&mut failures);
            check::<crate::brainpool::p384r1::BrainpoolP384r1>(&mut failures);
        }
        assert!(failures.is_empty(), "left in dead stack: {failures:?}");
    }
}
