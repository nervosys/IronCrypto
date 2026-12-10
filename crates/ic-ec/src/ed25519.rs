//! RFC 8032 Ed25519 signatures.
//!
//! Points use extended twisted Edwards coordinates `(X : Y : Z : T)` with
//! `a = -1`. Because `d` is a non-square in GF(2^255-19), the
//! `add-2008-hwcd-3` formula is *complete*: it is correct for every input pair,
//! including doubling and the identity. That is what lets scalar multiplication
//! be a single branch-free loop with no exceptional cases to special-case, and
//! no timing signal from the shape of the scalar.

use crate::field::Fe;
use crate::field_ops::{dispatch, Field};
use crate::scalar;
use ic_core::ct::Choice;

// The precomputed basepoint table. See the module for why it is `std` only.
#[cfg(feature = "std")]
mod basepoint_table;
// The four-limb field's basepoint and double-scalar multiplications, one
// assembly block per group operation; see the module.
#[cfg(all(
    feature = "std",
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
mod fast;
// The same, four lanes at a time on AVX-512 IFMA; see the module.
#[cfg(all(
    feature = "std",
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
mod vector;
use ic_core::traits::internal::Digest;
use ic_core::traits::{Algorithm, SelfTest, SignatureScheme};
use ic_core::{ensure, Result, Zeroize};
use ic_hash::Sha512;

#[cfg(not(feature = "std"))]
pub(crate) use self::EdField as Curve;
/// What a field must provide for the operations on whole scalars here:
/// [`EdField`], and under `std` the precomputed basepoint tables too.
#[cfg(feature = "std")]
pub(crate) use basepoint_table::TableField as Curve;

/// The compressed encoding of the Ed25519 base point.
#[cfg(test)]
const BASEPOINT_COMPRESSED: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// The curve constant `d = -121665/121666`, as 51-bit limbs.
const D_LIMBS: [u64; 5] = [
    929_955_233_495_203,
    466_365_720_129_213,
    1_662_059_464_998_953,
    2_033_849_074_728_123,
    1_442_794_654_840_575,
];

/// `2*d`, used directly by the addition formula.
const D2_LIMBS: [u64; 5] = [
    1_859_910_466_990_425,
    932_731_440_258_426,
    1_072_319_116_312_658,
    1_815_898_335_770_999,
    633_789_495_995_903,
];

/// A square root of -1 in GF(2^255-19), needed for point decompression.
const SQRT_M1_LIMBS: [u64; 5] = [
    1_718_705_420_411_056,
    234_908_883_556_509,
    2_233_514_472_574_048,
    2_117_202_627_021_982,
    765_476_049_583_133,
];

/// A field the curve arithmetic runs on: [`Field`] and the curve's constants
/// in its representation.
///
/// Two implement it, the portable field and, on x86-64 with BMI2 and ADX, the
/// four-limb one; every operation below is written once against this and
/// instantiated for each, and [`dispatch!`] picks one per scalar
/// multiplication.
pub(crate) trait EdField: Field + core::fmt::Debug + 'static {
    /// `d`.
    const D: Self;
    /// `2d`.
    const D2: Self;
    /// `sqrt(-1)`.
    const SQRT_M1: Self;
    /// Whether an inversion costs well under a square root here, so that
    /// `no_std` verification compares encodings rather than decompressing R;
    /// see [`check_one_shot`].
    #[cfg(not(feature = "std"))]
    const CHEAP_INVERSION: bool = false;

    /// The same element in the portable field.
    #[cfg(all(feature = "std", any(test, feature = "bench-internals")))]
    fn to_portable(self) -> Fe {
        Fe::from_bytes(&self.to_bytes())
    }

    /// The same element in this field.
    #[cfg(all(feature = "std", any(test, feature = "bench-internals")))]
    fn from_portable(x: &Fe) -> Self {
        Self::from_bytes(&x.to_bytes())
    }
}

impl EdField for Fe {
    const D: Fe = Fe::from_limbs51(D_LIMBS);
    const D2: Fe = Fe::from_limbs51(D2_LIMBS);
    const SQRT_M1: Fe = Fe::from_limbs51(SQRT_M1_LIMBS);

    #[cfg(all(feature = "std", any(test, feature = "bench-internals")))]
    fn to_portable(self) -> Fe {
        self
    }

    #[cfg(all(feature = "std", any(test, feature = "bench-internals")))]
    fn from_portable(x: &Fe) -> Self {
        *x
    }
}

#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
impl EdField for crate::fe64::Fe64 {
    const D: Self = crate::fe64::Fe64::from_limbs51(D_LIMBS);
    const D2: Self = crate::fe64::Fe64::from_limbs51(D2_LIMBS);
    const SQRT_M1: Self = crate::fe64::Fe64::from_limbs51(SQRT_M1_LIMBS);
    // Divsteps, against an exponentiation for the square root.
    #[cfg(not(feature = "std"))]
    const CHEAP_INVERSION: bool = true;
}

/// A point on the curve, in extended twisted Edwards coordinates.
///
/// The public face of `Ext` on the portable field. The signing and
/// verification paths do not go through it: they run on whichever field the
/// CPU selects, and this is for callers who want the group itself.
#[derive(Clone, Copy, Debug)]
pub struct Point(Ext<Fe>);

impl Point {
    /// The neutral element `(0, 1)`.
    pub const IDENTITY: Point = Point(Ext::IDENTITY);

    /// The complete `add-2008-hwcd-3` group law for `a = -1`.
    pub fn add(&self, other: &Point) -> Point {
        Point(self.0.add(&other.0))
    }

    /// Point doubling, `dbl-2008-hwcd` for `a = -1`.
    pub fn double(&self) -> Point {
        Point(self.0.double())
    }

    /// Scalar multiplication, constant-time in the scalar.
    pub fn mul_scalar(&self, s: &[u8; 32]) -> Point {
        Point(self.0.mul_scalar(s))
    }

    /// Compress to the 32-byte RFC 8032 encoding.
    pub fn compress(&self) -> [u8; 32] {
        self.0.compress()
    }

    /// Decompress a 32-byte encoding, rejecting non-curve points and
    /// non-canonical encodings.
    pub fn decompress(bytes: &[u8; 32]) -> Option<Point> {
        Ext::decompress(bytes).map(Point)
    }
}

/// A point in extended twisted Edwards coordinates, on the field `F`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ext<F> {
    x: F,
    y: F,
    z: F,
    t: F,
}

/// A point part-way through a group operation: `(X : Y : Z : T)` standing for
/// the affine point `(X/Z, Y/T)`.
///
/// Both the doubling and the addition formulas naturally produce this form --
/// it is what they compute before the four multiplications that put the result
/// back into extended coordinates. Keeping it is what makes a chain of
/// doublings cheaper: a doubling reads only `X`, `Y` and `Z`, so on the way to
/// another doubling the `T` those four multiplications would produce is never
/// read, and three of them suffice instead of four.
#[derive(Clone, Copy)]
pub(crate) struct Completed<F> {
    x: F,
    y: F,
    z: F,
    t: F,
}

/// `(X : Y : Z)`, standing for `(X/Z, Y/Z)`. No `T`.
///
/// What a doubling needs and all it needs.
#[derive(Clone, Copy)]
pub(crate) struct Projective<F> {
    x: F,
    y: F,
    z: F,
}

/// A point rearranged for addition: `(Y+X, Y-X, Z, 2d·T)`.
///
/// The addition formula wants those four quantities and nothing else, so a
/// point that will be added many times -- every entry of every table here --
/// stores them instead of `(X, Y, Z, T)`. That turns an addition from nine
/// multiplications into four: the two sums and differences are already formed,
/// and `2d·T` has already been scaled.
#[derive(Clone, Copy)]
pub(crate) struct Niels<F> {
    ypx: F,
    ymx: F,
    z: F,
    t2d: F,
}

/// A point with `Z = 1`, rearranged for addition: `(y+x, y-x, 2d·x·y)`.
///
/// [`Niels`] without the `Z`, which removes the one multiplication that used
/// it. Worth the field inversion it costs to build, for a table entry that
/// will be added sixty-four times per signature and never changes.
///
/// `repr(C)`, so that on the four-limb field an entry is twelve limbs in
/// this order, which the assembly table read in `fe64::edwards` relies on.
#[cfg(feature = "std")]
#[derive(Clone, Copy)]
#[repr(C)]
pub(crate) struct AffineNiels<F> {
    ypx: F,
    ymx: F,
    t2d: F,
}

/// The constant-time table operations the windowed multiplication needs. They
/// mirror [`AffineNiels`]'s, for a table built per call and so never worth the
/// inversions that would make it affine.
#[cfg(any(not(feature = "std"), test))]
impl<F: EdField> Niels<F> {
    /// The neutral element: `Y + X = Y - X = Z = 1`, `2d·T = 0`.
    const IDENTITY: Self = Niels {
        ypx: F::ONE,
        ymx: F::ONE,
        z: F::ONE,
        t2d: F::ZERO,
    };

    /// Negation swaps the sums and differences and negates `2d·T`; `Z` is
    /// unchanged.
    fn conditional_negate(&mut self, choice: Choice) {
        let swapped_p = self.ymx;
        let swapped_m = self.ypx;
        let nt = self.t2d.neg();
        F::cmov(&mut self.ypx, &swapped_p, choice);
        F::cmov(&mut self.ymx, &swapped_m, choice);
        F::cmov(&mut self.t2d, &nt, choice);
    }

    fn cmov(&mut self, other: &Niels<F>, choice: Choice) {
        F::cmov(&mut self.ypx, &other.ypx, choice);
        F::cmov(&mut self.ymx, &other.ymx, choice);
        F::cmov(&mut self.z, &other.z, choice);
        F::cmov(&mut self.t2d, &other.t2d, choice);
    }
}

#[cfg(feature = "std")]
impl<F: EdField> AffineNiels<F> {
    /// The neutral element: `x = 0`, `y = 1`.
    pub(crate) const IDENTITY: Self = AffineNiels {
        ypx: F::ONE,
        ymx: F::ONE,
        t2d: F::ZERO,
    };

    /// Negation swaps the sums and differences and negates `2d·x·y`, which is
    /// what `-(x, y) = (-x, y)` comes to in this form.
    ///
    /// `bit` is secret, 0 or 1; it becomes a mask only inside the field's
    /// `cmov_bit`, behind that field's barrier.
    pub(crate) fn conditional_negate(&mut self, bit: u64) {
        let swapped_p = self.ymx;
        let swapped_m = self.ypx;
        let nt = self.t2d.neg();
        F::cmov_bit(&mut self.ypx, &swapped_p, bit);
        F::cmov_bit(&mut self.ymx, &swapped_m, bit);
        F::cmov_bit(&mut self.t2d, &nt, bit);
    }

    /// `self = other` when the secret `bit`, 0 or 1, is 1.
    pub(crate) fn cmov(&mut self, other: &AffineNiels<F>, bit: u64) {
        F::cmov_bit(&mut self.ypx, &other.ypx, bit);
        F::cmov_bit(&mut self.ymx, &other.ymx, bit);
        F::cmov_bit(&mut self.t2d, &other.t2d, bit);
    }
}

impl<F: EdField> Completed<F> {
    /// Drop to `(X : Y : Z)`, which is three multiplications.
    fn to_projective(self) -> Projective<F> {
        Projective {
            x: self.x.mul(&self.t),
            y: self.y.mul(&self.z),
            z: self.z.mul(&self.t),
        }
    }

    /// Back to extended coordinates, which is four.
    ///
    /// Only needed before an addition, since that is the only operation that
    /// reads `T`.
    fn to_extended(self) -> Ext<F> {
        Ext {
            x: self.x.mul(&self.t),
            y: self.y.mul(&self.z),
            z: self.z.mul(&self.t),
            t: self.x.mul(&self.y),
        }
    }
}

impl<F: EdField> Projective<F> {
    /// Recover extended coordinates from projective ones.
    ///
    /// `(X : Y : Z)` stands for `(X/Z, Y/Z)`, and extended coordinates want
    /// `T` with `X*Y = T*Z`, so `T = X*Y/Z`. Only needed once, at the end.
    fn to_extended_from_projective(self) -> Ext<F> {
        // Four multiplications, not an inversion. `(X : Y : Z)` stands for
        // `(X/Z, Y/Z)`, and extended coordinates want `T` with `X*Y = T*Z`;
        // scaling every coordinate by `Z` gives `(XZ : YZ : Z^2 : XY)`, which
        // satisfies that directly. Dividing through by `Z` instead would be an
        // exponentiation -- about two hundred and fifty squarings -- to reach
        // the same point in a representation nothing here needs.
        Ext {
            x: self.x.mul(&self.z),
            y: self.y.mul(&self.z),
            z: self.z.square(),
            t: self.x.mul(&self.y),
        }
    }

    /// Double and stay projective, without writing the completed form out.
    ///
    /// The same arithmetic as `double()` followed by
    /// [`Completed::to_projective`], with the intermediate kept in locals. A
    /// `Completed` is four field elements, 160 bytes, and in a chain of
    /// doublings it exists only to be consumed by the very next statement;
    /// spilling and reloading it is pure traffic. This is the path taken at
    /// every position where the recoding has nothing to add, which is most of
    /// them.
    fn double_projective(self) -> Projective<F> {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz2 = {
            let t = self.z.square();
            t.add(&t)
        };
        let xy_sq = self.x.add(&self.y).square();
        let yy_plus_xx = yy.add(&xx);
        let yy_minus_xx = yy.sub(&xx);

        let cx = xy_sq.sub(&yy_plus_xx);
        let cy = yy_plus_xx;
        let cz = yy_minus_xx;
        let ct = zz2.sub(&yy_minus_xx);

        Projective {
            x: cx.mul(&ct),
            y: cy.mul(&cz),
            z: cz.mul(&ct),
        }
    }

    /// `dbl-2008-hwcd` for `a = -1`, stopping at the completed form.
    ///
    /// Four squarings and no multiplications at all: every multiplication in a
    /// doubling belongs to the conversion out of the completed form, which is
    /// why it is worth not doing that conversion in full.
    fn double(&self) -> Completed<F> {
        let xx = self.x.square();
        let yy = self.y.square();
        let zz2 = {
            let t = self.z.square();
            t.add(&t)
        };
        let xy_sq = self.x.add(&self.y).square();
        let yy_plus_xx = yy.add(&xx);
        let yy_minus_xx = yy.sub(&xx);
        Completed {
            x: xy_sq.sub(&yy_plus_xx),
            y: yy_plus_xx,
            z: yy_minus_xx,
            t: zz2.sub(&yy_minus_xx),
        }
    }
}

impl<F: EdField> Ext<F> {
    /// The neutral element `(0, 1)`.
    /// `(x, y)` with `Z = 1`.
    pub(crate) fn from_affine(x: F, y: F) -> Ext<F> {
        Ext {
            x,
            y,
            z: F::ONE,
            t: x.mul(&y),
        }
    }

    /// The same point on another field.
    #[cfg(all(feature = "std", any(test, feature = "bench-internals")))]
    pub(crate) fn convert<G: EdField>(&self) -> Ext<G> {
        let c = |v: &F| G::from_portable(&v.to_portable());
        Ext {
            x: c(&self.x),
            y: c(&self.y),
            z: c(&self.z),
            t: c(&self.t),
        }
    }

    pub const IDENTITY: Self = Ext {
        x: F::ZERO,
        y: F::ONE,
        z: F::ONE,
        t: F::ZERO,
    };

    /// The complete `add-2008-hwcd-3` group law for `a = -1`.
    pub fn add(&self, other: &Ext<F>) -> Ext<F> {
        let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let c = self.t.mul(&F::D2).mul(&other.t);
        let d = self.z.mul(&other.z);
        let d = d.add(&d);

        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);

        Ext {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// Point doubling, `dbl-2008-hwcd` for `a = -1`.
    ///
    /// Adding a point to itself works and was what this did, but the general
    /// addition costs nine multiplications and needs both operands' `T`. The
    /// dedicated formula is four multiplications and four squarings, and does
    /// not read `T` at all -- doubling is a function of `X`, `Y` and `Z` alone.
    ///
    /// Worth the separate formula because scalar multiplication is doublings
    /// almost entirely: the non-adjacent form leaves about forty additions
    /// against two hundred and fifty-six doublings.
    pub fn double(&self) -> Ext<F> {
        let aa = self.x.square();
        let bb = self.y.square();
        let c = self.z.square();
        let c = c.add(&c);
        // a = -1, so D = a*A = -A.
        let d = aa.neg();
        // E = (X+Y)^2 - A - B, which is 2*X*Y without a multiplication.
        let xy = self.x.add(&self.y);
        let e = xy.square().sub(&aa).sub(&bb);
        let g = d.add(&bb);
        let f = g.sub(&c);
        let h = d.sub(&bb);

        Ext {
            x: e.mul(&f),
            y: g.mul(&h),
            t: e.mul(&h),
            z: f.mul(&g),
        }
    }

    /// Drop `T`, which a doubling does not read.
    fn to_projective(self) -> Projective<F> {
        Projective {
            x: self.x,
            y: self.y,
            z: self.z,
        }
    }

    /// Rearrange for repeated addition. See [`Niels`].
    fn to_niels(self) -> Niels<F> {
        Niels {
            ypx: self.y.add(&self.x),
            ymx: self.y.sub(&self.x),
            z: self.z,
            t2d: self.t.mul(&F::D2),
        }
    }

    /// `self + other`, in four multiplications, stopping at the completed form.
    ///
    /// The same `add-2008-hwcd-3` group law [`Point::add`] uses. It costs four
    /// rather than nine because `other` arrives with its sums, differences and
    /// `2d·T` already formed, and because the result is left completed rather
    /// than converted back.
    fn add_niels(&self, other: &Niels<F>) -> Completed<F> {
        let pp = self.y.add(&self.x).mul(&other.ypx);
        let mm = self.y.sub(&self.x).mul(&other.ymx);
        let tt2d = self.t.mul(&other.t2d);
        let zz = self.z.mul(&other.z);
        let zz2 = zz.add(&zz);
        Completed {
            x: pp.sub(&mm),
            y: pp.add(&mm),
            z: zz2.add(&tt2d),
            t: zz2.sub(&tt2d),
        }
    }

    /// `self - other`.
    ///
    /// Negating a Niels point swaps its sums and differences and negates
    /// `2d·T`, which is cheaper than negating the point it came from and
    /// rebuilding it.
    fn sub_niels(&self, other: &Niels<F>) -> Completed<F> {
        let pp = self.y.add(&self.x).mul(&other.ymx);
        let mm = self.y.sub(&self.x).mul(&other.ypx);
        let tt2d = self.t.mul(&other.t2d);
        let zz = self.z.mul(&other.z);
        let zz2 = zz.add(&zz);
        Completed {
            x: pp.sub(&mm),
            y: pp.add(&mm),
            z: zz2.sub(&tt2d),
            t: zz2.add(&tt2d),
        }
    }

    /// Rearrange for repeated addition, with `Z` divided out. See
    /// [`AffineNiels`].
    ///
    /// Costs a field inversion, which is why it is done when a table is built
    /// and never on a hot path.
    #[cfg(feature = "std")]
    pub(crate) fn to_affine_niels(self) -> AffineNiels<F> {
        let z_inv = self.z.invert();
        let x = self.x.mul(&z_inv);
        let y = self.y.mul(&z_inv);
        AffineNiels {
            ypx: y.add(&x),
            ymx: y.sub(&x),
            t2d: x.mul(&y).mul(&F::D2),
        }
    }

    /// `self + other`, in three multiplications.
    ///
    /// One fewer than [`Point::add_niels`]: `other` has `Z = 1`, so the
    /// product of the two `Z`s is just this one's, doubled.
    #[cfg(feature = "std")]
    pub(crate) fn add_affine_niels(&self, other: &AffineNiels<F>) -> Completed<F> {
        let pp = self.y.add(&self.x).mul(&other.ypx);
        let mm = self.y.sub(&self.x).mul(&other.ymx);
        let tt2d = self.t.mul(&other.t2d);
        let zz2 = self.z.add(&self.z);
        Completed {
            x: pp.sub(&mm),
            y: pp.add(&mm),
            z: zz2.add(&tt2d),
            t: zz2.sub(&tt2d),
        }
    }

    /// `self - other`, for an affine Niels point.
    ///
    /// Negating one of these swaps its sums and differences and negates
    /// `2d·x·y`, so the subtraction is the addition with two operands
    /// exchanged and one sign flipped. Doing it here rather than by negating a
    /// copy of the table entry avoids copying it at all -- an entry is three
    /// field elements, and the variable-time path has no reason to touch it
    /// with conditional moves.
    #[cfg(feature = "std")]
    pub(crate) fn sub_affine_niels(&self, other: &AffineNiels<F>) -> Completed<F> {
        let pp = self.y.add(&self.x).mul(&other.ymx);
        let mm = self.y.sub(&self.x).mul(&other.ypx);
        let tt2d = self.t.mul(&other.t2d);
        let zz2 = self.z.add(&self.z);
        Completed {
            x: pp.sub(&mm),
            y: pp.add(&mm),
            z: zz2.sub(&tt2d),
            t: zz2.add(&tt2d),
        }
    }

    /// Constant-time conditional move.
    fn cmov(&mut self, other: &Ext<F>, choice: Choice) {
        F::cmov(&mut self.x, &other.x, choice);
        F::cmov(&mut self.y, &other.y, choice);
        F::cmov(&mut self.z, &other.z, choice);
        F::cmov(&mut self.t, &other.t, choice);
    }

    /// Scalar multiplication, constant-time in the scalar.
    ///
    /// Every iteration performs a doubling *and* an addition, selecting between
    /// the two results with a conditional move, so the instruction trace is
    /// identical for every scalar.
    pub fn mul_scalar(&self, s: &[u8; 32]) -> Ext<F> {
        let mut acc = Ext::IDENTITY;
        for i in (0..256).rev() {
            acc = acc.double();
            let sum = acc.add(self);
            let bit = Choice::from_u8((s[i / 8] >> (i % 8)) & 1);
            acc.cmov(&sum, bit);
        }
        acc
    }

    /// Negate: `-(x, y, z, t)` is `(-x, y, z, -t)`.
    fn negate(&self) -> Ext<F> {
        Ext {
            x: self.x.neg(),
            y: self.y,
            z: self.z,
            t: self.t.neg(),
        }
    }

    /// Whether two points are the same, without leaving projective space.
    ///
    /// `(X : Y : Z)` stands for the affine point `(X/Z, Y/Z)`, so two are equal
    /// exactly when `X1*Z2 == X2*Z1` and `Y1*Z2 == Y2*Z1`. That is four
    /// multiplications.
    ///
    /// The obvious alternative is to compress both and compare the bytes, and
    /// that is what verification used to do -- but compression divides by `Z`,
    /// and a division here is an exponentiation: roughly two hundred and fifty
    /// squarings each, five hundred to answer a question four multiplications
    /// settle.
    ///
    /// `to_bytes` is used only to canonicalise the two sides before comparing,
    /// which costs a carry chain and no inversion.
    /// Whether eight times this point is the identity: whether it lies in the
    /// small subgroup the cofactor admits. Variable time; for public points.
    fn has_small_order(&self) -> bool {
        self.double()
            .double()
            .double()
            .eq_projective(&Ext::<F>::IDENTITY)
    }

    fn eq_projective(&self, other: &Ext<F>) -> bool {
        self.x.mul(&other.z).to_bytes() == other.x.mul(&self.z).to_bytes()
            && self.y.mul(&other.z).to_bytes() == other.y.mul(&self.z).to_bytes()
    }

    /// Whether `self` is the neutral element `(0 : 1 : 1)` without any
    /// multiplications (`X == 0` and `Y == Z`).
    #[cfg(feature = "std")]
    fn is_identity_projective(&self) -> bool {
        self.x.to_bytes() == [0u8; 32] && self.y.to_bytes() == self.z.to_bytes()
    }

    /// Compress to the 32-byte RFC 8032 encoding.
    pub fn compress(&self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(&z_inv);
        let y = self.y.mul(&z_inv);
        let mut out = y.to_bytes();
        // The sign of x rides in the top bit.
        out[31] |= x.is_negative().unwrap_u8() << 7;
        out
    }

    /// Decompress a 32-byte encoding, rejecting non-curve points and
    /// non-canonical encodings.
    ///
    /// RFC 8032 section 5.1.3: a y field of p or more fails to decode. Read
    /// modulo p it would name a curve point, under an encoding no correct
    /// encoder produces; nineteen such aliases exist, and accepting them makes
    /// one point answer to two encodings.
    pub fn decompress(bytes: &[u8; 32]) -> Option<Ext<F>> {
        let start = Decompression::<F>::start(bytes)?;
        let pow = start.uv7.pow22523();
        start.finish(&pow)
    }

    /// Two decompressions, their exponentiations run side by side.
    ///
    /// The exponentiation is 252 squarings in a single dependency chain, and
    /// two of them interleaved cost little more than one: each squaring has
    /// the other chain's to overlap with. One-shot verification on a field
    /// whose inversion is no cheaper than this decompresses both the public
    /// key and R, and this is how; see [`check_one_shot`].
    fn decompress_pair(a: &[u8; 32], b: &[u8; 32]) -> (Option<Ext<F>>, Option<Ext<F>>) {
        match (Decompression::<F>::start(a), Decompression::<F>::start(b)) {
            (Some(sa), Some(sb)) => {
                let (pa, pb) = F::pow22523_pair(&sa.uv7, &sb.uv7);
                (sa.finish(&pa), sb.finish(&pb))
            }
            (sa, sb) => (
                sa.and_then(|s| s.finish(&s.uv7.pow22523())),
                sb.and_then(|s| s.finish(&s.uv7.pow22523())),
            ),
        }
    }
}

/// A decompression up to its exponentiation: what comes before and after
/// `(u v^7)^((p-5)/8)`, separated so two can share it.
struct Decompression<F> {
    y: F,
    u: F,
    v: F,
    uv3: F,
    uv7: F,
    sign: Choice,
}

impl<F: EdField> Decompression<F> {
    fn start(bytes: &[u8; 32]) -> Option<Self> {
        let sign = Choice::from_u8(bytes[31] >> 7);
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = F::from_bytes(&y_bytes);
        // The encoding is public, so comparing it in variable time is fine.
        if y.to_bytes() != y_bytes {
            return None;
        }

        // Solve x^2 = (y^2 - 1) / (d*y^2 + 1).
        let y2 = y.square();
        let u = y2.sub(&F::ONE);
        let v = y2.mul(&F::D).add(&F::ONE);

        // x = u*v^3 * (u*v^7)^((p-5)/8)
        let v3 = v.square().mul(&v);
        let v7 = v3.square().mul(&v);
        Some(Self {
            y,
            u,
            v,
            uv3: u.mul(&v3),
            uv7: u.mul(&v7),
            sign,
        })
    }

    /// The rest, given `pow = (u v^7)^((p-5)/8)`.
    fn finish(&self, pow: &F) -> Option<Ext<F>> {
        let (y, u, v, sign) = (self.y, self.u, self.v, self.sign);
        let mut x = self.uv3.mul(pow);

        let check = v.mul(&x.square());
        let correct = check.ct_eq(&u);
        let flipped = check.ct_eq(&u.neg());
        if !bool::from(correct.or(flipped)) {
            // No square root exists: the encoding is not a curve point.
            return None;
        }
        // When only the flipped case matched, multiply by sqrt(-1).
        let alt = x.mul(&F::SQRT_M1);
        F::cmov(&mut x, &alt, flipped.and(correct.not()));

        // x = 0 with a set sign bit is the one non-canonical encoding.
        if bool::from(x.is_zero()) && bool::from(sign) {
            return None;
        }
        // Match the requested sign.
        let neg = x.neg();
        let wrong_sign = Choice::from_u8(x.is_negative().unwrap_u8() ^ sign.unwrap_u8());
        F::cmov(&mut x, &neg, wrong_sign);

        Some(Ext {
            x,
            y,
            z: F::ONE,
            t: x.mul(&y),
        })
    }
}

/// Fill the basepoint tables now, for the field this CPU selects; see
/// [`crate::prepare`].
#[cfg(feature = "std")]
pub(crate) fn prepare_tables() {
    fn prepare<F: Curve>() {
        basepoint_table::prepare::<F>();
    }
    dispatch!(prepare());
    // The radix-32 windows, where signing will read them: the four-limb
    // field without IFMA, with AVX2.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if let Some(t) = crate::f51x4::Ifma::get() {
        vector::prepare(t);
    } else if crate::fe64::available() && crate::fe64::edwards::Avx2::get().is_some() {
        fast::prepare_wide();
    }
}

/// `scalar * B`, through the precomputed table where there is one.
///
/// Every basepoint multiplication in this module goes through here rather than
/// calling `mul_scalar` on the basepoint directly, so the two paths cannot
/// drift apart and a caller cannot accidentally take the slow one.
///
/// Runs under Intel's MCDT mitigation (`ic_core::mcdt`): the IFMA path's
/// kernels use `vpmadd52luq`, `vpmadd52huq` and `vpmullq`, and on x86-64 the
/// compiler splits the secret scalar into signed digits with `pmullw` on its
/// bytes, on every field. docs/CONSTANT_TIME.md, "MXCSR configuration
/// dependent timing". The vector registers are cleared by the caller,
/// [`mul_basepoint_compressed`], after the compression too.
fn mul_basepoint<F: Curve>(scalar: &[u8; 32]) -> Ext<F> {
    let _mcdt = ic_core::mcdt::Guard::enter();
    #[cfg(feature = "std")]
    {
        basepoint_table::mul::<F>(scalar)
    }
    #[cfg(not(feature = "std"))]
    {
        mul_scalar_windowed(&basepoint::<F>(), scalar)
    }
}

/// `scalar * B`, compressed, on the field this CPU selects: what signing and
/// key derivation want, and the one place they choose the field.
///
/// Clears the vector registers when done, on every way out
/// (`ic_core::vregs`): the IFMA kernels end with `vzeroupper`, which keeps
/// the low halves, and the compression's inversion leaves secret-derived
/// coordinates in them.
fn mul_basepoint_compressed(scalar: &[u8; 32]) -> [u8; 32] {
    let _wipe = ic_core::vregs::Wipe::new();
    fn on<F: Curve>(scalar: &[u8; 32]) -> [u8; 32] {
        mul_basepoint::<F>(scalar).compress()
    }
    dispatch!(on(scalar))
}

/// The Montgomery `u` of `scalar * B`: X25519's public key for a clamped
/// scalar, through the basepoint table rather than the ladder.
///
/// RFC 7748 section 4.1 maps Ed25519's twisted Edwards curve to Curve25519
/// by `u = (1 + y) / (1 - y)`, and takes the Edwards basepoint to `u = 9`;
/// the map is a group isomorphism, so `u(k * B)` is the ladder's
/// `X25519(k, 9)`. In projective coordinates `y = Y / Z`, so
/// `u = (Z + Y) / (Z - Y)`: one inversion, as the ladder ends with.
///
/// The ladder walks 255 bits with a doubling and an addition at each; the
/// table is 64 additions and four doublings, the same constant-time scan
/// that Ed25519 key derivation already runs on a clamped secret of the same
/// shape. `Z - Y` is zero only at the identity, which a clamped scalar never
/// reaches: it is a nonzero multiple of 8 below 2^255, so it would have to be
/// a multiple of `8l`, which exceeds 2^255. Were it reached anyway,
/// `invert(0) = 0` makes the result 0, as the ladder's would be.
#[cfg(feature = "std")]
pub(crate) fn x25519_public_key(scalar: &[u8; 32]) -> [u8; 32] {
    // As `mul_basepoint_compressed`: the multiplication's kernels and the
    // map to `u` leave secret-derived values in the vector registers;
    // cleared on every way out (`ic_core::vregs`). The MCDT guard is
    // `mul_basepoint`'s.
    let _wipe = ic_core::vregs::Wipe::new();
    dispatch!(montgomery_u_of_base(scalar))
}

/// [`x25519_public_key`] on the field `F`.
#[cfg(feature = "std")]
fn montgomery_u_of_base<F: Curve>(scalar: &[u8; 32]) -> [u8; 32] {
    montgomery_u(&mul_basepoint::<F>(scalar))
}

/// `u = (Z + Y) / (Z - Y)`, the Montgomery `u` of an Edwards point, in
/// constant time: the inversion is the field's, as the ladder's is.
#[cfg(feature = "std")]
fn montgomery_u<F: EdField>(p: &Ext<F>) -> [u8; 32] {
    let num = p.z.add(&p.y);
    let den = p.z.sub(&p.y);
    num.mul(&den.invert()).to_bytes()
}

/// A basepoint multiplication mapped to `u`.
#[cfg(all(test, feature = "std"))]
pub(crate) type X25519PublicKeyPath = fn(&[u8; 32]) -> [u8; 32];

/// Every basepoint multiplication this build has, each mapped to `u` as
/// [`x25519_public_key`] maps the dispatched one: for the X25519 tests to
/// hold each to the ladder.
#[cfg(all(test, feature = "std"))]
pub(crate) fn x25519_public_key_paths() -> std::vec::Vec<(&'static str, X25519PublicKeyPath)> {
    let mut v: std::vec::Vec<(&'static str, X25519PublicKeyPath)> = std::vec![
        ("dispatched", x25519_public_key),
        ("table, portable field", montgomery_u_of_base::<Fe>),
        ("generic table walk, portable field", |s| {
            montgomery_u(&basepoint_table::mul_generic::<Fe>(s))
        }),
    ];
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    if crate::fe64::available() {
        v.push(("generic table walk, four-limb field", |s| {
            montgomery_u(&basepoint_table::mul_generic::<crate::fe64::Fe64>(s))
        }));
        v.push(("one block per operation, four-limb field", |s| {
            montgomery_u(&fast::mul_base_narrow(s))
        }));
        if crate::fe64::edwards::Avx2::get().is_some() {
            v.push((
                "radix-32 windows, AVX2",
                |s| match crate::fe64::edwards::Avx2::get() {
                    Some(t) => montgomery_u(&fast::mul_base_wide(t, s)),
                    None => unreachable!("checked above"),
                },
            ));
        }
        if crate::f51x4::Ifma::get().is_some() {
            v.push(("four lanes, IFMA", |s| match crate::f51x4::Ifma::get() {
                Some(t) => montgomery_u(&vector::mul_base(t, s)),
                None => unreachable!("checked above"),
            }));
        }
    }
    v
}

/// `[k]A + [s]B`, in one pass, variable time in both scalars.
///
/// Verification needs two scalar multiplications and then compares the
/// results. Done separately that is two independent runs of doublings -- and
/// the doublings are the whole cost, some two hundred and fifty-five of them
/// against forty-odd additions. Run together they are shared: one chain of
/// doublings, with each scalar contributing an addition at the positions where
/// its own recoding is non-zero.
///
/// The basepoint half also stops paying for constant time here. `mul_basepoint`
/// selects a table entry by reading all eight and moving conditionally, because
/// a signing scalar is secret. Nothing in a verification is: the signature, the
/// public key and the message are all in the clear, so the table is indexed
/// directly and the window widened to eight, which is a table built once and
/// about a third as many additions.
///
/// Both properties are why this is not the function signing calls.
/// [`double_scalar_mul_vartime`], reachable from the benchmark.
///
/// The benchmark lives outside this workspace and cannot see private items,
/// and comparing whole signatures cannot separate "our field arithmetic is
/// slower" from "our scalar multiplication does more work". This is how that
/// question gets answered rather than guessed at.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn double_scalar_mul_vartime_for_bench(a: &Point, k: &[u8; 32], s: &[u8; 32]) -> Point {
    fn on<F: Curve>(a: &Ext<Fe>, k: &[u8; 32], s: &[u8; 32]) -> Point {
        Point(double_scalar_mul_vartime(&a.convert::<F>(), k, s).convert::<Fe>())
    }
    dispatch!(on(&a.0, k, s))
}

/// `scalar * p` in constant time, four bits at a time, for scalars below
/// `2^255`.
///
/// What `no_std` signing uses in place of the precomputed table, and the same
/// algorithm with the table built per call: the scalar becomes 64 signed
/// radix-16 digits, `1..=8` times `p` are computed on the stack, and each digit
/// selects one of them by reading all eight with conditional moves. That is
/// 252 doublings and 64 additions, against 256 of each for
/// [`Point::mul_scalar`]'s bit-at-a-time ladder, and eight entries of 160 bytes
/// that are gone when it returns -- which is the constraint `no_std` exists
/// for.
///
/// Every scalar reaching it is a clamped secret or a value reduced modulo the
/// group order, which is what [`signed_digits`] needs. [`Point::mul_scalar`]
/// remains the public operation and takes any 32 bytes.
#[cfg(any(not(feature = "std"), test))]
fn mul_scalar_windowed<F: EdField>(p: &Ext<F>, scalar: &[u8; 32]) -> Ext<F> {
    let mut multiples = [*p; 8];
    for i in 1..8 {
        multiples[i] = multiples[i - 1].add(p);
    }
    let table: [Niels<F>; 8] = core::array::from_fn(|i| multiples[i].to_niels());

    // `digit * p` for a digit in `[-8, 8]`, without indexing by the digit.
    let select = |digit: i8| -> Niels<F> {
        let negative = Choice::from_u8((digit as u8) >> 7);
        let magnitude = ((digit as i16 ^ (digit as i16 >> 7)) - (digit as i16 >> 7)) as u8;
        let mut out = Niels::IDENTITY;
        for (i, entry) in table.iter().enumerate() {
            out.cmov(entry, Choice::from_u8(u8::from(magnitude == (i as u8 + 1))));
        }
        out.conditional_negate(negative);
        out
    };

    let digits = signed_digits(scalar);
    let mut acc = Ext::IDENTITY.add_niels(&select(digits[63])).to_extended();
    for i in (0..63).rev() {
        // Times sixteen: three doublings that never need `T`, then one that
        // does, since the addition after it reads `T`.
        let mut q = acc.to_projective();
        for _ in 0..3 {
            q = q.double_projective();
        }
        acc = q.double().to_extended();
        acc = acc.add_niels(&select(digits[i])).to_extended();
    }
    acc
}

/// `1, 3, 5 .. 15` times `p`, in Niels form.
fn odd_multiples<F: EdField>(p: &Ext<F>) -> [Niels<F>; 8] {
    let twice = p.double();
    let mut odd = [*p; 8];
    for i in 1..8 {
        odd[i] = odd[i - 1].add(&twice);
    }
    core::array::from_fn(|i| odd[i].to_niels())
}

/// `1, 3, 5, 7` times `p`, in Niels form, for half-size 128-bit verification.
#[cfg(feature = "std")]
pub(crate) fn odd_multiples_w4<F: EdField>(p: &Ext<F>) -> [Niels<F>; 4] {
    let twice = p.double();
    let mut odd = [*p; 4];
    for i in 1..4 {
        odd[i] = odd[i - 1].add(&twice);
    }
    core::array::from_fn(|i| odd[i].to_niels())
}

/// Signed radix-32 digits per scalar: 51 cover 255 bits, and the 52nd takes
/// the last carry.
#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
pub(crate) const DIGITS32: usize = 52;

#[cfg(all(
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
/// A scalar below `2^256` as 52 signed radix-32 digits, each in `[-16, 16]`,
/// `sum d_i 32^i`; the last is the final carry, 0 or 1 for a scalar below
/// `2^255`.
///
/// Five-bit fields, then each digit above 15 traded for one more in the
/// next: arithmetic only, the same for every scalar, as [`signed_digits`]
/// does in radix 16.
pub(crate) fn signed_digits32(scalar: &[u8; 32]) -> [i8; DIGITS32] {
    // The field at bit 5i, from the two bytes it can span.
    #[inline(always)]
    fn field(scalar: &[u8; 32], i: usize) -> i8 {
        let bit = 5 * i;
        let lo = u16::from(scalar[bit / 8]);
        let hi = u16::from(*scalar.get(bit / 8 + 1).unwrap_or(&0));
        (((lo | (hi << 8)) >> (bit % 8)) & 31) as i8
    }
    // Written out with literal indices, as `scalar::reduce_wide_portable`'s
    // steps are: as loops LLVM kept them rolled, and a rolled loop is a jump
    // the compiled-code gate cannot tell from a secret one
    // (`ct_ed25519_digits32` in scripts/check-ct.py).
    macro_rules! fields {
        ($($i:literal)*) => { [$(field(scalar, $i)),*] };
    }
    let mut d: [i8; DIGITS32] = fields!(
        0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25
        26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51
    );
    macro_rules! carries {
        ($($i:literal)*) => {$({
            let carry = (d[$i] + 16) >> 5;
            d[$i] -= carry << 5;
            d[$i + 1] += carry;
        })*};
    }
    carries!(
        0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25
        26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50
    );
    d
}

/// The scalar as 64 signed radix-16 digits, each in `[-8, 8]`.
///
/// A nibble above 8 becomes `nibble - 16` with a carry into the next digit,
/// which is what keeps a table to the positive multiples.
///
/// Only the first 63 digits are recoded. The last one is left to absorb the
/// final carry, because a carry *out* of the top would be a factor of `16^64`
/// with nowhere to go -- silently dropping it would give the wrong point. That
/// works because every scalar reaching here has its top byte at most 127: the
/// clamped secret has bit 255 cleared by construction, and `r` and `s` are
/// reduced modulo the group order and so are far smaller. The top nibble is
/// then at most 7, one carry takes it to 8, and 8 is in range.
///
/// The first version of this recoded all 64 and dropped that carry. The
/// agreement test below caught it.
fn signed_digits(scalar: &[u8; 32]) -> [i8; 64] {
    debug_assert!(
        scalar[31] <= 127,
        "the top digit can only absorb the final carry for scalars below 2^255"
    );

    let mut nibbles = [0i8; 64];
    for (i, byte) in scalar.iter().enumerate() {
        nibbles[i * 2] = (byte & 0x0f) as i8;
        nibbles[i * 2 + 1] = (byte >> 4) as i8;
    }

    for i in 0..63 {
        let carry = (nibbles[i] + 8) >> 4;
        nibbles[i] -= carry << 4;
        nibbles[i + 1] += carry;
    }
    nibbles
}

#[cfg(feature = "std")]
fn double_scalar_mul_vartime<F: Curve>(a: &Ext<F>, k: &[u8; 32], s: &[u8; 32]) -> Ext<F> {
    F::double_mul(a, k, s)
}

/// [`double_scalar_mul_vartime`] in the field's own arithmetic, one method
/// call per operation.
#[cfg(feature = "std")]
fn double_scalar_mul_vartime_generic<F: Curve>(a: &Ext<F>, k: &[u8; 32], s: &[u8; 32]) -> Ext<F> {
    basepoint_table::prepare::<F>();
    shared_doublings(a, k, &wnaf(s, 8), |e, digit| {
        let n = basepoint_table::odd_multiple::<F>((digit.unsigned_abs() as usize) / 2);
        if digit > 0 {
            e.add_affine_niels(n)
        } else {
            e.sub_affine_niels(n)
        }
    })
}

/// [`double_scalar_mul_vartime`] with no stored table: the basepoint's odd
/// multiples are built per call, the same way `A`'s are, and read at width 5.
///
/// What `no_std` verification uses. It keeps the part that matters -- one chain
/// of doublings shared by both scalars, where computing `[S]B` and `[k]A`
/// separately would run two -- and gives up only the wider window, which is
/// the part that needs storage.
#[cfg(any(not(feature = "std"), test))]
fn double_scalar_mul_vartime_no_table<F: EdField>(
    a: &Ext<F>,
    k: &[u8; 32],
    s: &[u8; 32],
) -> Ext<F> {
    let odd_b = odd_multiples(&basepoint::<F>());
    shared_doublings(a, k, &wnaf(s, 5), |e, digit| {
        let n = &odd_b[(digit.unsigned_abs() as usize) / 2];
        if digit > 0 {
            e.add_niels(n)
        } else {
            e.sub_niels(n)
        }
    })
}

/// The loop both of those share: `[k]A` at width 5, plus whatever `add_b` adds
/// at each non-zero digit of `naf_b`, over a single chain of doublings.
#[inline(always)]
fn shared_doublings<F: EdField>(
    a: &Ext<F>,
    k: &[u8; 32],
    naf_b: &[i8; 258],
    add_b: impl Fn(&Ext<F>, i8) -> Completed<F>,
) -> Ext<F> {
    // 1A, 3A, 5A .. 15A, in Niels form, built for this call.
    let odd_a = odd_multiples(a);
    let naf_a = wnaf(k, 5);

    // Start at the highest position either recoding reaches, so the leading
    // doublings of the identity are skipped.
    let mut i = 257;
    while i > 0 && naf_a[i] == 0 && naf_b[i] == 0 {
        i -= 1;
    }

    // The accumulator is carried in whichever form the next step wants: a
    // doubling reads only X, Y and Z, and an addition is the only thing that
    // reads T. So a position with no addition pays three multiplications to
    // come out of the completed form instead of four.
    let mut acc = Ext::IDENTITY.to_projective();
    loop {
        // Nothing to add here, which is the common case: double straight back
        // to projective without materialising the completed form.
        if naf_a[i] == 0 && naf_b[i] == 0 {
            acc = acc.double_projective();
            if i == 0 {
                return acc.to_extended_from_projective();
            }
            i -= 1;
            continue;
        }
        let mut t = acc.double();
        if naf_a[i] != 0 {
            let e = t.to_extended();
            let n = &odd_a[(naf_a[i].unsigned_abs() as usize) / 2];
            t = if naf_a[i] > 0 {
                e.add_niels(n)
            } else {
                e.sub_niels(n)
            };
        }
        if naf_b[i] != 0 {
            t = add_b(&t.to_extended(), naf_b[i]);
        }
        if i == 0 {
            return t.to_extended();
        }
        acc = t.to_projective();
        i -= 1;
    }
}

/// `[u0]B + [u1](2^128 B) + [v1](neg_a) + [v0](neg_r)` in one shared chain of
/// at most 137 doublings, variable time, on the field's own arithmetic.
#[cfg(feature = "std")]
fn quad_mul_vartime_generic<F: Curve>(
    neg_a: &Ext<F>,
    neg_r: &Ext<F>,
    hs: &HalfSizeScalars,
) -> Ext<F> {
    basepoint_table::prepare::<F>();
    let odd_a = odd_multiples_w4(neg_a);
    let odd_r = odd_multiples_w4(neg_r);
    let (naf_u0, len_u0) = wnaf_half(&hs.u0, 8, false);
    let (naf_u1, len_u1) = wnaf_half(&hs.u1, 8, false);
    let (naf_a, len_a) = wnaf_half(&hs.v1, 4, hs.v1_neg);
    let (naf_r, len_r) = wnaf_half(&hs.v0, 4, false);

    let top = len_u0.max(len_u1).max(len_a).max(len_r);
    if top == 0 {
        return Ext::IDENTITY;
    }
    let mut acc = Ext::IDENTITY.to_projective();
    for i in (0..top).rev() {
        let (da, dr, d0, d1) = (naf_a[i], naf_r[i], naf_u0[i], naf_u1[i]);
        if da == 0 && dr == 0 && d0 == 0 && d1 == 0 {
            acc = acc.double_projective();
            if i == 0 {
                return acc.to_extended_from_projective();
            }
            continue;
        }
        let mut t = acc.double();
        if da != 0 {
            let e = t.to_extended();
            let n = &odd_a[(da.unsigned_abs() as usize) / 2];
            t = if da > 0 {
                e.add_niels(n)
            } else {
                e.sub_niels(n)
            };
        }
        if dr != 0 {
            let e = t.to_extended();
            let n = &odd_r[(dr.unsigned_abs() as usize) / 2];
            t = if dr > 0 {
                e.add_niels(n)
            } else {
                e.sub_niels(n)
            };
        }
        if d0 != 0 {
            let e = t.to_extended();
            let n = basepoint_table::odd_multiple::<F>((d0.unsigned_abs() as usize) / 2);
            t = if d0 > 0 {
                e.add_affine_niels(n)
            } else {
                e.sub_affine_niels(n)
            };
        }
        if d1 != 0 {
            let e = t.to_extended();
            let n = basepoint_table::odd_high_multiple::<F>((d1.unsigned_abs() as usize) / 2);
            t = if d1 > 0 {
                e.add_affine_niels(n)
            } else {
                e.sub_affine_niels(n)
            };
        }
        if i == 0 {
            return t.to_extended();
        }
        acc = t.to_projective();
    }
    Ext::IDENTITY
}

/// [`mul_basepoint`], reachable from the benchmark. See
/// [`double_scalar_mul_vartime_for_bench`].
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub fn mul_basepoint_for_bench(scalar: &[u8; 32]) -> Point {
    fn on<F: Curve>(scalar: &[u8; 32]) -> Point {
        Point(mul_basepoint::<F>(scalar).convert::<Fe>())
    }
    dispatch!(on(scalar))
}

/// The basepoint in `F`.
fn basepoint<F: EdField>() -> Ext<F> {
    Ext {
        x: F::from_limbs51(BASEPOINT_X),
        y: F::from_limbs51(BASEPOINT_Y),
        z: F::ONE,
        t: F::from_limbs51(BASEPOINT_T),
    }
}

/// The basepoint in extended coordinates, `Z = 1` and `T = XY`.
///
/// It used to be decompressed from [`BASEPOINT_COMPRESSED`] on every call,
/// which is a field square root -- about a tenth of a signature on the `no_std`
/// path, where nothing caches it. The limbs were computed outside this crate
/// from `y = 4/5` and the curve equation, and
/// `the_basepoint_constant_is_the_decompressed_encoding` holds them to what
/// decompressing the RFC 8032 encoding gives.
const BASEPOINT_X: [u64; 5] = [
    1_738_742_601_995_546,
    1_146_398_526_822_698,
    2_070_867_633_025_821,
    562_264_141_797_630,
    587_772_402_128_613,
];
const BASEPOINT_Y: [u64; 5] = [
    1_801_439_850_948_184,
    1_351_079_888_211_148,
    450_359_962_737_049,
    900_719_925_474_099,
    1_801_439_850_948_198,
];
const BASEPOINT_T: [u64; 5] = [
    1_841_354_044_333_475,
    16_398_895_984_059,
    755_974_180_946_558,
    900_171_276_175_154,
    1_821_297_809_914_039,
];

/// RFC 8032 Ed25519 (PureEdDSA over Curve25519 with SHA-512).
pub struct Ed25519;

impl Algorithm for Ed25519 {
    const ID: &'static str = "ed25519";
    const NAME: &'static str = "Ed25519";
}

/// Expand a 32-byte seed into the clamped scalar and the nonce prefix, as
/// RFC 8032 section 5.1.5 does, written into `scalar` and `prefix` where the
/// caller keeps them. The hash, which is both, is wiped once they are
/// copied out. Into the caller's arrays rather than returned: a returned
/// pair is built in this frame and copied, and the copy left here is not
/// the caller's to wipe.
fn expand_seed(seed: &[u8], scalar: &mut [u8; 32], prefix: &mut [u8; 32]) {
    let mut h = Sha512::digest(seed);
    scalar.copy_from_slice(&h.as_ref()[..32]);
    prefix.copy_from_slice(&h.as_ref()[32..]);
    h.zeroize();
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
}

/// Width-`w` non-adjacent form of a 256-bit little-endian scalar, read in
/// place with a carry rather than shifted limb-by-limb.
///
/// Each non-zero digit is odd and lies in `[-(2^(w-1) - 1), 2^(w-1) - 1]`, and
/// no two non-zero digits are within `w` places of each other, which puts the
/// density near `1/(w+1)`. Variable time, for public verification scalars.
///
/// `w` must be at most 8, so that every digit fits an `i8`.
fn wnaf(scalar: &[u8; 32], w: u32) -> [i8; 258] {
    debug_assert!((2..=8).contains(&w), "window width out of range");
    let w = w as usize;
    let half = 1i32 << (w - 1);
    let full = 1i32 << w;
    let mask = (full - 1) as u64;

    let mut k = [0u64; 4];
    for (i, limb) in k.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&scalar[i * 8..i * 8 + 8]);
        *limb = u64::from_le_bytes(b);
    }

    #[inline(always)]
    fn read(k: &[u64; 4], pos: usize) -> u64 {
        let word = pos / 64;
        let shift = pos % 64;
        if word >= 4 {
            0
        } else if shift == 0 || word == 3 {
            k[word] >> shift
        } else {
            (k[word] >> shift) | (k[word + 1] << (64 - shift))
        }
    }

    let mut naf = [0i8; 258];
    let mut carry = 0u64;
    let mut pos = 0usize;
    while pos < 256 || carry != 0 {
        let bit = (read(&k, pos) & 1) + carry;
        if bit & 1 == 0 {
            carry = bit >> 1;
            pos += 1;
        } else {
            let mut v = ((read(&k, pos) & mask) + carry) as i32;
            if v >= half {
                v -= full;
                carry = 1;
            } else {
                carry = 0;
            }
            naf[pos] = v as i8;
            pos += w;
        }
    }
    naf
}

/// Width-`w` non-adjacent form of a scalar strictly below `2^136`, returning
/// `(digits, len)` where all digits at or above `len` are zero. When `negate`
/// is true every digit is negated. Variable time, for public verification
/// scalars.
#[cfg(any(feature = "std", test))]
pub(crate) fn wnaf_half(scalar: &[u64; 3], w: u32, negate: bool) -> ([i8; 138], usize) {
    debug_assert!((2..=8).contains(&w), "window width out of range");
    debug_assert!(scalar[2] < 256, "half-size scalar must be below 2^136");
    let w = w as usize;
    let half = 1i32 << (w - 1);
    let full = 1i32 << w;
    let mask = (full - 1) as u64;

    #[inline(always)]
    fn read(k: &[u64; 3], pos: usize) -> u64 {
        let word = pos / 64;
        let shift = pos % 64;
        if word >= 3 {
            0
        } else if shift == 0 || word == 2 {
            k[word] >> shift
        } else {
            (k[word] >> shift) | (k[word + 1] << (64 - shift))
        }
    }

    let mut naf = [0i8; 138];
    let mut carry = 0u64;
    let mut pos = 0usize;
    let mut len = 0usize;
    while pos < 136 || carry != 0 {
        let bit = (read(scalar, pos) & 1) + carry;
        if bit & 1 == 0 {
            carry = bit >> 1;
            pos += 1;
        } else {
            let mut v = ((read(scalar, pos) & mask) + carry) as i32;
            if v >= half {
                v -= full;
                carry = 1;
            } else {
                carry = 0;
            }
            naf[pos] = if negate { -v as i8 } else { v as i8 };
            len = pos + 1;
            pos += w;
        }
    }
    (naf, len)
}

/// Half-size verification scalars produced by [`half_size_scalars`]:
/// `[S]B + [k](-A) + (-R) == O` holds in `E(F_p)` if and only if
/// `[u0]B + [u1](2^128 B) + [v1](-A) + [v0](-R) == O`.
#[cfg(any(feature = "std", test))]
pub(crate) struct HalfSizeScalars {
    /// `u mod 2^128`, where `u = (v0 * S) mod L`.
    pub(crate) u0: [u64; 3],
    /// `floor(u / 2^128)`, below `2^125`.
    pub(crate) u1: [u64; 3],
    /// `|v1|`, below `2^136`.
    pub(crate) v1: [u64; 3],
    /// Sign of `v1` (`true` when `v1 < 0`).
    pub(crate) v1_neg: bool,
    /// `v0`, odd and strictly in `(0, 2^136)`.
    pub(crate) v0: [u64; 3],
}

/// `8 * L` as four little-endian 64-bit limbs, computed from `scalar::L`.
///
/// The full group `E(F_p)` has order `8 * L`. Reducing `v0 * k == v1` modulo
/// `8 * L` (rather than `L`) ensures `[q * 8 * L](-A) = O` even when a valid
/// public key `A` carries a non-trivial 8-torsion component, preserving exact
/// RFC 8032 cofactorless verification semantics.
#[cfg(any(feature = "std", test))]
const EIGHT_L: [u64; 4] = {
    let mut l = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let b = scalar::L;
        l[i] = u64::from_le_bytes([
            b[8 * i],
            b[8 * i + 1],
            b[8 * i + 2],
            b[8 * i + 3],
            b[8 * i + 4],
            b[8 * i + 5],
            b[8 * i + 6],
            b[8 * i + 7],
        ]);
        i += 1;
    }
    [
        l[0] << 3,
        (l[1] << 3) | (l[0] >> 61),
        (l[2] << 3) | (l[1] >> 61),
        (l[3] << 3) | (l[2] >> 61),
    ]
};

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn bitlen_u256(a: &[u64; 4]) -> usize {
    for i in (0..4).rev() {
        if a[i] != 0 {
            return (i + 1) * 64 - a[i].leading_zeros() as usize;
        }
    }
    0
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn shr_u256_to_u64(a: &[u64; 4], shift: usize) -> u64 {
    let w = shift / 64;
    let s = shift % 64;
    if w >= 4 {
        0
    } else if s == 0 || w == 3 {
        a[w] >> s
    } else {
        (a[w] >> s) | (a[w + 1] << (64 - s))
    }
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn shl_u256(a: &[u64; 4], shift: usize) -> [u64; 4] {
    let w = shift / 64;
    let s = shift % 64;
    let mut out = [0u64; 4];
    for i in w..4 {
        let mut v = a[i - w] << s;
        if s != 0 && i > w {
            v |= a[i - w - 1] >> (64 - s);
        }
        out[i] = v;
    }
    out
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn shr1_u256(a: &[u64; 4]) -> [u64; 4] {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        a[3] >> 1,
    ]
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn ge_u256(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn sub_u256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 | b2);
    }
    out
}

#[cfg(any(feature = "std", test))]
#[inline(always)]
fn add_u256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = u64::from(c1 | c2);
    }
    out
}

/// Low 256 bits of `a * m` (exact modulo `2^256`).
#[cfg(any(feature = "std", test))]
#[inline(always)]
fn mul_u256_u64_low(a: &[u64; 4], m: u64) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    let m = u128::from(m);
    for i in 0..4 {
        let p = u128::from(a[i]) * m + carry;
        out[i] = p as u64;
        carry = p >> 64;
    }
    out
}

/// `a * b + c` in 256 bits, returning `None` if it overflows 256 bits.
#[cfg(any(feature = "std", test))]
fn mul_add_u256_checked(a: &[u64; 4], b: &[u64; 4], c: &[u64; 4]) -> Option<[u64; 4]> {
    let mut acc = [0u64; 8];
    acc[..4].copy_from_slice(c);
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let p = u128::from(a[i]) * u128::from(b[j]) + u128::from(acc[i + j]) + carry;
            acc[i + j] = p as u64;
            carry = p >> 64;
        }
        acc[i + 4] = acc[i + 4].wrapping_add(carry as u64);
    }
    if (acc[4] | acc[5] | acc[6] | acc[7]) != 0 {
        None
    } else {
        Some([acc[0], acc[1], acc[2], acc[3]])
    }
}

/// Exact 256-bit quotient and remainder `a = q * b + rem` for `b != 0`.
#[cfg(any(feature = "std", test))]
fn divmod_u256(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], [u64; 4]) {
    let mut q = [0u64; 4];
    let mut rem = a;
    let ba = bitlen_u256(&a);
    let bb = bitlen_u256(&b);
    if ba < bb {
        return (q, rem);
    }
    let mut shift = ba - bb;
    let mut d = shl_u256(&b, shift);
    loop {
        if ge_u256(&rem, &d) {
            rem = sub_u256(&rem, &d);
            q[shift / 64] |= 1u64 << (shift % 64);
        }
        if shift == 0 {
            break;
        }
        shift -= 1;
        d = shr1_u256(&d);
    }
    (q, rem)
}

/// Find half-size verification scalars `(u0, u1, v1, v0)` from public `(k, s)`
/// via Lehmer-accelerated extended Euclidean reduction on `(8 * L, k)`.
///
/// Guarantees:
/// - `v0 * k == v1 (mod 8 * L)`
/// - `v0` is **odd** and `0 < v0 < 2^136 < L`, so `gcd(v0, 8 * L) = 1` and
///   multiplication by `v0` is an automorphism of `E(F_p)`
/// - `|v1| < 2^136`
/// - `u0 + u1 * 2^128 == (v0 * s) mod L` with `u0 < 2^128`, `u1 < 2^125`
///
/// Returns `None` on the rare inputs (under 0.001%, e.g. `k = L - 1`) where no
/// odd candidate fits below `2^136`, so the caller falls back to the full
/// 256-bit verification equation. Variable time, for public verification
/// scalars only.
#[cfg(any(feature = "std", test))]
pub(crate) fn half_size_scalars(k: &[u8; 32], s: &[u8; 32]) -> Option<HalfSizeScalars> {
    let mut r0 = EIGHT_L;
    let mut r1 = [0u64; 4];
    for (i, limb) in r1.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&k[8 * i..8 * i + 8]);
        *limb = u64::from_le_bytes(b);
    }
    // Invariant: `r0 == t0 * k (mod 8*L)`, `r1 == t1 * k (mod 8*L)`, with
    // `t0_neg != t1_neg` so `t` updates are always additions of magnitudes.
    let mut t0_mag = [0u64; 4];
    let mut t0_neg = true;
    let mut t1_mag = [1u64, 0, 0, 0];
    let mut t1_neg = false;

    const COF_CAP: u64 = 1u64 << 61;

    while (r1[2] | r1[3]) != 0 {
        let bl0 = bitlen_u256(&r0);
        let shift = bl0.saturating_sub(63);
        let a0 = shr_u256_to_u64(&r0, shift);
        let b0 = shr_u256_to_u64(&r1, shift);
        let stop_b = if shift >= 128 {
            1u64
        } else {
            1u64 << (128 - shift)
        };

        // Lehmer 64-bit inner loop: exact Knuth stopping bounds guarantee the
        // quotients match full-width Euclid and `r1` stays >= 2^128.
        let (mut a, mut b) = (a0, b0);
        let (mut u0, mut v0, mut u1, mut v1) = (1u64, 0u64, 0u64, 1u64);
        let mut odd_steps = false;
        loop {
            let (q, next_odd) = if !odd_steps {
                if b < stop_b.saturating_add(u1) || a < v0 {
                    break;
                }
                let q = (a - v0) / (b + v1);
                if q == 0 || q != (a + u0) / (b - u1) {
                    break;
                }
                (q, true)
            } else {
                if b < stop_b.saturating_add(v1) || a < u0 {
                    break;
                }
                let q = (a - u0) / (b + u1);
                if q == 0 || q != (a + v0) / (b - v1) {
                    break;
                }
                (q, false)
            };
            let nu1 = u128::from(u0) + u128::from(q) * u128::from(u1);
            let nv1 = u128::from(v0) + u128::from(q) * u128::from(v1);
            if nu1 >= u128::from(COF_CAP) || nv1 >= u128::from(COF_CAP) {
                break;
            }
            let nb = a - q * b;
            a = b;
            b = nb;
            u0 = u1;
            u1 = nu1 as u64;
            v0 = v1;
            v1 = nv1 as u64;
            odd_steps = next_odd;
        }

        if v0 != 0 || odd_steps {
            // Apply the 2x2 Lehmer matrix. Differences fit in [0, 2^256), so
            // exact low-256-bit arithmetic produces the exact result.
            let (nr0, nr1) = if !odd_steps {
                (
                    sub_u256(&mul_u256_u64_low(&r0, u0), &mul_u256_u64_low(&r1, v0)),
                    sub_u256(&mul_u256_u64_low(&r1, v1), &mul_u256_u64_low(&r0, u1)),
                )
            } else {
                (
                    sub_u256(&mul_u256_u64_low(&r1, v0), &mul_u256_u64_low(&r0, u0)),
                    sub_u256(&mul_u256_u64_low(&r0, u1), &mul_u256_u64_low(&r1, v1)),
                )
            };
            let nt0 = add_u256(
                &mul_u256_u64_low(&t0_mag, u0),
                &mul_u256_u64_low(&t1_mag, v0),
            );
            let nt1 = add_u256(
                &mul_u256_u64_low(&t0_mag, u1),
                &mul_u256_u64_low(&t1_mag, v1),
            );
            r0 = nr0;
            r1 = nr1;
            t0_mag = nt0;
            t1_mag = nt1;
            if odd_steps {
                core::mem::swap(&mut t0_neg, &mut t1_neg);
            }
        } else {
            let (q, r2) = divmod_u256(r0, r1);
            let t2_mag = mul_add_u256_checked(&q, &t1_mag, &t0_mag)?;
            let t2_neg = t0_neg;
            r0 = r1;
            r1 = r2;
            t0_mag = t1_mag;
            t0_neg = t1_neg;
            t1_mag = t2_mag;
            t1_neg = t2_neg;
        }
    }

    let fits_136 = |x: &[u64; 4]| x[3] == 0 && x[2] < 256;
    // Pick an odd v0 (gcd(v0, 8*L) == 1) with both v0 and |v1| below 2^136.
    let (v0_4, v1_4, v1_neg) = if (t1_mag[0] & 1) == 1 && fits_136(&t1_mag) && fits_136(&r1) {
        (t1_mag, r1, t1_neg)
    } else {
        let mut chosen = None;
        if (r1[0] | r1[1] | r1[2] | r1[3]) != 0 {
            let (q, r2) = divmod_u256(r0, r1);
            if let Some(t2_mag) = mul_add_u256_checked(&q, &t1_mag, &t0_mag) {
                if (t2_mag[0] & 1) == 1 && fits_136(&t2_mag) && fits_136(&r2) {
                    chosen = Some((t2_mag, r2, t0_neg));
                }
            }
        }
        if chosen.is_none() && (t0_mag[0] & 1) == 1 && fits_136(&t0_mag) && fits_136(&r0) {
            chosen = Some((t0_mag, r0, t0_neg));
        }
        chosen?
    };

    let mut v0_bytes = [0u8; 32];
    for i in 0..3 {
        v0_bytes[8 * i..8 * i + 8].copy_from_slice(&v0_4[i].to_le_bytes());
    }
    let u_bytes = scalar::mul_add(&v0_bytes, s, &[0u8; 32]);
    let le = |off: usize| -> u64 {
        u64::from_le_bytes([
            u_bytes[off],
            u_bytes[off + 1],
            u_bytes[off + 2],
            u_bytes[off + 3],
            u_bytes[off + 4],
            u_bytes[off + 5],
            u_bytes[off + 6],
            u_bytes[off + 7],
        ])
    };
    Some(HalfSizeScalars {
        u0: [le(0), le(8), 0],
        u1: [le(16), le(24), 0],
        v1: [v1_4[0], v1_4[1], v1_4[2]],
        v1_neg,
        v0: [v0_4[0], v0_4[1], v0_4[2]],
    })
}

/// `SHA-512(parts...)` reduced modulo the group order. The unreduced hash
/// is wiped: for the nonce `r` it is as secret as `r`.
///
/// On x86-64 under `std`, short inputs (at most 256 bytes total) are assembled
/// into a wiped stack buffer and passed to `Sha512::digest` so they hit the
/// register-only AVX2+BMI2 one-shot path instead of initialising and wiping a
/// streaming `Core512` state.
fn hash_to_scalar(parts: &[&[u8]]) -> [u8; 32] {
    let mut digest = {
        #[cfg(all(feature = "std", target_arch = "x86_64"))]
        {
            let total: usize = parts.iter().map(|p| p.len()).sum();
            if total <= 256 {
                let mut buf = [0u8; 256];
                let mut n = 0;
                for p in parts {
                    buf[n..n + p.len()].copy_from_slice(p);
                    n += p.len();
                }
                let d = Sha512::digest(&buf[..n]);
                buf[..n].zeroize();
                d
            } else {
                let mut h = Sha512::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize()
            }
        }
        #[cfg(not(all(feature = "std", target_arch = "x86_64")))]
        {
            let mut h = Sha512::new();
            for p in parts {
                h.update(p);
            }
            h.finalize()
        }
    };
    let out = scalar::reduce_wide(&digest);
    digest.zeroize();
    out
}

/// Bytes of stack below each signing and key-derivation entry point
/// scrubbed on return, in hosted builds (`ic_core::stack_scrub`). The
/// deepest secret-dependent byte any of them left below its caller,
/// measured on x86-64 on the IFMA, MULX/ADX, portable and 32-bit-limb
/// fields, was 5647 bytes (`Ed25519::sign`, 32-bit limbs); 4 KiB does not
/// clear it and 8 KiB does (docs/CONSTANT_TIME.md, "Stack scrubbing after
/// the other elliptic-curve operations").
/// Debug builds (`debug_assertions`, unoptimised by default) scrub 16 KiB
/// instead, to match their larger frames (docs/CONSTANT_TIME.md, "Debug
/// builds scrub deeper").
#[cfg(all(feature = "std", not(debug_assertions)))]
const STACK_SCRUB: usize = 8192;
#[cfg(all(feature = "std", debug_assertions))]
const STACK_SCRUB: usize = 16384;

/// Bytes `from_seed` scrubs below itself once the key is in its caller's
/// hands: in hosted builds the whole [`STACK_SCRUB`]. Without `std` only
/// the frame of `from_seed_unscrubbed`, which holds the copy of the key
/// left when it is moved out, at most a few hundred bytes on x86-64
/// unoptimised (docs/CONSTANT_TIME.md, "The key `from_seed` returned, left
/// in its own frame"). That is far less than the key derivation itself has
/// just used below `from_seed`, so it adds nothing to the deepest stack the
/// call reaches.
#[cfg(feature = "std")]
const FROM_SEED_SCRUB: usize = STACK_SCRUB;
#[cfg(not(feature = "std"))]
const FROM_SEED_SCRUB: usize = 1024;

/// Overwrite the dead frames a signing or key-derivation entry point left,
/// in hosted builds; nothing without `std`, as for X25519.
#[inline(always)]
fn scrub_stack() {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB>();
}

/// A signing key with its public key already derived.
///
/// # Why this exists
///
/// RFC 8032 signing needs the public key: it goes into the hash that produces
/// `k`. [`Ed25519::sign`] takes only the 32-byte seed, so it has to derive the
/// public key on every call -- a second basepoint multiplication, and with the
/// table in place that is most of what a signature now costs.
///
/// A key that is used more than once should derive it once. That is what a TLS
/// server does with a certificate key, and what dalek's `SigningKey` does,
/// which is why comparing `Ed25519::sign` against it was comparing two
/// different amounts of work.
///
/// The trait method still exists and still takes a seed. This changes nothing
/// for a caller signing once; it halves the cost for a caller signing twice.
pub struct Ed25519Key {
    /// The clamped scalar from the seed's hash.
    scalar: [u8; 32],
    /// The second half of that hash, which seeds the deterministic nonce.
    prefix: [u8; 32],
    /// `scalar * B`, compressed. Derived once, here.
    public: [u8; 32],
}

impl Drop for Ed25519Key {
    fn drop(&mut self) {
        self.scalar.zeroize();
        self.prefix.zeroize();
        // `public` is public, and is left alone.
    }
}

impl Ed25519Key {
    /// Expand a 32-byte seed and derive its public key.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(seed.len() == 32, InvalidLength, "ed25519 seed");
        // The key is written straight into this function's return place by
        // the tail call, and the scrub runs from a guard once it is there: a
        // key held in a local here and returned leaves the scalar and the
        // prefix in this frame, above what the scrub reaches
        // (`crate::ScrubOnDrop`).
        let _scrub = crate::ScrubOnDrop::<FROM_SEED_SCRUB>;
        Self::from_seed_unscrubbed(seed)
    }

    /// `from_seed` after its checks, derived where it is returned. The key
    /// it moves out leaves a copy in this frame, and [`Self::derive`]'s
    /// frames lie below it; both are below `from_seed`'s, where the scrub
    /// reaches. `seed` is 32 bytes.
    #[inline(never)]
    fn from_seed_unscrubbed(seed: &[u8]) -> Result<Self> {
        let mut key = Ok(Self::empty());
        if let Ok(k) = &mut key {
            k.derive(seed);
        }
        key
    }

    /// A key of zeros, for [`Self::derive`] to fill in place.
    fn empty() -> Self {
        Self {
            scalar: [0; 32],
            prefix: [0; 32],
            public: [0; 32],
        }
    }

    /// Expand `seed` into `self` and derive the public key: the scalar and
    /// the prefix are written where the key keeps them, not built here and
    /// copied, and the expansion and the multiplication live in this frame
    /// and below it, where a scrub from the entry point reaches once it
    /// returns. `seed` is 32 bytes.
    #[inline(never)]
    fn derive(&mut self, seed: &[u8]) {
        expand_seed(seed, &mut self.scalar, &mut self.prefix);
        self.public = mul_basepoint_compressed(&self.scalar);
    }

    /// The public key, already derived.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }

    /// Sign `message`, performing one basepoint multiplication rather than two.
    pub fn sign(&self, message: &[u8], signature: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            signature.len() == 64,
            InvalidLength,
            "ed25519 signature buffer"
        );
        self.sign_unscrubbed(message, signature);
        scrub_stack();
        Ok(())
    }

    /// `sign` after its checks, in its own frame as
    /// [`Self::derive`] is. `signature` is 64 bytes.
    #[inline(never)]
    fn sign_unscrubbed(&self, message: &[u8], signature: &mut [u8]) {
        // r = H(prefix || M), deterministic -- Ed25519 needs no RNG at signing
        // time, which removes an entire class of nonce-reuse failures.
        let mut r = hash_to_scalar(&[&self.prefix, message]);
        let big_r = mul_basepoint_compressed(&r);

        let k = hash_to_scalar(&[&big_r, &self.public, message]);
        let s = scalar::mul_add(&k, &self.scalar, &r);

        signature[..32].copy_from_slice(&big_r);
        signature[32..].copy_from_slice(&s);
        r.zeroize();
    }
}

impl SignatureScheme for Ed25519 {
    const PRIVATE_KEY_LEN: usize = 32;
    const PUBLIC_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;

    fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(private_key.len() == 32, InvalidLength, "ed25519 seed");
        ensure!(out.len() == 32, InvalidLength, "ed25519 public key buffer");
        public_key_unscrubbed(private_key, out);
        scrub_stack();
        Ok(())
    }

    fn sign(private_key: &[u8], message: &[u8], signature: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(private_key.len() == 32, InvalidLength, "ed25519 seed");
        ensure!(
            signature.len() == 64,
            InvalidLength,
            "ed25519 signature buffer"
        );

        // One shot: expand, derive the public key, sign, discard. A caller
        // signing more than once should hold an `Ed25519Key` instead and pay
        // the derivation once. The key lives in `sign_unscrubbed`'s frame,
        // and one scrub covers both steps.
        sign_unscrubbed(private_key, message, signature);
        scrub_stack();
        Ok(())
    }

    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        ic_core::module::operational()?;
        // One shot: the key and R are decompressed together, their
        // exponentiations interleaved. Only for well-formed lengths and a
        // canonical S; anything else takes the two-step path below, which
        // reports exactly the error it always has. A caller verifying more
        // than once against the same key should hold an `Ed25519VerifyKey`
        // and pay the key's decompression once.
        if public_key.len() == 32 && signature.len() == 64 {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(public_key);
            let mut big_r = [0u8; 32];
            big_r.copy_from_slice(&signature[..32]);
            let mut s = [0u8; 32];
            s.copy_from_slice(&signature[32..]);
            if scalar::is_canonical(&s) {
                let k = hash_to_scalar(&[&big_r, &pk, message]);
                // The key's errors before R's, as the two-step path orders
                // them.
                return match dispatch!(check_one_shot(&pk, &big_r, &k, &s)) {
                    OneShot::Key(KeyDecode::Malformed) => Err(ic_core::err!(
                        MalformedEncoding,
                        "ed25519 public key is not on the curve or not canonical"
                    )),
                    OneShot::Key(_) => Err(ic_core::err!(
                        InvalidParameter,
                        "ed25519 public key has small order"
                    )),
                    OneShot::Signature(c) => c.into_result(),
                };
            }
        }
        Ed25519VerifyKey::from_bytes(public_key)?.verify(message, signature)
    }
}

/// `Ed25519::public_key` after its checks, in its own frame as
/// [`Ed25519Key::derive`] is: the seed is 32 bytes and `out` 32. The key is
/// wiped when it drops, here.
#[inline(never)]
fn public_key_unscrubbed(seed: &[u8], out: &mut [u8]) {
    let mut key = Ed25519Key::empty();
    key.derive(seed);
    out.copy_from_slice(&key.public);
}

/// `Ed25519::sign` after its checks, in its own frame as
/// [`public_key_unscrubbed`] is: the seed is 32 bytes and `signature` 64.
/// The key is wiped when it drops, here.
#[inline(never)]
fn sign_unscrubbed(seed: &[u8], message: &[u8], signature: &mut [u8]) {
    let mut key = Ed25519Key::empty();
    key.derive(seed);
    key.sign_unscrubbed(message, signature);
}

/// A public key with its point already recovered.
///
/// Verification needs the public key as a curve point, and decompressing one
/// is a field exponentiation -- about two microseconds, against the twenty a
/// verification takes. A key used more than once should not pay that more than
/// once, which is the same reason [`Ed25519Key`] exists on the signing side.
///
/// The point is stored negated, because the equation verification checks is
/// `[S]B + [k](-A) == R`, so that is the form every signature wants.
///
/// [`Ed25519::verify`] builds one of these and throws it away, which is the
/// right thing for a caller with one signature and the wrong thing for a
/// caller with many.
pub struct Ed25519VerifyKey {
    /// The compressed encoding, which the challenge hash needs verbatim.
    compressed: [u8; 32],
    /// `-A`, decompressed once, as its canonical affine coordinates: the form
    /// either field reads directly.
    neg_a: ([u8; 32], [u8; 32]),
}

/// What decoding a public key found.
enum KeyDecode {
    /// Not on the curve, or not canonically encoded.
    Malformed,
    /// Of order dividing 8.
    SmallOrder,
    /// `-A`, as canonical affine `(x, y)`.
    Negated([u8; 32], [u8; 32]),
}

/// Whether `[8]p == O`, using the fastest backend available for `F`.
#[inline]
fn has_small_order_curve<F: Curve>(p: &Ext<F>) -> bool {
    #[cfg(feature = "std")]
    {
        F::has_small_order_fast(p)
    }
    #[cfg(not(feature = "std"))]
    {
        p.has_small_order()
    }
}

/// Decode and check a public key on the field `F`.
fn decode_key<F: Curve>(bytes: &[u8; 32]) -> KeyDecode {
    match Ext::<F>::decompress(bytes) {
        None => KeyDecode::Malformed,
        Some(a) if has_small_order_curve(&a) => KeyDecode::SmallOrder,
        // Decompression leaves Z = 1, so X and Y are the affine coordinates.
        Some(a) => {
            let n = a.negate();
            KeyDecode::Negated(n.x.to_bytes(), n.y.to_bytes())
        }
    }
}

/// What checking a signature's equation found.
#[derive(PartialEq, Eq, Debug)]
enum Check {
    /// R is not on the curve, or not canonically encoded.
    RMalformed,
    /// R is of order dividing 8.
    RSmallOrder,
    /// `[S]B + [k](-A) != R`.
    Mismatch,
    /// `[S]B + [k](-A) == R`.
    Holds,
}

impl Check {
    fn into_result(self) -> Result<()> {
        match self {
            Check::RMalformed => Err(ic_core::err!(
                MalformedEncoding,
                "ed25519 signature R is not on the curve or not canonical"
            )),
            Check::RSmallOrder => Err(ic_core::err!(
                MalformedEncoding,
                "ed25519 signature R has small order"
            )),
            Check::Mismatch => Err(ic_core::err!(AuthenticationFailed, "ed25519")),
            Check::Holds => Ok(()),
        }
    }
}

/// What one-shot verification found: a problem with the key, or the
/// signature's verdict.
enum OneShot {
    Key(KeyDecode),
    Signature(Check),
}

/// One-shot verification on the field `F`: the key decompressed and
/// checked, then the signature's equation.
///
/// Under `std`, the key and R are always decompressed together so their
/// exponentiations overlap and verification can run the half-size 4-scalar
/// equation (`[u0]B + [u1](2^128 B) + [v1](-A) + [v0](-R) == O`) in ~128
/// doublings instead of 255. Without `std` (where no `2^128 B` table is held),
/// fields with divsteps inversion keep R compressed and compare encodings.
fn check_one_shot<F: Curve>(
    pk: &[u8; 32],
    big_r: &[u8; 32],
    k: &[u8; 32],
    s: &[u8; 32],
) -> OneShot {
    #[cfg(feature = "std")]
    let (a, r) = {
        let (a, r) = Ext::<F>::decompress_pair(pk, big_r);
        (a, Some(r))
    };
    #[cfg(not(feature = "std"))]
    let (a, r) = if F::CHEAP_INVERSION {
        (Ext::<F>::decompress(pk), None)
    } else {
        let (a, r) = Ext::<F>::decompress_pair(pk, big_r);
        (a, Some(r))
    };
    let a = match a {
        None => return OneShot::Key(KeyDecode::Malformed),
        Some(a) if has_small_order_curve(&a) => return OneShot::Key(KeyDecode::SmallOrder),
        Some(a) => a,
    };
    OneShot::Signature(match r {
        None => verdict(&a.negate(), big_r, k, s),
        Some(r) => verdict_decoded(&a.negate(), r, k, s),
    })
}

/// [`verdict`] with R already decompressed, `None` if it did not decode.
fn verdict_decoded<F: Curve>(
    neg_a: &Ext<F>,
    r: Option<Ext<F>>,
    k: &[u8; 32],
    s: &[u8; 32],
) -> Check {
    match r {
        None => Check::RMalformed,
        Some(r) if has_small_order_curve(&r) => Check::RSmallOrder,
        Some(r) => {
            #[cfg(feature = "std")]
            if let Some(hs) = half_size_scalars(k, s) {
                return if F::quad_mul(neg_a, &r.negate(), &hs).is_identity_projective() {
                    Check::Holds
                } else {
                    Check::Mismatch
                };
            }
            if left_side(neg_a, k, s).eq_projective(&r) {
                Check::Holds
            } else {
                Check::Mismatch
            }
        }
    }
}

/// `[S]B + [k](-A)`, in one interleaved pass sharing a single chain of
/// doublings. Everything here is public, so neither multiplication is
/// constant time.
fn left_side<F: Curve>(neg_a: &Ext<F>, k: &[u8; 32], s: &[u8; 32]) -> Ext<F> {
    #[cfg(feature = "std")]
    let lhs = double_scalar_mul_vartime(neg_a, k, s);
    #[cfg(not(feature = "std"))]
    let lhs = double_scalar_mul_vartime_no_table(neg_a, k, s);
    lhs
}

/// `[S]B + [k](-A) == R`, on the field `F`, for a key already decoded.
fn check_equation<F: Curve>(
    neg_a: &([u8; 32], [u8; 32]),
    big_r: &[u8; 32],
    k: &[u8; 32],
    s: &[u8; 32],
) -> Check {
    let a = Ext::from_affine(F::from_bytes(&neg_a.0), F::from_bytes(&neg_a.1));
    verdict(&a, big_r, k, s)
}

/// Whether `[S]B + [k](-A) == R`, and if not why not; everything public.
///
/// R is refused if it does not decode, and if it decodes to a point of
/// small order: that is what a signature made without a private key looks
/// like, and a correct signer's R, a multiple of the basepoint, never has
/// one. Refused as dalek's `verify_strict` and libsodium do.
///
/// Under `std`, R is decompressed so verification can run the half-size
/// 4-scalar equation (`verdict_decoded`) in ~128 doublings instead of 255.
/// Without `std`, the left side is computed and compressed and its encoding
/// compared with R's bytes, decoding R only on mismatch to report why.
fn verdict<F: Curve>(neg_a: &Ext<F>, big_r: &[u8; 32], k: &[u8; 32], s: &[u8; 32]) -> Check {
    #[cfg(feature = "std")]
    {
        verdict_decoded(neg_a, Ext::<F>::decompress(big_r), k, s)
    }
    #[cfg(not(feature = "std"))]
    {
        let lhs = left_side(neg_a, k, s);
        if lhs.compress() == *big_r {
            if lhs.has_small_order() {
                Check::RSmallOrder
            } else {
                Check::Holds
            }
        } else {
            match Ext::<F>::decompress(big_r) {
                None => Check::RMalformed,
                Some(r) if r.has_small_order() => Check::RSmallOrder,
                Some(_) => Check::Mismatch,
            }
        }
    }
}

impl Ed25519VerifyKey {
    /// Decompress `public_key`, rejecting anything not on the curve, not
    /// canonically encoded, or of small order.
    ///
    /// The last is not in RFC 8032, and is the check `verify_strict` in
    /// ed25519-dalek and libsodium's verifier also make. A key of order
    /// dividing 8 has no secret behind it worth the name: a signature under
    /// one can be made without any private key, for many messages at once,
    /// and the same signature can verify under several such keys. No key a
    /// correct signer derives has small order, so refusing them costs nothing
    /// honest.
    pub fn from_bytes(public_key: &[u8]) -> Result<Self> {
        ensure!(public_key.len() == 32, InvalidLength, "ed25519 public key");
        let mut compressed = [0u8; 32];
        compressed.copy_from_slice(public_key);
        match dispatch!(decode_key(&compressed)) {
            KeyDecode::Malformed => Err(ic_core::err!(
                MalformedEncoding,
                "ed25519 public key is not on the curve or not canonical"
            )),
            KeyDecode::SmallOrder => Err(ic_core::err!(
                InvalidParameter,
                "ed25519 public key has small order"
            )),
            KeyDecode::Negated(x, y) => Ok(Self {
                compressed,
                neg_a: (x, y),
            }),
        }
    }

    /// The key as it was given.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.compressed
    }

    /// Verify `signature` over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(signature.len() == 64, InvalidLength, "ed25519 signature");

        let mut big_r = [0u8; 32];
        big_r.copy_from_slice(&signature[..32]);
        let mut s = [0u8; 32];
        s.copy_from_slice(&signature[32..]);

        // RFC 8032 section 5.1.7: reject a non-canonical S. Without this check
        // the signature is malleable, and any system that treats a signature
        // as a unique identifier becomes attackable.
        ensure!(
            scalar::is_canonical(&s),
            MalformedEncoding,
            "ed25519 signature S is not reduced"
        );

        let k = hash_to_scalar(&[&big_r, &self.compressed, message]);
        dispatch!(check_equation(&self.neg_a, &big_r, &k, &s)).into_result()
    }
}

impl SelfTest for Ed25519 {
    fn self_test() -> Result<()> {
        // RFC 8032 §7.1 test vector 1: the empty message.
        let mut seed = [0u8; 32];
        ic_core::codec::hex_decode(
            b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            &mut seed,
        )?;
        let mut want_pk = [0u8; 32];
        ic_core::codec::hex_decode(
            b"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            &mut want_pk,
        )?;
        let mut want_sig = [0u8; 64];
        ic_core::codec::hex_decode(
            b"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            &mut want_sig,
        )?;

        let mut pk = [0u8; 32];
        <Self as SignatureScheme>::public_key(&seed, &mut pk)?;
        ensure!(
            ic_core::ct::verify(&want_pk, &pk),
            SelfTestFailed,
            "ed25519"
        );

        let mut sig = [0u8; 64];
        <Self as SignatureScheme>::sign(&seed, b"", &mut sig)?;
        ensure!(
            ic_core::ct::verify(&want_sig, &sig),
            SelfTestFailed,
            "ed25519"
        );

        <Self as SignatureScheme>::verify(&pk, b"", &sig)?;

        // A corrupted signature must be rejected.
        sig[0] ^= 1;
        ensure!(
            <Self as SignatureScheme>::verify(&pk, b"", &sig).is_err(),
            SelfTestFailed,
            "ed25519"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::println;
    use std::vec;
    use std::vec::Vec;

    /// A basepoint multiplication, on whichever field this CPU selects,
    /// leaves nothing in the vector registers but its own output; see
    /// `mul_basepoint` and `ic_core::vregs`.
    #[cfg(all(feature = "std", target_arch = "x86_64", target_feature = "sse2"))]
    #[test]
    fn the_basepoint_multiplication_leaves_no_vector_residue() {
        #[allow(unsafe_code)]
        extern "sysv64" fn run(ctx: *mut ()) {
            let mut s = [0x77u8; 32];
            s[31] = 0x07;
            let out = mul_basepoint_compressed(&s);
            // SAFETY: `ctx` points to the live, uniquely-borrowed `out` below.
            unsafe { *ctx.cast::<[u8; 32]>() = out };
        }
        // Built first, so that the run measures the multiplication.
        prepare_tables();
        let mut out = [0u8; 32];
        let Some(regs) = ic_core::vregs::residue_after(run, (&mut out as *mut [u8; 32]).cast())
        else {
            return;
        };
        let stray = ic_core::vregs::stray_words(&regs, &[&out]);
        assert!(stray.is_empty(), "left in vector registers: {stray:x?}");
        // And it takes Intel's MCDT mitigation (counted in debug builds).
        if cfg!(debug_assertions) {
            let before = ic_core::mcdt::taken();
            let _ = mul_basepoint_compressed(&[0x11; 32]);
            assert!(ic_core::mcdt::taken() > before);
        }
    }

    /// The curve on the portable field, which these tests were written for.
    type P = Ext<Fe>;
    const D: Fe = <Fe as EdField>::D;
    const D2: Fe = <Fe as EdField>::D2;
    const SQRT_M1: Fe = <Fe as EdField>::SQRT_M1;

    fn basepoint() -> P {
        super::basepoint::<Fe>()
    }

    fn mul_basepoint(s: &[u8; 32]) -> P {
        super::mul_basepoint::<Fe>(s)
    }

    /// `-A` as the verify key holds it, as a point.
    fn neg_a(vk: &Ed25519VerifyKey) -> P {
        P::from_affine(Fe::from_bytes(&vk.neg_a.0), Fe::from_bytes(&vk.neg_a.1))
    }
    use ic_core::codec::{hex, unhex};

    #[test]
    fn curve_constants_are_correct() {
        // d = -121665 / 121666
        let d = Fe::from_u64(121_665)
            .neg()
            .mul(&Fe::from_u64(121_666).invert());
        assert_eq!(hex(&D.to_bytes()), hex(&d.to_bytes()), "d");
        assert_eq!(hex(&D2.to_bytes()), hex(&d.add(&d).to_bytes()), "2d");
        // sqrt(-1) squares to -1.
        assert_eq!(
            hex(&SQRT_M1.square().to_bytes()),
            hex(&Fe::ONE.neg().to_bytes()),
            "sqrt(-1)"
        );
    }

    #[test]
    fn basepoint_has_the_expected_coordinates() {
        let b = basepoint();
        // y = 4/5
        let expected_y = Fe::from_u64(4).mul(&Fe::from_u64(5).invert());
        let z_inv = b.z.invert();
        assert_eq!(
            hex(&b.y.mul(&z_inv).to_bytes()),
            hex(&expected_y.to_bytes())
        );
        assert_eq!(hex(&b.compress()), hex(&BASEPOINT_COMPRESSED));
    }

    /// The dedicated doubling must agree with adding a point to itself.
    ///
    /// `add` is what RFC 8032's vectors validate, so it is the oracle here.
    /// The two formulas are different enough -- one reads `T`, the other does
    /// not -- that agreeing on the basepoint alone would not be convincing, so
    /// this walks a chain of multiples and doubles each one.
    #[test]
    fn doubling_agrees_with_adding_a_point_to_itself() {
        let mut p = basepoint();
        let mut checked = 0;
        for _ in 0..16 {
            assert_eq!(
                p.double().compress(),
                p.add(&p).compress(),
                "dedicated doubling and self-addition differ"
            );
            p = p.add(&basepoint());
            checked += 1;
        }
        assert_eq!(checked, 16, "the comparison did not run");

        // The identity doubles to itself, which the formula has to get right
        // without a special case.
        assert_eq!(P::IDENTITY.double().compress(), P::IDENTITY.compress());
    }

    /// Projective equality must agree with comparing compressed encodings.
    ///
    /// The two answer the same question by different routes -- one divides by
    /// Z, the other cross-multiplies -- so agreement is the argument. It has to
    /// hold for equal points given *different* representatives, which is the
    /// case the whole optimisation rests on, so the test scales one side by a
    /// factor and checks it still compares equal.
    #[test]
    fn projective_equality_agrees_with_compressed_equality() {
        let b = basepoint();
        let mut points = std::vec![P::IDENTITY, b];
        let mut p = b;
        for _ in 0..6 {
            p = p.double();
            points.push(p);
        }

        let mut checked = 0;
        for (i, a) in points.iter().enumerate() {
            for (j, c) in points.iter().enumerate() {
                let projective = a.eq_projective(c);
                let compressed = a.compress() == c.compress();
                assert_eq!(
                    projective, compressed,
                    "projective and compressed equality differ for {i} vs {j}"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, 64, "the comparison did not run");

        // The case that matters: the same point with a different Z. Adding the
        // identity re-scales the representation without moving the point.
        let scaled = b.add(&P::IDENTITY);
        assert!(b.eq_projective(&scaled), "equal points with different Z");
        assert_eq!(b.compress(), scaled.compress());
    }

    #[test]
    fn group_law_is_consistent() {
        let b = basepoint();
        // P + 0 == P
        assert_eq!(hex(&b.add(&P::IDENTITY).compress()), hex(&b.compress()));
        // 2P via doubling equals 2P via scalar multiplication.
        let mut two = [0u8; 32];
        two[0] = 2;
        assert_eq!(
            hex(&b.double().compress()),
            hex(&b.mul_scalar(&two).compress())
        );
        // (P + P) + P == 3P
        let mut three = [0u8; 32];
        three[0] = 3;
        assert_eq!(
            hex(&b.double().add(&b).compress()),
            hex(&b.mul_scalar(&three).compress())
        );
    }

    #[test]
    fn order_of_the_basepoint_is_l() {
        // [L]B must be the identity.
        assert_eq!(
            hex(&basepoint().mul_scalar(&scalar::L).compress()),
            hex(&P::IDENTITY.compress())
        );
    }

    #[test]
    fn compression_roundtrips() {
        let b = basepoint();
        for k in [1u8, 2, 3, 47, 200] {
            let mut s = [0u8; 32];
            s[0] = k;
            let p = b.mul_scalar(&s);
            let c = p.compress();
            let d = P::decompress(&c).expect("valid point");
            assert_eq!(hex(&d.compress()), hex(&c), "k = {k}");
        }
    }

    /// The identity as a public key: under the cofactorless equation alone,
    /// `[S]B + [k](-A) == R` holds with `R = [S]B` for every message and
    /// every `S`, so anyone can sign anything. The equation is shown to hold,
    /// and the key is refused before it is consulted.
    #[test]
    fn a_signature_under_the_identity_key_is_refused() {
        let identity = P::IDENTITY.compress();
        let s = scalar::reduce(&[7u8; 32]);
        let r = mul_basepoint(&s).compress();
        let k = hash_to_scalar(&[&r, &identity, b"any message"]);
        let neg_a = P::IDENTITY.negate();
        let lhs = left_side(&neg_a, &k, &s);
        assert!(
            lhs.eq_projective(&P::decompress(&r).unwrap()),
            "the forgery satisfies the equation"
        );

        let err = Ed25519VerifyKey::from_bytes(&identity).err().unwrap();
        assert_eq!(err.kind(), ic_core::ErrorKind::InvalidParameter);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(&s);
        assert!(Ed25519::verify(&identity, b"any message", &sig).is_err());
    }

    /// A signature whose R is the identity, made with the real private key:
    /// `S = k*a` satisfies the equation, since `[k*a]B - [k]A` is the identity.
    /// A correct signer's R is never of small order; this one is refused.
    #[test]
    fn a_signature_with_an_identity_r_is_refused() {
        let key = Ed25519Key::from_seed(&[0x42u8; 32]).unwrap();
        let r = P::IDENTITY.compress();
        let message = b"identity R";
        let k = hash_to_scalar(&[&r, &key.public, message]);
        let s = scalar::mul_add(&k, &key.scalar, &[0u8; 32]);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(&s);

        let vk = Ed25519VerifyKey::from_bytes(&key.public).unwrap();
        let lhs = left_side(&neg_a(&vk), &k, &s);
        assert!(
            lhs.eq_projective(&P::IDENTITY),
            "the signature satisfies the equation"
        );
        let err = vk.verify(message, &sig).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::MalformedEncoding);
        // The left side compresses to R's bytes here, so this is the path
        // that refuses R by the left side's order; one-shot as well.
        assert_eq!(lhs.compress(), r);
        let err = Ed25519::verify(&key.public, message, &sig).unwrap_err();
        assert_eq!(err.kind(), ic_core::ErrorKind::MalformedEncoding);
    }

    /// RFC 8032 section 5.1.3: a y field of p or more fails to decode, even
    /// where, reduced, it names a point of large order. y = 3 is one such:
    /// its canonical encoding decodes and its alias y + p does not.
    #[test]
    fn non_canonical_encodings_do_not_decode() {
        for sign in [0u8, 0x80] {
            let mut canonical = [0u8; 32];
            canonical[0] = 3;
            canonical[31] |= sign;
            let point = P::decompress(&canonical).expect("y = 3 is on the curve");
            assert!(!point.has_small_order());
            // p + 3 = 2^255 - 16, little-endian.
            let mut alias = [0xffu8; 32];
            alias[0] = 0xf0;
            alias[31] = 0x7f | sign;
            assert!(P::decompress(&alias).is_none(), "sign {sign:#x}");
        }
    }

    /// Every y field of p or more, p + k for k in 0..19, with either sign
    /// bit, fails to decode: as a point, as either half of a paired
    /// decompression, as a verifying key, and as the public key and the R of
    /// a one-shot verification. Among them are aliases of small-order points
    /// (p reduces to y = 0, of order 4, and p + 1 to y = 1, the identity), so
    /// a screen of canonical small-order encodings alone would miss them; the
    /// refusal of y >= p covers all nineteen by construction.
    ///
    /// The predicate is the re-encoding check in `Decompression::start`: after
    /// it the sign bit is the only freedom left. This test enumerates the
    /// aliases only as a regression net around it. Do not replace the check
    /// with a table of the values listed here: a table standing in for the
    /// predicate, tested only on what it lists, is how this class of bug
    /// ships (TUNDRA's D-123).
    #[test]
    fn every_y_at_or_above_p_fails_to_decode() {
        // The canonical forms of the first two are small-order points.
        assert!(P::decompress(&[0u8; 32]).expect("y = 0").has_small_order());
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(P::decompress(&one).expect("y = 1").has_small_order());

        let seed = [0x24u8; 32];
        let key = Ed25519Key::from_seed(&seed).unwrap();
        let message = b"alias";
        let mut good = [0u8; 64];
        Ed25519::sign(&seed, message, &mut good).unwrap();
        assert!(Ed25519::verify(&key.public, message, &good).is_ok());
        for k in 0u8..19 {
            for sign in [0u8, 0x80] {
                // p = 2^255 - 19 is ed ff .. ff 7f little-endian; adding
                // k <= 18 changes only the low byte.
                let mut alias = [0xffu8; 32];
                alias[0] = 0xed + k;
                alias[31] = 0x7f | sign;
                let what = format!("y = p + {k}, sign {sign:#x}");
                assert!(P::decompress(&alias).is_none(), "{what}");
                let (a, b) = P::decompress_pair(&alias, &one);
                assert!(a.is_none() && b.is_some(), "{what}, first of a pair");
                let (a, b) = P::decompress_pair(&one, &alias);
                assert!(a.is_some() && b.is_none(), "{what}, second of a pair");
                assert!(Ed25519VerifyKey::from_bytes(&alias).is_err(), "{what}");
                assert!(Ed25519::verify(&alias, message, &good).is_err(), "{what}");
                let mut sig = good;
                sig[..32].copy_from_slice(&alias);
                assert!(
                    Ed25519::verify(&key.public, message, &sig).is_err(),
                    "{what}, as R"
                );
            }
        }
    }

    #[test]
    fn decompression_rejects_non_curve_points() {
        // A y value with no corresponding x.
        let mut bad = [0u8; 32];
        bad[0] = 2;
        assert!(P::decompress(&bad).is_none());
    }

    /// The public `Point` round-trips the RFC 8032 section 5.1 basepoint
    /// encoding and refuses what `Ext` refuses. The tests above work on `Ext`
    /// directly, so without this the wrapper's two lines are run by nothing.
    #[test]
    fn the_public_point_type_decodes_and_encodes() {
        let b = Point::decompress(&BASEPOINT_COMPRESSED).expect("the RFC 8032 basepoint");
        assert_eq!(b.compress(), BASEPOINT_COMPRESSED);
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert!(Point::decompress(&not_a_point).is_none());
    }

    /// RFC 8032 section 5.1.3, step 4: "If x = 0, and x_0 = 1, decoding
    /// fails." x = 0 exactly where u = y^2 - 1 vanishes, at y = 1 (the
    /// identity) and y = p - 1 (the point of order two). With the sign bit
    /// clear each decodes, to a point of small order; with it set neither
    /// decodes at all, so neither as a point, as half of a pair, as a key, nor
    /// as R -- and a key is refused as malformed, not as small-order, which
    /// is what a decoder that ignored the step would report.
    #[test]
    fn x_zero_with_the_sign_bit_set_fails_to_decode() {
        use ic_core::ErrorKind::{InvalidParameter, MalformedEncoding};
        let mut one = [0u8; 32];
        one[0] = 1;
        // p - 1 = 2^255 - 20: ec ff .. ff 7f little-endian.
        let mut minus_one = [0xffu8; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;

        let seed = [0x24u8; 32];
        let key = Ed25519Key::from_seed(&seed).unwrap();
        let message = b"x = 0";
        let mut good = [0u8; 64];
        Ed25519::sign(&seed, message, &mut good).unwrap();
        assert!(Ed25519::verify(&key.public, message, &good).is_ok());
        let kind = |r: Result<()>| r.unwrap_err().kind();

        for clear in [one, minus_one] {
            let point = P::decompress(&clear).expect("sign clear");
            assert!(bool::from(point.x.is_zero()), "{}", hex(&clear));
            assert!(point.has_small_order());
            let err = Ed25519VerifyKey::from_bytes(&clear).err().unwrap();
            assert_eq!(err.kind(), InvalidParameter, "{}", hex(&clear));

            let mut set = clear;
            set[31] |= 0x80;
            let what = hex(&set);
            assert!(P::decompress(&set).is_none(), "{what}");
            let (a, b) = P::decompress_pair(&set, &BASEPOINT_COMPRESSED);
            assert!(a.is_none() && b.is_some(), "{what}, first of a pair");
            let (a, b) = P::decompress_pair(&BASEPOINT_COMPRESSED, &set);
            assert!(a.is_some() && b.is_none(), "{what}, second of a pair");
            let err = Ed25519VerifyKey::from_bytes(&set).err().unwrap();
            assert_eq!(err.kind(), MalformedEncoding, "{what}");
            assert_eq!(
                kind(Ed25519::verify(&set, message, &good)),
                MalformedEncoding,
                "{what}"
            );
            let mut sig = good;
            sig[..32].copy_from_slice(&set);
            assert_eq!(
                kind(Ed25519::verify(&key.public, message, &sig)),
                MalformedEncoding,
                "{what}, as R"
            );
        }
    }

    /// One-shot verification reaches each of its verdicts on both fields,
    /// not only on the one this CPU selects.
    ///
    /// The field decides the path: the portable one decompresses the key and
    /// R together and checks the decoded R (`decompress_pair`,
    /// `verdict_decoded`), the four-limb one compares encodings
    /// (`verdict`). `Ed25519::verify` reaches only the second on a CPU with
    /// BMI2 and ADX, and only the first elsewhere, so each is called here
    /// directly. The signature that holds is RFC 8032 section 7.1, TEST 2;
    /// the rest alter it in ways whose verdict the decoding rules settle: a
    /// different message (a valid R, the equation fails), -R under R's own
    /// challenge (the same y, the other x), y = 2 as R or key
    /// (not on the curve), the identity as R or key (small order), and the
    /// identity's encoding with the sign bit set (x = 0 with x_0 = 1, which
    /// section 5.1.3 says fails to decode).
    #[test]
    fn one_shot_verification_reaches_each_verdict_on_both_fields() {
        fn on<F: Curve>() {
            let pk: [u8; 32] =
                unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                    .unwrap()
                    .try_into()
                    .unwrap();
            let sig = unhex(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            )
            .unwrap();
            let r: [u8; 32] = sig[..32].try_into().unwrap();
            let s: [u8; 32] = sig[32..].try_into().unwrap();
            let field = core::any::type_name::<F>();
            let verdict = |pk: &[u8; 32], r: &[u8; 32], message: &[u8]| {
                let k = hash_to_scalar(&[r, pk, message]);
                check_one_shot::<F>(pk, r, &k, &s)
            };
            let signature = |o: OneShot| match o {
                OneShot::Signature(c) => c,
                OneShot::Key(_) => panic!("{field}: the key was refused"),
            };
            let mut not_a_point = [0u8; 32];
            not_a_point[0] = 2;
            // The identity (0, 1): y = 1, sign clear.
            let mut identity = [0u8; 32];
            identity[0] = 1;
            let mut identity_signed = identity;
            identity_signed[31] |= 0x80;

            assert_eq!(
                signature(verdict(&pk, &r, b"\x72")),
                Check::Holds,
                "{field}"
            );
            assert_eq!(
                signature(verdict(&pk, &r, b"\x73")),
                Check::Mismatch,
                "{field}"
            );
            // -R, under the challenge R was signed with: the left side is
            // still R, which shares -R's y and differs in the sign of x, so
            // a comparison of y alone would pass it. -R decodes, so R's x is
            // not zero (section 5.1.3) and -R is another point.
            let mut neg_r = r;
            neg_r[31] ^= 0x80;
            assert!(P::decompress(&neg_r).is_some(), "-R decodes");
            let k = hash_to_scalar(&[&r, &pk, b"\x72"]);
            assert_eq!(
                signature(check_one_shot::<F>(&pk, &neg_r, &k, &s)),
                Check::Mismatch,
                "{field}, -R"
            );
            for (bad_r, expected) in [
                (not_a_point, Check::RMalformed),
                (identity_signed, Check::RMalformed),
                (identity, Check::RSmallOrder),
            ] {
                assert_eq!(
                    signature(verdict(&pk, &bad_r, b"\x72")),
                    expected,
                    "{field}, R {}",
                    hex(&bad_r)
                );
            }
            for (bad_key, malformed) in [
                (not_a_point, true),
                (identity_signed, true),
                (identity, false),
            ] {
                match verdict(&bad_key, &r, b"\x72") {
                    OneShot::Key(KeyDecode::Malformed) => assert!(malformed, "{field}"),
                    OneShot::Key(KeyDecode::SmallOrder) => assert!(!malformed, "{field}"),
                    _ => panic!("{field}: key {} was accepted", hex(&bad_key)),
                }
            }
        }
        on::<Fe>();
        #[cfg(all(
            target_arch = "x86_64",
            not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
        ))]
        if crate::fe64::available() {
            on::<crate::fe64::Fe64>();
        }
    }

    /// A public key of the wrong length is refused, whatever the signature's
    /// length: one-shot verification copies both into fixed arrays, and only
    /// its length checks stand between a caller's slice and a panic.
    #[test]
    fn a_wrong_length_key_with_a_full_length_signature_is_refused() {
        for len in [0usize, 31, 33, 64] {
            let err = Ed25519::verify(&vec![0u8; len], b"", &[0u8; 64]).unwrap_err();
            assert_eq!(err.kind(), ic_core::ErrorKind::InvalidLength, "{len}");
        }
    }

    /// RFC 8032 §7.1 test vectors.
    #[test]
    fn rfc8032_vectors() {
        let cases: [(&str, &str, &str, &str); 3] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];

        for (seed_hex, pk_hex, msg_hex, sig_hex) in cases {
            let seed = unhex(seed_hex).unwrap();
            let msg = unhex(msg_hex).unwrap();

            let mut pk = [0u8; 32];
            Ed25519::public_key(&seed, &mut pk).unwrap();
            assert_eq!(hex(&pk), pk_hex, "public key for {seed_hex}");

            let mut sig = [0u8; 64];
            Ed25519::sign(&seed, &msg, &mut sig).unwrap();
            assert_eq!(hex(&sig), sig_hex, "signature for {seed_hex}");

            Ed25519::verify(&pk, &msg, &sig).unwrap();
            // And with the key held, which hands back the key as given.
            let vk = Ed25519VerifyKey::from_bytes(&pk).unwrap();
            assert_eq!(hex(vk.as_bytes()), pk_hex, "held key for {seed_hex}");
            vk.verify(&msg, &sig).unwrap();
        }
    }

    #[test]
    fn verification_rejects_tampering() {
        let seed = [0x42u8; 32];
        let mut pk = [0u8; 32];
        Ed25519::public_key(&seed, &mut pk).unwrap();
        let mut sig = [0u8; 64];
        Ed25519::sign(&seed, b"authentic", &mut sig).unwrap();
        Ed25519::verify(&pk, b"authentic", &sig).unwrap();

        // Wrong message.
        assert!(Ed25519::verify(&pk, b"forged", &sig).is_err());
        // Corrupted R.
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(Ed25519::verify(&pk, b"authentic", &bad).is_err());
        // Corrupted S.
        let mut bad = sig;
        bad[40] ^= 1;
        assert!(Ed25519::verify(&pk, b"authentic", &bad).is_err());
        // Wrong public key.
        let mut other_pk = [0u8; 32];
        Ed25519::public_key(&[0x43u8; 32], &mut other_pk).unwrap();
        assert!(Ed25519::verify(&other_pk, b"authentic", &sig).is_err());

        // And each says why, one-shot and with the key held: a valid R that
        // does not satisfy the equation is a failed authentication, an R
        // that is not a point a malformed encoding. Verification learns the
        // second only after the first comparison fails, so both are checked.
        use ic_core::ErrorKind::{AuthenticationFailed, MalformedEncoding};
        let vk = Ed25519VerifyKey::from_bytes(&pk).unwrap();
        let kind = |r: Result<()>| r.unwrap_err().kind();
        assert_eq!(
            kind(Ed25519::verify(&pk, b"forged", &sig)),
            AuthenticationFailed
        );
        assert_eq!(kind(vk.verify(b"forged", &sig)), AuthenticationFailed);
        let mut bad = sig;
        bad[40] ^= 1;
        assert_eq!(kind(vk.verify(b"authentic", &bad)), AuthenticationFailed);
        // y = 2 is not on the curve.
        let mut bad = sig;
        bad[..32].copy_from_slice(&[0u8; 32]);
        bad[0] = 2;
        assert!(Ext::<Fe>::decompress(&bad[..32].try_into().unwrap()).is_none());
        assert_eq!(
            kind(Ed25519::verify(&pk, b"authentic", &bad)),
            MalformedEncoding
        );
        assert_eq!(kind(vk.verify(b"authentic", &bad)), MalformedEncoding);
    }

    /// A signature with `S >= L` must be rejected even though it would
    /// otherwise verify; this is the malleability check.
    #[test]
    fn rejects_non_canonical_s() {
        let seed = [0x42u8; 32];
        let mut pk = [0u8; 32];
        Ed25519::public_key(&seed, &mut pk).unwrap();
        let mut sig = [0u8; 64];
        Ed25519::sign(&seed, b"msg", &mut sig).unwrap();

        // Add L to S. The verification equation still holds mod L, so only the
        // canonicality check can catch it.
        let mut carry = 0u16;
        for i in 0..32 {
            let t = sig[32 + i] as u16 + scalar::L[i] as u16 + carry;
            sig[32 + i] = t as u8;
            carry = t >> 8;
        }
        assert!(Ed25519::verify(&pk, b"msg", &sig).is_err());
    }

    /// The cached key and the seed-only call must produce the same signature.
    ///
    /// They share a code path now, which is the point -- but that is the sort
    /// of thing a later refactor separates again, and the two would then differ
    /// only for callers who use one and verify with the other. RFC 8032's
    /// vectors exercise the trait method alone and would not notice.
    #[test]
    fn the_cached_key_signs_identically_to_the_seed() {
        let mut checked = 0;
        for seed in [[0x11u8; 32], [0x9du8; 32], [0xffu8; 32]] {
            for message in [&b""[..], &b"x"[..], &b"a longer message to sign"[..]] {
                let mut from_seed = [0u8; 64];
                Ed25519::sign(&seed, message, &mut from_seed).unwrap();

                let key = Ed25519Key::from_seed(&seed).unwrap();
                let mut from_key = [0u8; 64];
                key.sign(message, &mut from_key).unwrap();

                assert_eq!(from_seed, from_key, "the two signing paths diverged");

                // And the cached public key is the one the trait derives.
                let mut derived = [0u8; 32];
                Ed25519::public_key(&seed, &mut derived).unwrap();
                assert_eq!(&derived, key.public_key());

                // Both verify, so neither is consistently wrong.
                Ed25519::verify(&derived, message, &from_key).unwrap();
                checked += 1;
            }
        }
        assert_eq!(checked, 9, "the comparison did not run");
    }

    /// Scalars that exercise the signed radix-16 recoding at its edges: digits
    /// of exactly 8, which carry; runs of 7 and 9 either side of that; the
    /// largest value the recoding accepts; the group order less one; and the
    /// shape of a clamped secret.
    fn windowed_scalars() -> std::vec::Vec<[u8; 32]> {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut eight = [0u8; 32];
        eight[0] = 8;
        let mut top = [0xffu8; 32];
        top[31] = 0x7f;
        let mut clamped = [0x9du8; 32];
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        let mut l_minus_1 = scalar::L;
        l_minus_1[0] -= 1;
        let mut out = std::vec![[0u8; 32], one, eight, top, clamped, l_minus_1];
        for fill in [0x88u8, 0x77, 0x99, 0x55, 0xaa] {
            let mut s = [fill; 32];
            s[31] &= 0x7f;
            out.push(s);
        }
        out
    }

    /// The `no_std` signing path against the bit-at-a-time ladder, on the
    /// basepoint and on a point that is not.
    ///
    /// Tests run with `std`, where signing takes the precomputed table, so
    /// without this the windowed path would be compiled into embedded builds
    /// and executed by nothing.
    /// Every coordinate, not just the compressed form: a wrong `T` still
    /// compresses correctly, since compression reads only `X`, `Y` and `Z`,
    /// and would corrupt every addition that reads it.
    #[test]
    fn the_basepoint_constant_is_the_decompressed_encoding() {
        let decoded = P::decompress(&BASEPOINT_COMPRESSED).expect("the RFC 8032 basepoint");
        let zinv = decoded.z.invert();
        for (name, constant, from_encoding) in [
            ("x", basepoint().x, decoded.x.mul(&zinv)),
            ("y", basepoint().y, decoded.y.mul(&zinv)),
            ("t", basepoint().t, decoded.t.mul(&zinv)),
        ] {
            assert_eq!(
                constant.to_bytes(),
                from_encoding.to_bytes(),
                "{name} differs"
            );
        }
        assert_eq!(basepoint().z.to_bytes(), Fe::ONE.to_bytes());
        assert_eq!(basepoint().compress(), BASEPOINT_COMPRESSED);
    }

    #[test]
    fn the_windowed_multiplication_agrees_with_the_ladder() {
        let b = basepoint();
        let mut seven = [0u8; 32];
        seven[0] = 7;
        let p = b.mul_scalar(&seven);

        let mut checked = 0;
        for point in [b, p] {
            for scalar in windowed_scalars() {
                assert_eq!(
                    mul_scalar_windowed(&point, &scalar).compress(),
                    point.mul_scalar(&scalar).compress(),
                    "windowed and ladder differ for {scalar:02x?}"
                );
                checked += 1;
            }
        }
        assert!(checked >= 20, "only {checked} comparisons ran");
    }

    /// The `no_std` verification path against the tabled one, where `std`
    /// builds it, and against two separate ladders, which share no code with
    /// either.
    #[test]
    fn the_untabled_double_multiplication_agrees() {
        let b = basepoint();
        let mut checked = 0;
        for (i, k) in windowed_scalars().into_iter().enumerate() {
            let mut seed = [0u8; 32];
            seed[0] = 3 + i as u8;
            let a = b.mul_scalar(&seed);
            for s in [k, [0xffu8; 32], [0x9du8; 32]] {
                let untabled = double_scalar_mul_vartime_no_table(&a, &k, &s);
                let ladders = a.mul_scalar(&k).add(&b.mul_scalar(&s));
                // The tabled form exists only with `std`.
                #[cfg(feature = "std")]
                assert_eq!(
                    untabled.compress(),
                    double_scalar_mul_vartime(&a, &k, &s).compress(),
                    "k={k:02x?} s={s:02x?}"
                );
                assert_eq!(
                    untabled.compress(),
                    ladders.compress(),
                    "k={k:02x?} s={s:02x?}"
                );
                checked += 1;
            }
        }
        assert!(checked >= 30, "only {checked} comparisons ran");
    }

    /// The recoding must represent the scalar, with the digits it promises.
    #[test]
    fn the_wnaf_digits_are_odd_sparse_and_faithful() {
        for scalar in [[1u8; 32], [0x9du8; 32], [0xffu8; 32], [0x55u8; 32]] {
            let naf = wnaf(&scalar, 5);

            let mut previous_nonzero: Option<usize> = None;
            for (i, d) in naf.iter().enumerate() {
                if *d == 0 {
                    continue;
                }
                assert!(d % 2 != 0, "digit {d} at {i} is not odd");
                assert!((-15..=15).contains(d), "digit {d} at {i} is out of range");
                if let Some(j) = previous_nonzero {
                    assert!(i - j >= 5, "digits at {j} and {i} are adjacent");
                }
                previous_nonzero = Some(i);
            }

            // And it evaluates back to the scalar, modulo a small prime that
            // has nothing to do with the curve.
            const M: u128 = 1_000_000_007;
            let mut from_digits = 0u128;
            let mut power = 1u128;
            for d in naf {
                let term = ((d as i128).rem_euclid(M as i128)) as u128;
                from_digits = (from_digits + term * power) % M;
                power = power * 2 % M;
            }
            let mut from_bytes = 0u128;
            let mut p = 1u128;
            for byte in scalar {
                from_bytes = (from_bytes + (byte as u128) * p) % M;
                p = p * 256 % M;
            }
            assert_eq!(from_digits, from_bytes, "recoding changed the value");
        }
    }

    #[test]
    fn signing_is_deterministic() {
        let seed = [0x7fu8; 32];
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        Ed25519::sign(&seed, b"same input", &mut a).unwrap();
        Ed25519::sign(&seed, b"same input", &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn rejects_wrong_lengths() {
        let mut out = [0u8; 32];
        assert!(Ed25519::public_key(&[0u8; 31], &mut out).is_err());
        assert!(Ed25519::sign(&[0u8; 32], b"", &mut [0u8; 63]).is_err());
        assert!(Ed25519::verify(&[0u8; 32], b"", &[0u8; 63]).is_err());
    }

    #[test]
    fn self_test_passes() {
        Ed25519::self_test().unwrap();
    }

    /// A few points on the curve, for the formula tests below.
    fn sample_points(n: usize) -> Vec<P> {
        let mut out = Vec::new();
        let mut p = basepoint();
        for _ in 0..n {
            out.push(p);
            p = p.double().add(&basepoint());
        }
        out
    }

    /// The completed-coordinate doubling is the extended one.
    ///
    /// `Projective::double` produces four squarings and no multiplications,
    /// and the multiplications a doubling needs move into whichever conversion
    /// follows. That is only sound if the two routes agree, and the signs are
    /// where it would go wrong: the completed form this uses differs from the
    /// one the extended formula implies by a factor of -1 in two coordinates,
    /// which cancels projectively and would not cancel if one of them were
    /// dropped.
    #[test]
    fn the_completed_doubling_agrees_with_the_extended_one() {
        for p in sample_points(40) {
            let want = p.double();
            let got = p.to_projective().double().to_extended();
            assert!(got.eq_projective(&want), "doubling disagrees");
            // And through the projective form, which is the route a chain of
            // doublings actually takes.
            let chained = p.to_projective().double().to_projective().double();
            let twice = p.double().double();
            assert!(chained.to_extended().eq_projective(&twice), "two doublings");
        }
    }

    /// Niels addition is the nine-multiplication addition.
    #[test]
    fn niels_addition_agrees_with_the_general_one() {
        let pts = sample_points(20);
        for p in &pts {
            for q in &pts {
                let want = p.add(q);
                let got = p.add_niels(&q.to_niels()).to_extended();
                assert!(got.eq_projective(&want), "add_niels disagrees");

                let want_sub = p.add(&q.negate());
                let got_sub = p.sub_niels(&q.to_niels()).to_extended();
                assert!(got_sub.eq_projective(&want_sub), "sub_niels disagrees");
            }
        }
    }

    /// Affine-Niels addition is the general addition.
    ///
    /// It drops the `Z` multiply on the assumption that the stored point has
    /// `Z = 1`, which `to_affine_niels` arranges by inverting. If that
    /// inversion or the `2d·x·y` were wrong the result would still be a point
    /// on the curve, just the wrong one, so it is checked against the addition
    /// the published vectors validate. Only the stored tables, under `std`,
    /// use the affine form.
    #[cfg(feature = "std")]
    #[test]
    fn affine_niels_addition_agrees_with_the_general_one() {
        let pts = sample_points(20);
        for p in &pts {
            for q in &pts {
                let want = p.add(q);
                let got = p.add_affine_niels(&q.to_affine_niels()).to_extended();
                assert!(got.eq_projective(&want), "add_affine_niels disagrees");

                // And the negated form, which the table's sign handling uses.
                let mut n = q.to_affine_niels();
                n.conditional_negate(1);
                let want_neg = p.add(&q.negate());
                let got_neg = p.add_affine_niels(&n).to_extended();
                assert!(got_neg.eq_projective(&want_neg), "negated form disagrees");
            }
        }
    }

    /// Where verification's time actually goes.
    ///
    /// Ignored: it is a measurement, not an assertion. Run it with
    /// `cargo test -p ic-ec --release -- --ignored --nocapture where_verify_spends`
    /// before changing anything here, because the answer decided what was
    /// worth doing and a guess would not have.
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn where_verify_spends_its_time() {
        use std::time::Instant;

        let seed = [7u8; 32];
        let key = Ed25519Key::from_seed(&seed).unwrap();
        let msg = b"benchmark message";
        let mut sig = [0u8; 64];
        key.sign(msg, &mut sig).unwrap();
        let pk = *key.public_key();

        let mut big_r = [0u8; 32];
        big_r.copy_from_slice(&sig[..32]);
        let mut s_sc = [0u8; 32];
        s_sc.copy_from_slice(&sig[32..]);

        let n = 2000;
        let time = |label: &str, f: &mut dyn FnMut()| {
            let mut best = f64::INFINITY;
            for _ in 0..5 {
                let t = Instant::now();
                for _ in 0..n {
                    f();
                }
                let e = t.elapsed().as_secs_f64() / n as f64 * 1e6;
                if e < best {
                    best = e;
                }
            }
            println!("  {label:<34} {best:>9.2} us");
            best
        };

        let a_point = P::decompress(&pk).unwrap();
        let k = hash_to_scalar(&[&big_r, &pk, msg]);

        println!(
            "
ed25519 verify, cost breakdown:"
        );
        let d = time("decompress (x2 per verify)", &mut || {
            core::hint::black_box(P::decompress(&pk));
        });
        let h = time("hash_to_scalar", &mut || {
            core::hint::black_box(hash_to_scalar(&[&big_r, &pk, msg]));
        });
        let b = time("mul_basepoint (const time)", &mut || {
            core::hint::black_box(mul_basepoint(&s_sc));
        });
        let v = time("double_scalar_mul_vartime", &mut || {
            core::hint::black_box(double_scalar_mul_vartime(&a_point.negate(), &k, &s_sc));
        });
        time("  of which: wnaf(k,5)+wnaf(s,8)", &mut || {
            core::hint::black_box(wnaf(&k, 5));
            core::hint::black_box(wnaf(&s_sc, 8));
        });
        time("  of which: odd_a table build", &mut || {
            let twice = a_point.double();
            let mut odd = [a_point; 8];
            for i in 1..8 {
                odd[i] = odd[i - 1].add(&twice);
            }
            let t: [Niels<Fe>; 8] = core::array::from_fn(|i| odd[i].to_niels());
            core::hint::black_box(t);
        });
        time("  of which: 255 doublings", &mut || {
            let mut p = a_point;
            for _ in 0..255 {
                p = p.double();
            }
            core::hint::black_box(p);
        });
        time("  of which: 79 additions", &mut || {
            let mut p = a_point;
            for _ in 0..79 {
                p = p.add(&a_point);
            }
            core::hint::black_box(p);
        });
        time("compress (one inversion)", &mut || {
            core::hint::black_box(a_point.compress());
        });
        println!(
            "  {:<34} {:>9.2} us",
            "-- accounted for",
            2.0 * d + h + b + v
        );

        // One level down: if the point ops are slow, the field ops are why.
        println!(
            "
field and point primitives, nanoseconds:"
        );
        let nn = 200_000;
        let ns = |label: &str, f: &mut dyn FnMut()| {
            let mut best = f64::INFINITY;
            for _ in 0..5 {
                let t = Instant::now();
                for _ in 0..nn {
                    f();
                }
                let e = t.elapsed().as_secs_f64() / nn as f64 * 1e9;
                if e < best {
                    best = e;
                }
            }
            println!("  {label:<34} {best:>9.2} ns");
        };
        let fx = a_point.x;
        let fy = a_point.y;
        ns("Fe::mul", &mut || {
            core::hint::black_box(core::hint::black_box(&fx).mul(core::hint::black_box(&fy)));
        });
        ns("Fe::square", &mut || {
            core::hint::black_box(core::hint::black_box(&fx).square());
        });
        ns("Fe::add", &mut || {
            core::hint::black_box(core::hint::black_box(&fx).add(core::hint::black_box(&fy)));
        });
        ns("Fe::sub", &mut || {
            core::hint::black_box(core::hint::black_box(&fx).sub(core::hint::black_box(&fy)));
        });
        ns("Fe::neg", &mut || {
            core::hint::black_box(core::hint::black_box(&fx).neg());
        });
        let proj = a_point.to_projective();
        let comp = proj.double();
        let an = a_point.to_affine_niels();
        ns("Projective::double  (4S)", &mut || {
            core::hint::black_box(core::hint::black_box(&proj).double());
        });
        ns("Projective::double_projective", &mut || {
            core::hint::black_box(core::hint::black_box(proj).double_projective());
        });
        ns("Completed::to_projective (3M)", &mut || {
            core::hint::black_box(core::hint::black_box(&comp).to_projective());
        });
        ns("Completed::to_extended (4M)", &mut || {
            core::hint::black_box(core::hint::black_box(&comp).to_extended());
        });
        ns("P::add_affine_niels (3M)", &mut || {
            core::hint::black_box(
                core::hint::black_box(&a_point).add_affine_niels(core::hint::black_box(&an)),
            );
        });
        ns("P::double", &mut || {
            core::hint::black_box(core::hint::black_box(&a_point).double());
        });
        ns("P::add", &mut || {
            core::hint::black_box(
                core::hint::black_box(&a_point).add(core::hint::black_box(&a_point)),
            );
        });
    }

    /// How many point operations a verification actually performs.
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn count_the_point_operations() {
        let mut doublings = 0usize;
        let mut adds_a = 0usize;
        let mut adds_b = 0usize;
        let mut state = 0x1234_5678_9abc_def0u64;
        let trials = 200;
        for _ in 0..trials {
            let mut kb = [0u8; 32];
            for c in kb.chunks_exact_mut(8) {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                c.copy_from_slice(&state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
            }
            kb[31] &= 0x0f;
            let na = wnaf(&kb, 5);
            let nb = wnaf(&kb, 8);
            let mut i = 257;
            while i > 0 && na[i] == 0 && nb[i] == 0 {
                i -= 1;
            }
            doublings += i + 1;
            adds_a += na.iter().filter(|d| **d != 0).count();
            adds_b += nb.iter().filter(|d| **d != 0).count();
        }
        let d = doublings as f64 / trials as f64;
        let aa = adds_a as f64 / trials as f64;
        let ab = adds_b as f64 / trials as f64;
        println!(
            "
  per double-scalar multiplication, averaged over {trials} scalars:"
        );
        println!("    doublings                  {d:>8.1}");
        println!("    additions, w=5 table (A)   {aa:>8.1}");
        println!("    additions, w=8 table (B)   {ab:>8.1}");
        println!("    additions, building A      {:>8.1}", 8.0);
        println!("    ---");
        println!("    total additions            {:>8.1}", aa + ab + 8.0);
        println!(
            "    field muls, at 4M+4S per doubling and 9M per addition: {:>6.0}",
            d * 8.0 + (aa + ab + 8.0) * 9.0
        );
        println!(
            "    the same at dalek's 3M+4S and 7M:                      {:>6.0}",
            d * 7.0 + (aa + ab + 8.0) * 7.0
        );
    }

    /// Verify `half_size_scalars` satisfies `v0 * k == v1 (mod 8*L)`, `v0` odd,
    /// `0 < v0 < 2^136`, `|v1| < 2^136`, and `u0 + u1*2^128 == (v0*s) mod L`
    /// across edge scalars and random inputs, and that `k = L - 1` exercises
    /// the `None` fallback cleanly.
    #[test]
    fn half_size_scalars_satisfy_the_exact_congruence_mod_8l() {
        use ic_core::traits::internal::Digest;

        // Verify EIGHT_L == 8 * L from scalar::L.
        let mut eight_l_ref = [0u64; 4];
        let mut carry = 0u64;
        for (i, slot) in eight_l_ref.iter_mut().enumerate() {
            let w = u64::from_le_bytes(scalar::L[8 * i..8 * i + 8].try_into().unwrap());
            *slot = (w << 3) | carry;
            carry = w >> 61;
        }
        assert_eq!(carry, 0);
        assert_eq!(EIGHT_L, eight_l_ref);

        // Exact 512-bit mod 8*L reduction by schoolbook shift-subtract.
        let mod_8l = |x: [u64; 8]| -> [u64; 4] {
            let mut rem = [0u64; 5];
            for bit in (0..512).rev() {
                let mut c = (x[bit / 64] >> (bit % 64)) & 1;
                for limb in rem.iter_mut() {
                    let next = *limb >> 63;
                    *limb = (*limb << 1) | c;
                    c = next;
                }
                let ge = rem[4] != 0 || ge_u256(&[rem[0], rem[1], rem[2], rem[3]], &EIGHT_L);
                if ge {
                    let mut borrow = 0u64;
                    for i in 0..4 {
                        let (d1, b1) = rem[i].overflowing_sub(EIGHT_L[i]);
                        let (d2, b2) = d1.overflowing_sub(borrow);
                        rem[i] = d2;
                        borrow = u64::from(b1 | b2);
                    }
                    rem[4] -= borrow;
                }
            }
            assert_eq!(rem[4], 0);
            [rem[0], rem[1], rem[2], rem[3]]
        };

        let mul_256 = |a: [u64; 4], b: [u64; 4]| -> [u64; 8] {
            let mut out = [0u64; 8];
            for i in 0..4 {
                let mut carry = 0u128;
                for j in 0..4 {
                    let p = u128::from(a[i]) * u128::from(b[j]) + u128::from(out[i + j]) + carry;
                    out[i + j] = p as u64;
                    carry = p >> 64;
                }
                out[i + 4] = carry as u64;
            }
            out
        };

        // Fallback edge: k = L - 1 produces r_2 = 8, t_2 = -8 (even) and huge t_3.
        let mut l_minus_1 = scalar::L;
        l_minus_1[0] -= 1;
        assert!(
            half_size_scalars(&l_minus_1, &[1u8; 32]).is_none(),
            "k = L - 1 should cleanly take the fallback path"
        );

        let mut cases = Vec::new();
        cases.push([0u8; 32]);
        let mut one = [0u8; 32];
        one[0] = 1;
        cases.push(one);
        let mut two = [0u8; 32];
        two[0] = 2;
        cases.push(two);
        let mut l_minus_2 = scalar::L;
        l_minus_2[0] -= 2;
        cases.push(l_minus_2);
        let mut p128 = [0u8; 32];
        p128[16] = 1;
        cases.push(p128);
        let mut p128_m1 = [0u8; 32];
        p128_m1[..16].fill(0xff);
        cases.push(p128_m1);
        let mut p128_p1 = p128;
        p128_p1[0] = 1;
        cases.push(p128_p1);

        let n_rand = if cfg!(debug_assertions) { 400 } else { 5_000 };
        for i in 0u32..n_rand {
            let mut h = [0u8; 64];
            h[..32].copy_from_slice(&ic_hash::Sha256::digest(&i.to_le_bytes()));
            cases.push(scalar::reduce_wide(&h));
        }

        let mut hits = 0usize;
        let mut neg_hits = 0usize;
        for (idx, k) in cases.iter().enumerate() {
            let mut s = [0u8; 32];
            s[0] = (idx as u8).wrapping_mul(37).wrapping_add(5);
            s[15] = (idx >> 3) as u8;
            s[30] = 0x07;
            let Some(hs) = half_size_scalars(k, &s) else {
                continue;
            };
            hits += 1;
            if hs.v1_neg {
                neg_hits += 1;
            }
            assert_eq!(hs.v0[0] & 1, 1, "v0 must be odd for case {idx}");
            assert!(hs.v0[2] < 256, "v0 >= 2^136 for case {idx}");
            assert!(hs.v1[2] < 256, "|v1| >= 2^136 for case {idx}");
            assert_eq!(hs.u0[2], 0);
            assert_eq!(hs.u1[2], 0);

            let mut k4 = [0u64; 4];
            for j in 0..4 {
                k4[j] = u64::from_le_bytes(k[8 * j..8 * j + 8].try_into().unwrap());
            }
            let v0_4 = [hs.v0[0], hs.v0[1], hs.v0[2], 0];
            let v1_4 = [hs.v1[0], hs.v1[1], hs.v1[2], 0];
            let prod = mod_8l(mul_256(v0_4, k4));
            if hs.v1_neg {
                // prod + v1_4 == 0 (mod 8*L).
                let want = if v1_4 == [0; 4] {
                    [0; 4]
                } else {
                    sub_u256(&EIGHT_L, &v1_4)
                };
                assert_eq!(prod, want, "v0*k == -|v1| (mod 8L) failed on case {idx}");
            } else {
                assert_eq!(prod, v1_4, "v0*k == +|v1| (mod 8L) failed on case {idx}");
            }

            // Check u0 + u1*2^128 == (v0 * s) mod L.
            let mut v0_bytes = [0u8; 32];
            for j in 0..3 {
                v0_bytes[8 * j..8 * j + 8].copy_from_slice(&hs.v0[j].to_le_bytes());
            }
            let u_want = scalar::mul_add(&v0_bytes, &s, &[0u8; 32]);
            let mut u_got = [0u8; 32];
            u_got[0..8].copy_from_slice(&hs.u0[0].to_le_bytes());
            u_got[8..16].copy_from_slice(&hs.u0[1].to_le_bytes());
            u_got[16..24].copy_from_slice(&hs.u1[0].to_le_bytes());
            u_got[24..32].copy_from_slice(&hs.u1[1].to_le_bytes());
            assert_eq!(u_got, u_want, "u split mismatch on case {idx}");

            // Check wnaf_half encodes v0 faithfully with NAF sparsity.
            let (naf, len) = wnaf_half(&hs.v0, 4, false);
            assert!(len <= 137);
            let mut pos_sum = [0u64; 4];
            let mut neg_sum = [0u64; 4];
            for (pos, &d) in naf.iter().enumerate().take(len) {
                if d != 0 {
                    assert!(d & 1 != 0 && (-7..=7).contains(&d));
                    for z in 1..4 {
                        if pos + z < naf.len() {
                            assert_eq!(naf[pos + z], 0);
                        }
                    }
                    let term = shl_u256(&[u64::from(d.unsigned_abs()), 0, 0, 0], pos);
                    if d > 0 {
                        pos_sum = add_u256(&pos_sum, &term);
                    } else {
                        neg_sum = add_u256(&neg_sum, &term);
                    }
                }
            }
            assert!(ge_u256(&pos_sum, &neg_sum), "wnaf_half sum must be >= 0");
            assert_eq!(
                sub_u256(&pos_sum, &neg_sum),
                [hs.v0[0], hs.v0[1], hs.v0[2], 0],
                "wnaf_half mismatch on case {idx}"
            );
        }
        assert!(hits > n_rand as usize * 99 / 100, "too many fallbacks");
        assert!(neg_hits > 0 && neg_hits < hits, "both signs exercised");
    }

    /// Strict cofactorless semantics under half-size verification:
    /// 1. A valid signature under a torsion-carrying public key `A' = [a]B + T_8`
    ///    (with `R = [r]B - [k]T_8`, non-small-order) MUST verify as `Ok(())`
    ///    (validates reducing `v0 * k == v1` mod `8 * L`, not mod `L`).
    /// 2. Adding any non-trivial torsion point `T_2`, `T_4`, or `T_8` to a valid
    ///    `R` MUST be rejected as `Check::Mismatch`, including for challenges
    ///    where raw Euclid stops at an even `t` (validates the `v0` oddness
    ///    guard: an even `v0` would annihilate `T_2` and falsely accept!).
    /// 3. The `k = L - 1` fallback path accepts valid equations and rejects
    ///    `R + T_2`.
    #[cfg(feature = "std")]
    #[test]
    fn cofactorless_torsion_in_r_and_a_is_exact() {
        // Order-2 point: (0, -1), encoding y = p - 1 with sign bit 0.
        let mut t2_enc = [0xffu8; 32];
        t2_enc[0] = 0xec;
        t2_enc[31] = 0x7f;
        let t2 = P::decompress(&t2_enc).expect("order-2 point");
        assert!(!t2.eq_projective(&P::IDENTITY));
        assert!(t2.double().eq_projective(&P::IDENTITY));

        // Find an exact order-8 point T_8 (`[4]T_8 == T_2 != O`, `[8]T_8 == O`)
        // by multiplying a curve point by L.
        let t8 = {
            let mut found = None;
            for y0 in 2u8..=40 {
                let mut enc = [0u8; 32];
                enc[0] = y0;
                if let Some(pt) = P::decompress(&enc) {
                    let cand = pt.mul_scalar(&scalar::L);
                    if cand.double().double().eq_projective(&t2) {
                        found = Some(cand);
                        break;
                    }
                }
            }
            found.expect("order-8 generator exists")
        };
        let t4 = t8.double();
        assert!(!t4.eq_projective(&P::IDENTITY));
        assert!(t4.double().eq_projective(&t2));

        // 1. Valid real RFC 8032 signature with torsion-carrying key A' = [a]B + T_8.
        let mut a_scalar = [0x33u8; 32];
        a_scalar[0] &= 248;
        a_scalar[31] &= 127;
        a_scalar[31] |= 64;
        let mut r_scalar = [0x55u8; 32];
        r_scalar[31] = 0x05;
        let a_prime = mul_basepoint(&a_scalar).add(&t8);
        let r_prime = mul_basepoint(&r_scalar).add(&t8);
        assert!(!a_prime.has_small_order());
        assert!(!r_prime.has_small_order());
        let pk_prime = a_prime.compress();
        let big_r_prime = r_prime.compress();
        // Find a message whose challenge k has k % 8 == 7 so -[k]T_8 = +T_8,
        // giving [r + k*a]B - [k]([a]B + T_8) = [r]B + T_8 = R'.
        let mut msg = [0u8; 4];
        let mut k = [0u8; 32];
        for n in 0u32..1000 {
            msg = n.to_le_bytes();
            k = hash_to_scalar(&[&big_r_prime, &pk_prime, &msg]);
            if k[0] & 7 == 7 {
                break;
            }
        }
        assert_eq!(k[0] & 7, 7);
        let s = scalar::mul_add(&k, &a_scalar, &r_scalar);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r_prime);
        sig[32..].copy_from_slice(&s);
        Ed25519::verify(&pk_prime, &msg, &sig).expect("valid torsion-key signature must pass");
        let vk = Ed25519VerifyKey::from_bytes(&pk_prime).unwrap();
        vk.verify(&msg, &sig)
            .expect("held verify key must also accept valid torsion-key signature");

        // Verify on both Fe and Fe64 directly, and reject R' + {T_2, T_4, T_8}.
        fn check_both_fields(
            pk: &[u8; 32],
            big_r: &[u8; 32],
            k: &[u8; 32],
            s: &[u8; 32],
            want: Check,
        ) {
            assert_eq!(
                match check_one_shot::<Fe>(pk, big_r, k, s) {
                    OneShot::Signature(c) => c,
                    OneShot::Key(_) => panic!("Fe rejected valid key"),
                },
                want,
                "Fe one-shot"
            );
            #[cfg(all(
                target_arch = "x86_64",
                not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
            ))]
            if crate::fe64::available() {
                assert_eq!(
                    match check_one_shot::<crate::fe64::Fe64>(pk, big_r, k, s) {
                        OneShot::Signature(c) => c,
                        OneShot::Key(_) => panic!("Fe64 rejected valid key"),
                    },
                    want,
                    "Fe64 one-shot"
                );
            }
        }

        check_both_fields(&pk_prime, &big_r_prime, &k, &s, Check::Holds);
        for (label, tor) in [("T_2", t2), ("T_4", t4), ("T_8", t8)] {
            let forged_r = r_prime.add(&tor).compress();
            check_both_fields(&pk_prime, &forged_r, &k, &s, Check::Mismatch);
            // Also under a standard prime-order key A = [a]B across 16
            // challenges (so ~half hit raw-Euclid even `t1` and require the
            // oddness guard to prevent `[even_v0]T_2 == O` forgery!).
            let a_std = mul_basepoint(&a_scalar);
            let pk_std = a_std.compress();
            let r_std = mul_basepoint(&r_scalar);
            let r_std_forged = r_std.add(&tor).compress();
            for step in 0u8..16 {
                let mut kc = hash_to_scalar(&[&[step], &pk_std, label.as_bytes()]);
                if step == 15 {
                    // Also test the k = L - 1 fallback path.
                    kc = scalar::L;
                    kc[0] -= 1;
                }
                let sc = scalar::mul_add(&kc, &a_scalar, &r_scalar);
                check_both_fields(&pk_std, &r_std.compress(), &kc, &sc, Check::Holds);
                check_both_fields(&pk_std, &r_std_forged, &kc, &sc, Check::Mismatch);
            }
        }
    }

    /// Diagnostic breakdown of the half-size verification path.
    #[cfg(feature = "std")]
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn half_size_verify_costs() {
        use std::time::Instant;
        prepare_tables();
        let seed = [0x77u8; 32];
        let mut pk = [0u8; 32];
        Ed25519::public_key(&seed, &mut pk).unwrap();
        let mut sig = [0u8; 64];
        let msg = b"benchmark message";
        Ed25519::sign(&seed, msg, &mut sig).unwrap();
        let big_r: [u8; 32] = sig[..32].try_into().unwrap();
        let s: [u8; 32] = sig[32..].try_into().unwrap();
        let k = hash_to_scalar(&[&big_r, &pk, msg]);
        let time = |label: &str, n: u32, f: &mut dyn FnMut()| {
            let mut best = f64::INFINITY;
            for _ in 0..7 {
                let t = Instant::now();
                for _ in 0..n {
                    f();
                }
                best = best.min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
            }
            println!("{label:<32} {best:>8.2} us");
        };
        time("Ed25519::verify (one-shot)", 5000, &mut || {
            Ed25519::verify(
                core::hint::black_box(&pk),
                core::hint::black_box(msg),
                core::hint::black_box(&sig),
            )
            .unwrap();
        });
        let vk = Ed25519VerifyKey::from_bytes(&pk).unwrap();
        time("Ed25519VerifyKey::verify", 5000, &mut || {
            vk.verify(core::hint::black_box(msg), core::hint::black_box(&sig))
                .unwrap();
        });
        time("half_size_scalars", 20_000, &mut || {
            core::hint::black_box(half_size_scalars(
                core::hint::black_box(&k),
                core::hint::black_box(&s),
            ));
        });
        #[cfg(all(
            target_arch = "x86_64",
            not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
        ))]
        if crate::fe64::available() {
            time("Fe64 decompress_pair", 5000, &mut || {
                core::hint::black_box(Ext::<crate::fe64::Fe64>::decompress_pair(
                    core::hint::black_box(&pk),
                    core::hint::black_box(&big_r),
                ));
            });
            let (a, r) = Ext::<crate::fe64::Fe64>::decompress_pair(&pk, &big_r);
            let a = a.unwrap().negate();
            let r = r.unwrap().negate();
            let hs = half_size_scalars(&k, &s).unwrap();
            if let Some(t) = crate::f51x4::Ifma::get() {
                time("vector::quad_mul (IFMA)", 5000, &mut || {
                    core::hint::black_box(vector::quad_mul(
                        t,
                        core::hint::black_box(&a),
                        core::hint::black_box(&r),
                        core::hint::black_box(&hs),
                    ));
                });
                time("vector::has_small_order", 20_000, &mut || {
                    core::hint::black_box(vector::has_small_order(t, core::hint::black_box(&a)));
                });
            }
        }
    }
}
