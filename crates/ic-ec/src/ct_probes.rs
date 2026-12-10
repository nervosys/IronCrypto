//! P-256 field and scalar operations, and Ed25519's scalar arithmetic modulo
//! L, for `scripts/ct-audit` to inspect after LTO. Not API, not covered by
//! semver; behind the `ct-probes` feature.
//!
//! Each takes and returns big-endian bytes, so the probe's inputs stay
//! runtime values and every operation passes through the same conversions
//! the curve code uses. These are the straight-line pieces that hashing to
//! the curve, the OPRF and every P-256 operation are composed of; the
//! compositions add loops whose counts are public, such as the fixed
//! exponent of an inversion or a square root.

use crate::nist::arith::Field;
use crate::p256::{Fn as Scalar, Fp};
use ic_core::ct::Choice;

macro_rules! probes {
    ($t:ty, $reduce:ident, $add:ident, $sub:ident, $mul:ident, $neg:ident, $cmov:ident, $eq:ident, $odd:ident) => {
        /// Reduce 32 bytes into the field and encode the result.
        #[inline(always)]
        pub fn $reduce(a: &[u8; 32]) -> [u8; 32] {
            <$t>::from_bytes_reduced(a).to_bytes()
        }
        /// `a + b`.
        #[inline(always)]
        pub fn $add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            <$t>::from_bytes_reduced(a)
                .add(&<$t>::from_bytes_reduced(b))
                .to_bytes()
        }
        /// `a - b`.
        #[inline(always)]
        pub fn $sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            <$t>::from_bytes_reduced(a)
                .sub(&<$t>::from_bytes_reduced(b))
                .to_bytes()
        }
        /// `a * b`.
        #[inline(always)]
        pub fn $mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            <$t>::from_bytes_reduced(a)
                .mul(&<$t>::from_bytes_reduced(b))
                .to_bytes()
        }
        /// `-a`.
        #[inline(always)]
        pub fn $neg(a: &[u8; 32]) -> [u8; 32] {
            <$t>::from_bytes_reduced(a).neg().to_bytes()
        }
        /// `b` if `flag` is 1, else `a`.
        #[inline(always)]
        pub fn $cmov(flag: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
            let mut x = <$t>::from_bytes_reduced(a);
            <$t as Field>::cmov(
                &mut x,
                &<$t>::from_bytes_reduced(b),
                Choice::from_u8(flag & 1),
            );
            x.to_bytes()
        }
        /// 1 if `a == b` in the field.
        #[inline(always)]
        pub fn $eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
            <$t>::from_bytes_reduced(a)
                .ct_eq(&<$t>::from_bytes_reduced(b))
                .unwrap_u8()
        }
        /// The parity of `a`'s canonical value: RFC 9380's `sgn0`.
        #[inline(always)]
        pub fn $odd(a: &[u8; 32]) -> u8 {
            <$t>::from_bytes_reduced(a).is_odd().unwrap_u8()
        }
    };
}

probes!(Fp, fp_reduce, fp_add, fp_sub, fp_mul, fp_neg, fp_cmov, fp_eq, fp_is_odd);
probes!(Scalar, fn_reduce, fn_add, fn_sub, fn_mul, fn_neg, fn_cmov, fn_eq, fn_is_odd);

/// The generic curves' incomplete Jacobian addition, on P-256: what
/// `Point::mul_scalar` adds each digit's entry with where no assembly
/// multiplication applies, and the two identity masks that select its
/// result, each behind its own register barrier. Montgomery-form words in
/// and out.
#[inline(always)]
pub fn p256_add_unequal(p: &[[u64; 4]; 3], q: &[[u64; 4]; 3]) -> [[u64; 4]; 3] {
    crate::nist::point::probes::add_unequal(p, q)
}

/// The generic mixed addition with its keep mask, on P-256: the generator
/// table's and a prepared key's additions (`AffineWindow::add_to`), the
/// accumulator at infinity and a zero digit each behind its own register
/// barrier; `p` kept where `keep` is all ones.
#[inline(always)]
pub fn p256_add_affine_or_keep(p: &[[u64; 4]; 3], q: &[[u64; 4]; 2], keep: u64) -> [[u64; 4]; 3] {
    crate::nist::point::probes::add_affine_or_keep(p, q, keep)
}

/// The generic windowed multiplication, `k * p`, the scalar secret
/// (`Point::mul_scalar_generic`), on P-256: the scalar's bytes and their
/// recoding, the Jacobian window of the public point (`gentable::Window`),
/// every digit's read of it, the doublings and incomplete additions, and
/// the complete addition of the last digit. What P-256's ECDH runs where
/// neither assembly multiplication applies: every target but x86-64, and
/// x86-64 without BMI2 and ADX. `k` the scalar ring's Montgomery-form
/// words; `p` and the result Jacobian `Fp` words.
#[inline(always)]
pub fn p256_mul_scalar_generic(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
    crate::nist::point::probes::mul_scalar_generic(p, k)
}

/// See [`p256_mul_scalar_generic`]; P-384.
#[inline(always)]
pub fn p384_mul_scalar_generic(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
    crate::nist::point::probes::p384_mul_scalar_generic(p, k)
}

/// Ed25519's scalar reduction, `x mod L` for a 512-bit `x`: what turns a hash
/// into the secret nonce `r`, and finishes `S`.
#[cfg(not(ic_approved_only))]
#[inline(always)]
pub fn ed25519_reduce_wide(x: &[u8; 64]) -> [u8; 32] {
    crate::scalar::reduce_wide(x)
}

/// Ed448's signing: field, table read, recoding, group operations and
/// scalar arithmetic modulo L.
#[cfg(not(ic_approved_only))]
pub use crate::ed448::probes as ed448;

/// X448's ladder, on Ed448's field.
#[cfg(not(ic_approved_only))]
pub use crate::x448::probes as x448;

/// The portable radix-2^51 field's addition, `Fe::add` (`field.rs`), limbs
/// in and limbs out: X25519's and Ed25519's field where MULX/ADX is absent,
/// and the reference IronProof states `fe64_add` against. Only where
/// `field.rs` is the five-limb field: not on 32-bit RISC-V or under
/// `ic_limb32`, which take the ten-limb `field32.rs`.
#[cfg(all(not(ic_approved_only), not(any(target_arch = "riscv32", ic_limb32))))]
#[inline(always)]
pub fn fe51_add(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
    crate::field::Fe(*a).add(&crate::field::Fe(*b)).0
}

/// P-256's portable field: `nist::p256_field`'s module functions on words
/// below p, without the Montgomery conversions the byte-level probes add, and
/// not `p256_field::active`, which is the assembly on x86-64. What the field
/// runs on the 64-bit targets other than x86-64, compiled on x86-64 too, for
/// IronProof to read in LLVM IR. On the 64-bit targets only, where its
/// `u64 * u64 -> u128` products are one or two instructions; the 32-bit
/// targets run the generic word loop instead.
#[cfg(target_pointer_width = "64")]
pub mod p256_field {
    use crate::nist::p256_field as f;

    /// `a + b mod p`.
    #[inline(always)]
    pub fn add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        f::add(*a, *b)
    }

    /// `a - b mod p`.
    #[inline(always)]
    pub fn sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        f::sub(*a, *b)
    }

    /// `a * b * 2^-256 mod p`: the schoolbook product, reduced.
    #[inline(always)]
    pub fn mul(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
        f::mul(*a, *b)
    }

    /// `a^2 * 2^-256 mod p`.
    #[inline(always)]
    pub fn square(a: &[u64; 4]) -> [u64; 4] {
        f::square(*a)
    }
}

/// P-384's portable field: `Fp`'s generic Montgomery operations on words
/// below p (`p384::portable_field`), without the Montgomery conversions, and
/// not `Fp`'s own `mul` and `square`, which on x86-64 dispatch to the MULX/ADX
/// assembly. What the field runs on the 64-bit targets other than x86-64
/// (and on x86-64 without MULX and ADX), compiled on x86-64 too, for
/// IronProof to read in LLVM IR. On the 64-bit targets only, as
/// [`p256_field`].
#[cfg(target_pointer_width = "64")]
pub mod p384_field {
    use crate::p384::portable_field as f;

    /// `a + b mod p`.
    #[inline(always)]
    pub fn add(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        f::add(*a, *b)
    }

    /// `a - b mod p`.
    #[inline(always)]
    pub fn sub(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        f::sub(*a, *b)
    }

    /// `a * b * 2^-384 mod p`: the generic Montgomery multiplication (CIOS).
    #[inline(always)]
    pub fn mul(a: &[u64; 6], b: &[u64; 6]) -> [u64; 6] {
        f::mul(*a, *b)
    }

    /// `a^2 * 2^-384 mod p`.
    #[inline(always)]
    pub fn square(a: &[u64; 6]) -> [u64; 6] {
        f::square(*a)
    }

    /// Each probe against `Fp`'s own operation (on x86-64 with MULX and
    /// ADX, the assembly), and against arithmetic modulo p written here
    /// from the definitions: a bit-serial reduction of the double-width
    /// integer, sharing nothing with the field but p. On edges (0, 1, p - 1,
    /// p - 2, R mod p, the halves of p, powers of two to 2^383) in every
    /// pair, and on pseudo-random words below p.
    #[cfg(test)]
    mod tests {
        use super::{add, mul, square, sub};
        use crate::nist::arith::Field;
        use crate::p384::{Fp, P};

        type W = [u64; 6];

        /// `a < b`, as integers.
        fn lt(a: &W, b: &W) -> bool {
            for i in (0..6).rev() {
                if a[i] != b[i] {
                    return a[i] < b[i];
                }
            }
            false
        }

        /// `x mod p`, for any 768-bit `x`, one bit at a time from the top:
        /// `r = 2 r + bit`, less p when that reaches p.
        fn reduce(x: &[u64; 12]) -> W {
            let mut r = [0u64; 7];
            for bit in (0..768).rev() {
                let mut carry = (x[bit / 64] >> (bit % 64)) & 1;
                for w in r.iter_mut() {
                    let next = *w >> 63;
                    *w = (*w << 1) | carry;
                    carry = next;
                }
                let mut ge = r[6] != 0;
                if !ge {
                    let low: W = r[..6].try_into().unwrap();
                    ge = !lt(&low, &P);
                }
                if ge {
                    let mut borrow = 0u128;
                    for i in 0..7 {
                        let m = if i < 6 { P[i] } else { 0 } as u128;
                        let d = (r[i] as u128).wrapping_sub(m).wrapping_sub(borrow);
                        r[i] = d as u64;
                        borrow = (d >> 127) & 1;
                    }
                }
            }
            assert_eq!(r[6], 0);
            r[..6].try_into().unwrap()
        }

        fn product(a: &W, b: &W) -> [u64; 12] {
            let mut t = [0u64; 12];
            for i in 0..6 {
                let mut carry = 0u128;
                for j in 0..6 {
                    let s = t[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
                    t[i + j] = s as u64;
                    carry = s >> 64;
                }
                t[i + 6] = carry as u64;
            }
            t
        }

        fn sum(a: &W, b: &W) -> [u64; 12] {
            let mut t = [0u64; 12];
            let mut carry = 0u128;
            for i in 0..6 {
                let s = a[i] as u128 + b[i] as u128 + carry;
                t[i] = s as u64;
                carry = s >> 64;
            }
            t[6] = carry as u64;
            t
        }

        /// `c * 2^384`, as the double-width integer.
        fn times_r(c: &W) -> [u64; 12] {
            let mut t = [0u64; 12];
            t[6..].copy_from_slice(c);
            t
        }

        /// The probes on `(a, b)`, each held to the definitions and to `Fp`.
        fn check(a: &W, b: &W) {
            let (fa, fb) = (Fp(*a), Fp(*b));

            let s = add(a, b);
            assert!(lt(&s, &P), "add {a:x?} {b:x?}");
            assert_eq!(s, reduce(&sum(a, b)), "add {a:x?} {b:x?}");
            assert_eq!(s, fa.add(&fb).0, "add vs Fp {a:x?} {b:x?}");

            // a - b = d exactly when d + b = a, modulo p.
            let d = sub(a, b);
            assert!(lt(&d, &P), "sub {a:x?} {b:x?}");
            assert_eq!(reduce(&sum(&d, b)), *a, "sub {a:x?} {b:x?}");
            assert_eq!(d, fa.sub(&fb).0, "sub vs Fp {a:x?} {b:x?}");

            // c = a b 2^-384 exactly when c 2^384 = a b, modulo p.
            let c = mul(a, b);
            assert!(lt(&c, &P), "mul {a:x?} {b:x?}");
            assert_eq!(
                reduce(&times_r(&c)),
                reduce(&product(a, b)),
                "mul {a:x?} {b:x?}"
            );
            assert_eq!(c, fa.mul(&fb).0, "mul vs Fp {a:x?} {b:x?}");

            for x in [a, b] {
                let q = square(x);
                assert!(lt(&q, &P), "square {x:x?}");
                assert_eq!(
                    reduce(&times_r(&q)),
                    reduce(&product(x, x)),
                    "square {x:x?}"
                );
                assert_eq!(q, Fp(*x).square().0, "square vs Fp {x:x?}");
            }
        }

        fn minus(a: &W, k: u64) -> W {
            let mut r = *a;
            let mut borrow = k;
            for w in r.iter_mut() {
                let (d, o) = w.overflowing_sub(borrow);
                *w = d;
                borrow = o as u64;
            }
            r
        }

        fn edges() -> [W; 16] {
            let p_minus_1 = minus(&P, 1);
            // (p - 1) / 2 and (p + 1) / 2.
            let mut half = [0u64; 6];
            for i in 0..6 {
                half[i] = (p_minus_1[i] >> 1) | if i < 5 { p_minus_1[i + 1] << 63 } else { 0 };
            }
            let mut half_up = half;
            half_up[0] += 1;
            // R mod p = 2^384 - p, the Montgomery form of one.
            let mut r_mod_p = [0u64; 6];
            let mut borrow = 0u64;
            for i in 0..6 {
                let (d, o1) = 0u64.overflowing_sub(P[i]);
                let (d, o2) = d.overflowing_sub(borrow);
                r_mod_p[i] = d;
                borrow = (o1 | o2) as u64;
            }
            // p - 2^128.
            let mut p_minus_2_128 = P;
            p_minus_2_128[2] -= 1;
            [
                [0; 6],
                [1, 0, 0, 0, 0, 0],
                [2, 0, 0, 0, 0, 0],
                p_minus_1,
                minus(&P, 2),
                minus(&P, 1 << 32),
                p_minus_2_128,
                half,
                half_up,
                r_mod_p,
                [u64::MAX, 0, 0, 0, 0, 0],
                [0, 0, 0, 0, 1, 0],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX, 0, 0],
                [0, 0, 0, 0, 0, 1 << 63],
                [
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX >> 1,
                ],
                [0xffff_ffff, 0, 0, 0, 0, 0],
            ]
        }

        #[test]
        fn the_probes_agree_on_the_edges() {
            let edges = edges();
            for e in &edges {
                assert!(lt(e, &P), "{e:x?} is not below p");
            }
            for a in &edges {
                for b in &edges {
                    check(a, b);
                }
            }
        }

        #[test]
        fn the_probes_agree_on_random_words() {
            let mut state = 0x0384_0384_0384_0384u64;
            let mut next = || {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            };
            for round in 0..3000 {
                let mut pair = [[0u64; 6]; 2];
                for x in pair.iter_mut() {
                    for w in x.iter_mut() {
                        // A third of the rounds draw each word from zero,
                        // all ones and random, for long carry chains.
                        *w = match (round % 3, next() % 3) {
                            (0, 0) => 0,
                            (0, 1) => u64::MAX,
                            _ => next(),
                        };
                    }
                    if !lt(x, &P) {
                        x[5] >>= 1;
                    }
                }
                check(&pair[0], &pair[1]);
            }
        }
    }
}

/// `(a * b + c) mod L`, which is `S = k * s + r` in Ed25519 signing.
#[cfg(not(ic_approved_only))]
#[inline(always)]
pub fn ed25519_mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    crate::scalar::mul_add(a, b, c)
}

/// The x86-64 Curve25519 backends: the four-limb field, X25519's ladder step
/// and the Edwards blocks on it, and the four-lane IFMA operations. Each is
/// straight-line by construction; these hold the compiled code to it.
///
/// The four-limb functions execute `MULX`/`ADX` and the four-lane ones need
/// AVX-512 IFMA: the probes are for reading compiled code, and calling them
/// on a CPU without those faults, as calling the field directly would.
#[cfg(all(
    not(ic_approved_only),
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
pub mod x86 {
    use crate::fe64::edwards;
    pub use crate::fe64::edwards::{Ws, Ws2};
    use crate::fe64::Fe64;

    /// The four-lane IFMA operations; `unsafe` because they need the CPU
    /// features `Ifma::get` checks for.
    pub use crate::f51x4::probes as ifma;

    /// `a * b`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).mul(&Fe64::from_bytes(b)).to_bytes()
    }
    /// `a^2`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_square(a: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).square().to_bytes()
    }
    /// `a + b`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).add(&Fe64::from_bytes(b)).to_bytes()
    }
    /// `a - b`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).sub(&Fe64::from_bytes(b)).to_bytes()
    }
    /// `121666 a`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_mul121666(a: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).mul121666().to_bytes()
    }
    /// `a^-1`, by divsteps.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn fe64_invert(a: &[u8; 32]) -> [u8; 32] {
        Fe64::from_bytes(a).invert().to_bytes()
    }
    /// One X25519 ladder step, the secret bit in `swap`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn x25519_step(ws: &mut [u64; 76], swap: u64) {
        crate::fe64::ladder_step(ws, swap & 1)
    }
    /// X25519's doubling alone, at the top bit and the three clamped ones.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn x25519_double(ws: &mut [u64; 76]) {
        crate::fe64::ladder_double(ws)
    }
    /// Signing's table read: a window's entry by the secret digit.
    #[inline(always)]
    pub fn ed25519_select(dst: &mut [u64; 16], table: &[[u64; 12]; 8], digit: i8) {
        edwards::select(dst, table, digit)
    }
    /// Signing's step: two mixed additions, interleaved.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn ed25519_madd_ext2(ws: &mut Ws2) {
        edwards::madd_ext2(ws);
    }
    pub use crate::fe64::edwards::Ws2Scan;

    /// Signing's radix-32 table read on AVX2, two secret digits' entries of
    /// a sixteen-entry window, and its step, two mixed additions with that
    /// read inside them; `unsafe` because they need AVX2.
    pub use crate::fe64::edwards::probes as wide;
    /// The secret scalar's signed radix-32 digits.
    #[inline(always)]
    pub fn ed25519_digits32(scalar: &[u8; 32]) -> [i8; 52] {
        crate::ed25519::signed_digits32(scalar)
    }
    /// Signing's doublings and final addition.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn ed25519_dbl_nadd(ws: &mut Ws) {
        edwards::dbl(ws);
        edwards::to_proj(ws);
        edwards::dbl(ws);
        edwards::to_ext(ws);
        edwards::nadd(ws);
        edwards::to_ext(ws);
    }
    /// Verification's other additions: the subtraction of a Niels point, and
    /// the mixed addition and subtraction of an affine one.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX; nothing may call this unless
    /// `crate::fe64::available` returned `true`.
    #[inline(always)]
    pub unsafe fn ed25519_nsub_madd_msub(ws: &mut Ws) {
        edwards::nsub(ws);
        edwards::to_ext(ws);
        edwards::madd(ws);
        edwards::to_ext(ws);
        edwards::msub(ws);
        edwards::to_ext(ws);
    }
}

// x86-64 only: the MULX/ADX field sequences and the point formulas built on
// them, which the probes above do not reach, since without `std` there is no
// run-time detection and the baseline sequence is chosen. `unsafe`: they
// require BMI2 and ADX. The probes only compile them; nothing runs them.
#[cfg(target_arch = "x86_64")]
pub use crate::nist::p256_x86::{mul_adx as fp_mul_adx, square_adx as fp_square_adx};

/// P-256's field addition on x86-64, on words below p: the assembly
/// `p256_field` dispatches to, without the Montgomery conversions that the
/// byte-level probes above add around it.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn fp_add_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    crate::nist::p256_x86::add(a, b)
}

/// P-256's Montgomery multiplication on x86-64 without ADX, on words below
/// p: the `mul` sequence `p256_x86::mul` runs where the CPU lacks BMI2 or ADX.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn fp_mul_plain_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    crate::nist::p256_x86::mul_plain(a, b)
}

/// P-256's Montgomery squaring on x86-64 without ADX, as
/// [`fp_mul_plain_words`].
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn fp_square_plain_words(a: &[u64; 4]) -> [u64; 4] {
    crate::nist::p256_x86::square_plain(a)
}

/// P-256's field subtraction on x86-64, as [`fp_add_words`].
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn fp_sub_words(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    crate::nist::p256_x86::sub(a, b)
}
#[cfg(target_arch = "x86_64")]
pub use crate::nist::p256_x86_point::{
    add_adx as point_add_adx, add_affine_adx as point_add_affine_adx,
    double_adx as point_double_adx, double_in_place_adx as point_double_in_place_adx,
};
// P-384's, likewise: the scalar ring's multiplication, the field's
// multiplication and squaring specialised to the prime, and the point
// formulas.
#[cfg(target_arch = "x86_64")]
pub use crate::nist::mont_x86::mul_p384_n as p384_fn_mul_adx;
#[cfg(target_arch = "x86_64")]
pub use crate::nist::p384_x86_point::{
    add_adx as p384_point_add_adx, add_affine_adx as p384_point_add_affine_adx,
    double_adx as p384_point_double_adx, double_in_place_adx as p384_point_double_in_place_adx,
    fmul_adx as p384_fp_mul_adx, fsqr_adx as p384_fp_sqr_adx,
};

/// P-384's field inversion by divsteps, on the integer below p as the field
/// gives it: what ECDH's shared secret and every public key pass through, on
/// a secret-derived `Z`. Words in and out rather than bytes, so the probe is
/// the inversion and not the generic Montgomery conversions around it, whose
/// word loop the compiler keeps rolled. On every 64-bit target: x86-64 runs
/// the divsteps in assembly (`safegcd_x86`), the others `safegcd::divstep`.
#[cfg(all(target_pointer_width = "64", not(ic_limb32)))]
#[inline(always)]
pub fn p384_fp_invert(a: &[u64; 6]) -> [u64; 6] {
    crate::nist::safegcd::invert_384::<crate::p384::FpModulus>(a)
}

/// P-384's scalar-ring inversion by divsteps, on ECDSA's secret nonce (and
/// verification's public `s`): the same batches as [`p384_fp_invert`], with
/// the order's limbs for the prime's. Words in and out, as that one.
#[cfg(all(target_pointer_width = "64", not(ic_limb32)))]
#[inline(always)]
pub fn p384_fn_invert(a: &[u64; 6]) -> [u64; 6] {
    crate::nist::safegcd::invert_384::<crate::p384::FnModulus>(a)
}

/// P-521's field multiplication, words in and out: the product and the
/// reduction specialised to its Mersenne prime, without the conversions
/// around them.
#[cfg(all(target_arch = "x86_64", not(ic_limb32)))]
#[inline(always)]
pub fn p521_fp_mul_words(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
    crate::nist::p521_field::mul(*a, *b)
}

/// The same for squaring.
#[cfg(all(target_arch = "x86_64", not(ic_limb32)))]
#[inline(always)]
pub fn p521_fp_square_words(a: &[u64; 9]) -> [u64; 9] {
    crate::nist::p521_field::square(*a)
}

/// P-521's 58-bit field, which its constant-time variable-base
/// multiplication runs on: the product and square on limbs, a doubling and
/// a mixed addition with its identity and zero-digit selects, and the whole
/// multiplication on `Fp`'s words. 64-bit targets.
#[cfg(all(target_pointer_width = "64", not(ic_limb32)))]
pub mod p521_58 {
    /// The product of two limb vectors.
    pub fn mul(a: &[u64; 9], b: &[u64; 9]) -> [u64; 9] {
        crate::nist::p521_58::probes::mul(a, b)
    }
    /// The square.
    pub fn square(a: &[u64; 9]) -> [u64; 9] {
        crate::nist::p521_58::probes::square(a)
    }
    /// A Jacobian doubling.
    pub fn double(p: &[[u64; 9]; 3]) -> [[u64; 9]; 3] {
        crate::nist::p521_58::probes::double(p)
    }
    /// One digit's mixed addition, or `p` kept where `keep` is all ones.
    pub fn add_affine(p: &[[u64; 9]; 3], q: &[[u64; 9]; 2], keep: u64) -> [[u64; 9]; 3] {
        crate::nist::p521_58::probes::add_affine(p, q, keep)
    }
    /// `k * p` for the scalar's 66 bytes, big-endian (taken as they come,
    /// not reduced), Jacobian `Fp` words in and out.
    pub fn mul_scalar(p: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
        crate::nist::p521_58::probes::mul_scalar(p, k)
    }
    /// Canonical 87-digit 6-bit signed recoding for P-521's 66-byte scalar.
    pub fn digits6(bytes: &[u8; 66], digits: &mut [i8; 87]) {
        crate::nist::p521_58::probes::digits6(bytes, digits);
    }
    /// The doubling, the mixed addition, the AVX2 affine table scan and the
    /// multiplication on MULX/ADX, each formula one block of assembly, and the
    /// field's product and square on their own.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    pub use crate::nist::p521_58::adx::probes as adx;
    /// Four-lane AVX-512 IFMA P-521 field multiplication, window selection and
    /// full variable-base scalar multiplication.
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    pub use crate::nist::p521_58::ifma::probes as ifma;
}

/// P-521's two inversions by divsteps: the field's, on ECDH's and every
/// public key's `Z`, and the scalar ring's, on ECDSA's secret nonce. Words
/// in and out, as [`p384_fp_invert`].
#[cfg(all(target_arch = "x86_64", not(ic_limb32)))]
#[inline(always)]
pub fn p521_fp_invert(a: &[u64; 9]) -> [u64; 9] {
    crate::nist::safegcd::invert_521::<crate::p521::FpModulus>(a)
}

/// See [`p521_fp_invert`].
#[cfg(all(target_arch = "x86_64", not(ic_limb32)))]
#[inline(always)]
pub fn p521_fn_invert(a: &[u64; 9]) -> [u64; 9] {
    crate::nist::safegcd::invert_521::<crate::p521::FnModulus>(a)
}

/// A P-384 public key prepared for ECDH, for [`p384_comb_select`].
pub struct P384Comb(crate::nist::gentable::Comb<crate::p384::P384>);

/// Prepare a P-384 public key, SEC1 uncompressed, as
/// `p384::PreparedPublicKey::new` does; `None` if it is not a curve point.
/// Public input, so not itself a probe.
pub fn p384_comb_new(public_key: &[u8; 97]) -> Option<P384Comb> {
    let q = crate::nist::point::AffinePoint::<crate::p384::P384>::from_sec1(public_key)?;
    Some(P384Comb(crate::nist::gentable::Comb::new(
        &crate::nist::point::Point::from_affine(&q),
    )))
}

/// An affine entry a select writes into, as the multiplications keep one:
/// the caller's memory, so that a probe reads the select's own frame and
/// nothing of a copy out of it.
pub struct AffineEntry<C: crate::nist::point::Curve>(crate::nist::point::AffinePoint<C>);

impl<C: crate::nist::point::Curve> AffineEntry<C> {
    /// `(0, 0)`.
    pub fn new() -> Self {
        Self(crate::nist::point::AffinePoint {
            x: C::Field::ZERO,
            y: C::Field::ZERO,
        })
    }
}

impl<C: crate::nist::point::Curve> Default for AffineEntry<C> {
    fn default() -> Self {
        Self::new()
    }
}

/// A Jacobian entry a select writes into; see [`AffineEntry`].
pub struct JacobianEntry<C: crate::nist::point::Curve>(crate::nist::point::Point<C>);

impl<C: crate::nist::point::Curve> JacobianEntry<C> {
    /// The point at infinity.
    pub fn new() -> Self {
        Self(crate::nist::point::Point::identity())
    }
}

impl<C: crate::nist::point::Curve> Default for JacobianEntry<C> {
    fn default() -> Self {
        Self::new()
    }
}

/// [`AffineEntry`] on P-384.
pub type P384AffineEntry = AffineEntry<crate::p384::P384>;
/// [`AffineEntry`] on P-256.
pub type P256AffineEntry = AffineEntry<crate::p256::P256>;
/// [`JacobianEntry`] on P-256.
pub type P256JacobianEntry = JacobianEntry<crate::p256::P256>;
/// [`JacobianEntry`] on P-384.
pub type P384JacobianEntry = JacobianEntry<crate::p384::P384>;

/// The read each digit of a prepared P-384 key's multiplication makes, the
/// digit secret: `digit * Q` from the prepared key's first window, affine,
/// every entry read under a mask and `y` negated in place for a negative
/// digit; `(0, 0)` for a zero digit. The windows differ only in their
/// entries. Written into `out`, as the multiplications do.
#[inline(always)]
pub fn p384_comb_select(comb: &P384Comb, digit: i8, out: &mut P384AffineEntry) {
    comb.0.first_window().select_into(digit, &mut out.0);
}

/// A P-256 point's window of multiples `1..=16`, Jacobian, as the
/// multiplication on MULX/ADX and the generic one build it, for
/// [`p256_window_select`] and [`p256_ladder_add`].
pub struct P256Window(crate::nist::gentable::Window<crate::p256::P256>);

/// The window of a P-256 public key, SEC1 uncompressed; `None` if it is not
/// a curve point. Public input, so not itself a probe.
pub fn p256_window_new(public_key: &[u8; 65]) -> Option<P256Window> {
    let q = crate::nist::point::AffinePoint::<crate::p256::P256>::from_sec1(public_key)?;
    Some(P256Window(crate::nist::gentable::Window::new(
        &crate::nist::point::Point::from_affine(&q),
    )))
}

/// The read each digit of a P-256 multiplication by a point makes, the
/// digit secret (`Window::select_into`): every Jacobian entry under a mask,
/// `y` negated in place for a negative digit, into `out`.
#[inline(always)]
pub fn p256_window_select(window: &P256Window, digit: i8, out: &mut P256JacobianEntry) {
    window.0.select_into(digit, &mut out.0);
}

/// A P-384 point's window of multiples `1..=16`, Jacobian, as the generic
/// multiplication builds it, for [`p384_window_select`].
pub struct P384Window(crate::nist::gentable::Window<crate::p384::P384>);

/// The window of a P-384 public key, SEC1 uncompressed; `None` if it is not
/// a curve point. Public input, so not itself a probe.
pub fn p384_window_new(public_key: &[u8; 97]) -> Option<P384Window> {
    let q = crate::nist::point::AffinePoint::<crate::p384::P384>::from_sec1(public_key)?;
    Some(P384Window(crate::nist::gentable::Window::new(
        &crate::nist::point::Point::from_affine(&q),
    )))
}

/// [`p256_window_select`] on P-384: eighteen words an entry.
#[inline(always)]
pub fn p384_window_select(window: &P384Window, digit: i8, out: &mut P384JacobianEntry) {
    window.0.select_into(digit, &mut out.0);
}

/// A window of the P-256 generator table's shape: thirty-two affine
/// multiples, for [`p256_table_select`] and [`p256_table_add`].
pub struct P256Table(crate::nist::gentable::AffineWindow<crate::p256::P256, 32>);

/// Such a window, of a P-256 public key, SEC1 uncompressed; `None` if it is
/// not a curve point. Public input, so not itself a probe.
pub fn p256_table_new(public_key: &[u8; 65]) -> Option<P256Table> {
    let q = crate::nist::point::AffinePoint::<crate::p256::P256>::from_sec1(public_key)?;
    Some(P256Table(crate::nist::gentable::AffineWindow::new(
        &crate::nist::point::Point::from_affine(&q),
    )))
}

/// The generator table's read in signing, the digit secret: thirty-two
/// affine entries under masks, `y` negated in place, into `out`. Without
/// `std` this is the SSE2 scan on x86-64; the AVX2 one is probed as
/// `p256_scan_avx2`.
#[inline(always)]
pub fn p256_table_select(table: &P256Table, digit: i8, out: &mut P256AffineEntry) {
    table.0.select_into(digit, &mut out.0);
}

/// The probes of one digit's addition in the multiplications on MULX/ADX,
/// which call the assembly and so are `unsafe`, as `ic-rsa`'s are.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod adx_steps {
    use super::{P256Table, P256Window, P384Comb};

    /// The generator table's window scan on AVX2, which `scan` takes on any CPU
    /// that has it: every one of thirty-two entries, under the digit's masks.
    /// The probes of the additions see `scan_sse2`, since detection reports no
    /// AVX2 without `std`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    #[target_feature(enable = "avx2")]
    pub unsafe fn p256_scan_avx2(out: &mut [u64; 8], entries: &[[u64; 8]; 32], masks: &[u64; 32]) {
        // SAFETY: as the caller guarantees, and 8 is a multiple of four.
        unsafe { crate::nist::p256_x86::scan_avx2(out, entries, masks) }
    }

    /// One digit's addition in P-384's multiplication on MULX/ADX, the digit
    /// secret: the entry's read from an affine window -- here a prepared key's
    /// first, the same kind of window as the one the multiplication builds --
    /// the mixed addition, and the identity cases selected by masks
    /// (`nist::p384_x86::ladder_add`). The buffer's first three slots are the
    /// accumulator.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX, and the accumulator's slots must hold
    /// a point.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn p384_ladder_add(
        comb: &P384Comb,
        digit: i8,
        buf: &mut [core::mem::MaybeUninit<u64>; crate::nist::p384_x86::LADDER],
    ) {
        let mut entry = super::P384AffineEntry::new();
        super::p384_comb_select(comb, digit, &mut entry);
        let e = &entry.0;
        // SAFETY: the caller's guarantees are `ladder_add`'s.
        unsafe { crate::nist::p384_x86::ladder_add(buf, &e.x.0, &e.y.0, digit) }
    }

    /// One digit's addition in P-256's multiplication on MULX/ADX, the digit
    /// secret: the entry's read from the Jacobian window, every entry under a
    /// mask and the `y` negated by a move for a negative digit, the addition,
    /// and the identity cases selected by masks (`nist::p256_x86::ladder_add`).
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX, and the accumulator's slots must hold
    /// a point.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn p256_ladder_add(
        window: &P256Window,
        digit: i8,
        buf: &mut [core::mem::MaybeUninit<u64>; crate::nist::p256_x86::LADDER],
    ) {
        let mut entry = super::P256JacobianEntry::new();
        super::p256_window_select(window, digit, &mut entry);
        // SAFETY: the caller's guarantees are `ladder_add`'s.
        unsafe { crate::nist::p256_x86::ladder_add(buf, &entry.0) }
    }

    /// One digit's addition in P-256's multiplication of the generator on
    /// MULX/ADX, the digit secret, as signing makes it: the entry's read from a
    /// window of the table, every entry under a mask, the mixed addition, and
    /// the identity cases selected by masks (`nist::p256_x86::table_add`).
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX, and the accumulator's slots must hold
    /// a point.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn p256_table_add(
        table: &P256Table,
        digit: i8,
        buf: &mut [core::mem::MaybeUninit<u64>; crate::nist::p256_x86::TABLE],
    ) {
        let mut entry = super::P256AffineEntry::new();
        super::p256_table_select(table, digit, &mut entry);
        let e = &entry.0;
        // SAFETY: the caller's guarantees are `table_add`'s.
        unsafe { crate::nist::p256_x86::table_add(buf, &e.x.0, &e.y.0, digit) }
    }

    /// The start of P-384's multiplication on MULX/ADX, the top digit
    /// secret: the entry's read from an affine window, as in
    /// [`p384_ladder_add`], and the accumulator set from it, or to the
    /// identity for a zero digit, by the `top_zero` mask
    /// (`nist::p384_x86::start`). The whole of `mul_scalar` is
    /// [`p384_mul_scalar`].
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub fn p384_mul_scalar_start(
        comb: &P384Comb,
        digit: i8,
        buf: &mut [core::mem::MaybeUninit<u64>; crate::nist::p384_x86::LADDER],
    ) {
        let mut entry = super::P384AffineEntry::new();
        super::p384_comb_select(comb, digit, &mut entry);
        let e = &entry.0;
        crate::nist::p384_x86::start(buf, &e.x.0, &e.y.0, digit);
    }

    /// The whole of P-384's multiplication on MULX/ADX, `k * p`, the scalar
    /// secret (`nist::p384_x86::mul_scalar_unchecked`): the scalar's bytes
    /// and their recoding into signed digits, the affine window of the
    /// public point, every digit's read of it, the doublings and additions
    /// on the one buffer, the complete addition of the last digit, the
    /// selection of the identity for a base at infinity, and the wipes of
    /// the scalar, the digits, the entry and the buffer. `k` is the scalar
    /// ring's element as it holds it, Montgomery-form words; `p` and the
    /// result are Jacobian `Fp` words. The check of the CPU that
    /// `mul_scalar` makes first is not here. `scripts/ct-audit` compiles
    /// this only with BMI2 and ADX on for the whole build, where that check
    /// and every one inside (the field's, the point formulas') are a
    /// constant `true`, so the probe is what an ADX CPU runs; without them
    /// a build without `std` would read the generic field instead.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn p384_mul_scalar(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
        // SAFETY: the caller's guarantee is `mul_scalar`'s.
        unsafe { crate::nist::p384_x86::probes::mul_scalar(p, k) }
    }

    /// The whole of P-256's multiplication on MULX/ADX, as
    /// [`p384_mul_scalar`] is P-384's (`nist::p256_x86::mul_scalar_unchecked`):
    /// the recoding, the public point's Jacobian window, every digit's read
    /// of it, the doublings in place and the additions on the one buffer,
    /// the complete addition of the last digit, and the wipes. Read, as
    /// that one is, only with BMI2 and ADX on for the whole build.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub unsafe fn p256_mul_scalar(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
        // SAFETY: the caller's guarantee is `mul_scalar`'s.
        unsafe { crate::nist::p256_x86::probes::mul_scalar(p, k) }
    }
}
#[cfg(target_arch = "x86_64")]
pub use adx_steps::{
    p256_ladder_add, p256_mul_scalar, p256_scan_avx2, p256_table_add, p384_ladder_add,
    p384_mul_scalar, p384_mul_scalar_start,
};

/// P-256's two inversions by divsteps, the same way: the field's, on ECDH's
/// and every public key's `Z`, and the scalar ring's, on ECDSA's secret
/// nonce. On every 64-bit target, as [`p384_fp_invert`]: elsewhere than
/// x86-64 the divsteps are `safegcd::hdstep`.
#[cfg(all(target_pointer_width = "64", not(ic_limb32)))]
#[inline(always)]
pub fn p256_fp_invert(a: &[u64; 4]) -> [u64; 4] {
    crate::nist::safegcd::invert::<crate::p256::FpModulus>(a)
}

/// See [`p256_fp_invert`].
#[cfg(all(target_pointer_width = "64", not(ic_limb32)))]
#[inline(always)]
pub fn p256_fn_invert(a: &[u64; 4]) -> [u64; 4] {
    crate::nist::safegcd::invert::<crate::p256::FnModulus>(a)
}

/// Ed448 / X448's field inversion by divsteps (`nist::safegcd::invert_448`),
/// on seven little-endian 64-bit words modulo `p = 2^448 - 2^224 - 1`: 21
/// written-out batches of 62 divsteps (1,302 steps). Words in and out, as
/// [`p384_fp_invert`]. On every 64-bit target: x86-64 runs the divsteps in
/// assembly (`safegcd_x86`), the others `safegcd::divstep`.
#[cfg(all(not(ic_approved_only), target_pointer_width = "64", not(ic_limb32)))]
#[inline(always)]
pub fn safegcd_invert_448(a: &[u64; 7]) -> [u64; 7] {
    struct Fp448Modulus;
    impl crate::nist::safegcd::Modulus<8> for Fp448Modulus {
        const INFO: crate::nist::safegcd::ModInfo<8> =
            crate::nist::safegcd::ModInfo::new(crate::ed448::P_WORDS);
    }
    crate::nist::safegcd::invert_448::<Fp448Modulus>(a)
}

/// P-256's and P-384's point formulas on AVX-512 IFMA, the secret digit's
/// read of a window of lane vectors, and the conversion back to the `Fp`
/// form; see `nist::ifma`. The kernels are straight-line by construction;
/// these hold the compiled code to it.
#[cfg(target_arch = "x86_64")]
pub use crate::nist::ifma::probes as nist_ifma;
