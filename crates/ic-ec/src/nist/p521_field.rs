//! P-521's coordinate field, specialised to its Mersenne prime.
//!
//! The values stay what the generic field holds: Montgomery form with
//! `R = 2^576`, below `p = 2^521 - 1`. What changes is the reduction. For a
//! Mersenne prime `2^521 = 1`, so `R^-1 = 2^-55 = 2^466`, and Montgomery's
//! `t * R^-1` for a product `t < 2^1042` is a rearrangement of `t`'s bits,
//! not a second multiplication. Write `t = A * 2^55 + c` with `c < 2^55`:
//!
//! ```text
//! t * 2^-55 = A + c * 2^466                         (mod p)
//!           = (A mod 2^521) + (A >> 521) + c * 2^466 (mod p)
//! ```
//!
//! `A mod 2^521` is bits 55 to 575 of `t`, the low nine words shifted down
//! by 55. `A >> 521` is bits 576 and up, which are exactly words 9 to 16, and
//! below `2^466`; `c * 2^466` fills bits 466 to 520, which that leaves free.
//! So the second addend is words 9 to 16 with `c` written above them, one
//! 521-bit value, and the reduction is one nine-word addition, a fold of the
//! one bit that can carry out of 521, and a test for the one non-canonical
//! value, `p` itself.
//!
//! The generic multiplication computes the same product and spends another
//! 81 word multiplications on Montgomery's quotient digits; squaring here
//! computes each cross product once as well, 45 word products where the
//! generic squaring is a multiplication. The tests compare both against the
//! generic word loop.
//!
//! Every function is straight-line: loops over the nine words with public
//! bounds, and the one data-dependent decision, whether the sum is `p`,
//! taken by a mask behind a barrier.

/// The prime, `2^521 - 1`, little-endian, for the tests.
#[cfg(test)]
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

/// `t + a * b + c` as a word and a carry; never overflows, since
/// `(2^64 - 1) + (2^64 - 1)^2 + (2^64 - 1) = 2^128 - 1`.
#[inline(always)]
fn mac(t: u64, a: u64, b: u64, c: u64) -> (u64, u64) {
    let s = (t as u128) + (a as u128).wrapping_mul(b as u128) + (c as u128);
    (s as u64, (s >> 64) as u64)
}

/// `a + b + c` for a carry `c` of at most one, as a word and a carry.
#[inline(always)]
fn adc(a: u64, b: u64, c: u64) -> (u64, u64) {
    let s = (a as u128) + (b as u128) + (c as u128);
    (s as u64, (s >> 64) as u64)
}

/// The eighteen-word product `a * b`, schoolbook by rows.
#[inline(always)]
fn mul_wide(a: &[u64; 9], b: &[u64; 9]) -> [u64; 18] {
    let mut t = [0u64; 18];
    for i in 0..9 {
        let mut carry = 0;
        for j in 0..9 {
            let (lo, hi) = mac(t[i + j], a[i], b[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 9] = carry;
    }
    t
}

/// The eighteen-word square `a^2`: each cross product once, doubled, then
/// the squares of the words on the diagonal.
#[inline(always)]
fn square_wide(a: &[u64; 9]) -> [u64; 18] {
    let mut t = [0u64; 18];
    // Row i adds a[i] * a[j] for j > i at word i + j and its carry at word
    // i + 9, which no earlier row has reached: row i - 1 ended at i + 8.
    for i in 0..8 {
        let mut carry = 0;
        for j in i + 1..9 {
            let (lo, hi) = mac(t[i + j], a[i], a[j], carry);
            t[i + j] = lo;
            carry = hi;
        }
        t[i + 9] = carry;
    }
    // Double: the cross products are below 2^1041, so nothing leaves the top.
    let mut k = 17;
    while k > 0 {
        t[k] = (t[k] << 1) | (t[k - 1] >> 63);
        k -= 1;
    }
    t[0] <<= 1;
    // The diagonal.
    let mut carry = 0;
    for i in 0..9 {
        let sq = (a[i] as u128).wrapping_mul(a[i] as u128);
        let (lo, c) = adc(t[2 * i], sq as u64, carry);
        t[2 * i] = lo;
        let (hi, c) = adc(t[2 * i + 1], (sq >> 64) as u64, c);
        t[2 * i + 1] = hi;
        carry = c;
    }
    t
}

/// `t * 2^-576 mod p`, canonical, for `t < 2^1042`: the product of two
/// values below `2^521`. See the module for the derivation.
#[inline(always)]
fn reduce(t: &[u64; 18]) -> [u64; 9] {
    // Below 2^1042: word 16 holds at most 18 bits and word 17 none.
    debug_assert!(t[17] == 0 && t[16] >> 18 == 0);
    // c, the low 55 bits.
    let c = t[0] & ((1u64 << 55) - 1);
    // A mod 2^521: bits 55 to 575.
    let mut lo = [0u64; 9];
    for i in 0..8 {
        lo[i] = (t[i] >> 55) | (t[i + 1] << 9);
    }
    lo[8] = t[8] >> 55;
    // A >> 521, bits 576 to 1041, with c above it at bit 466 = 7 * 64 + 18.
    let mut hi = [0u64; 9];
    hi[..7].copy_from_slice(&t[9..16]);
    hi[7] = t[16] | (c << 18);
    hi[8] = c >> 46;
    // Both below 2^521, so the sum is below 2^522 and fits nine words.
    let mut s = [0u64; 9];
    let mut carry = 0;
    for i in 0..9 {
        let (v, cy) = adc(lo[i], hi[i], carry);
        s[i] = v;
        carry = cy;
    }
    // Fold bit 521 back in at bit 0. The sum was at most 2^522 - 2, so the
    // result is at most 2^521 - 1 = p, and nothing carries out.
    let top = s[8] >> 9;
    s[8] &= 0x1ff;
    let mut carry = top;
    for limb in s.iter_mut() {
        let (v, cy) = adc(*limb, 0, carry);
        *limb = v;
        carry = cy;
    }
    // The one non-canonical value is p, all 521 bits set: zero it. The AND
    // of every word, the top one padded with ones, is all ones exactly then.
    let mut all = s[8] | !0x1ff;
    for limb in s.iter().take(8) {
        all &= *limb;
    }
    let z = !all;
    // All ones when z is zero, by the sign of z | -z; behind the barrier so
    // that the compiler sees a mask and not a condition.
    let is_p = core::hint::black_box(((z | z.wrapping_neg()) >> 63).wrapping_sub(1));
    for limb in s.iter_mut() {
        *limb &= !is_p;
    }
    s
}

/// `a * b * 2^-576 mod p` for `a, b < 2^521`, canonical: the generic
/// Montgomery multiplication's result, for P-521's prime.
#[inline]
pub(crate) fn mul(a: [u64; 9], b: [u64; 9]) -> [u64; 9] {
    reduce(&mul_wide(&a, &b))
}

/// `a^2 * 2^-576 mod p` for `a < 2^521`, canonical.
#[inline]
pub(crate) fn square(a: [u64; 9]) -> [u64; 9] {
    reduce(&square_wide(&a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::arith::wide;

    /// The generic Montgomery multiplication modulo p, canonical.
    fn generic(a: [u64; 9], b: [u64; 9]) -> [u64; 9] {
        let neg_inv = crate::nist::arith::compute_neg_inv(P[0]);
        let (reduced, lo, need) = wide::mont_mul(a, b, P, neg_inv);
        crate::nist::arith::select(need.wrapping_neg(), reduced, lo)
    }

    /// Values below p: the edges, and words from SplitMix64 with the top
    /// one cut to nine bits.
    fn operands() -> std::vec::Vec<[u64; 9]> {
        let mut state = 0x5eed_u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let mut pm1 = P;
        pm1[0] -= 1;
        let mut out = std::vec![[0u64; 9], [1, 0, 0, 0, 0, 0, 0, 0, 0], pm1];
        // 2^520, 2^521 - 2^k for a few k, the low 55 bits set alone, and a
        // value with only the words above 2^466.
        let mut v = [0u64; 9];
        v[8] = 0x100;
        out.push(v);
        for k in [1usize, 54, 55, 56, 63, 64, 466, 500] {
            let mut v = pm1;
            v[k / 64] &= !(1u64 << (k % 64));
            out.push(v);
        }
        out.push([(1 << 55) - 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.push([0, 0, 0, 0, 0, 0, 0, u64::MAX << 18, 0x1ff]);
        for _ in 0..200 {
            let mut x = [0u64; 9];
            for limb in x.iter_mut() {
                *limb = next();
            }
            x[8] &= 0x1ff;
            // All ones would be p, not below it.
            if x == P {
                continue;
            }
            out.push(x);
        }
        out
    }

    #[test]
    fn multiplication_matches_the_generic_montgomery_product() {
        let ops = operands();
        let mut checked = 0;
        for a in &ops {
            for b in ops.iter().take(40) {
                assert_eq!(mul(*a, *b), generic(*a, *b), "{a:x?} * {b:x?}");
                assert_eq!(mul(*b, *a), generic(*a, *b));
                checked += 1;
            }
        }
        assert!(checked > 8000, "{checked}");
    }

    #[test]
    fn squaring_matches_the_generic_montgomery_product() {
        for a in operands() {
            assert_eq!(square(a), generic(a, a), "{a:x?}");
        }
    }

    /// A zero factor gives the zero words.
    #[test]
    fn a_zero_product_is_the_zero_words() {
        for a in operands() {
            assert_eq!(mul(a, [0; 9]), [0; 9]);
        }
        assert_eq!(square([0; 9]), [0; 9]);
    }

    /// The fold and the canonical step, driven directly: inputs whose two
    /// addends sum to exactly p, to p + 2^466, to p - 1 and to 2p.
    #[test]
    fn reduction_lands_canonically_at_the_modulus() {
        // t with bits 55..575 all set and nothing else: lo = p, hi = 0.
        let mut t = [0u64; 18];
        t[0] = u64::MAX << 55;
        t[1..9].fill(u64::MAX);
        assert_eq!(reduce(&t), [0; 9], "p is zero");
        // c = 1, written at bit 466: p + 2^466, which folds to 2^466.
        t[0] |= 1;
        let mut want = [0u64; 9];
        want[7] = 1 << 18;
        assert_eq!(reduce(&t), want, "p + 2^466");
        // p - 1: bits 56..575 set and bit 55 clear.
        t[0] = u64::MAX << 56;
        let mut pm1 = P;
        pm1[0] -= 1;
        assert_eq!(reduce(&t), pm1, "p - 1");
        // The largest sum, lo = hi = p: 2^522 - 2 folds to p, which must
        // come out as zero.
        let mut t = [0u64; 18];
        t[0] = u64::MAX;
        t[1..9].fill(u64::MAX);
        t[9..16].fill(u64::MAX);
        t[16] = (1 << 18) - 1;
        assert_eq!(reduce(&t), [0; 9], "2p is zero");
    }
}
