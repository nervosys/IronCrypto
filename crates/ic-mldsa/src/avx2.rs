//! The NTT, its inverse and pointwise multiplication with AVX2, eight
//! coefficients to a register: the calls into the generated kernels of
//! [`crate::avx2_kernels`]. One routine, [`rej_uniform`], sees only public
//! data and is intrinsics instead, as ML-KEM's is.
//!
//! # Bit for bit, not merely equivalent
//!
//! Every function here computes exactly the integers its scalar counterpart
//! in [`crate::poly`] does, in every coefficient, not just the same values
//! modulo `q`, so the tests demand equality with the portable code on every
//! input rather than agreement after normalisation. How the kernels do it,
//! and how that is checked before they are written, is in
//! `scripts/gen_mldsa_avx2.py`.
//!
//! # The calls
//!
//! The forward transform's first three layers pair whole registers 128, 64
//! and 32 coefficients apart: `ntt_top` runs them on one group of eight
//! registers `i, i + 4, .., i + 28`, called once for each `i < 4`. The other
//! five pair coefficients inside a block of eight registers: `ntt_bottom`
//! runs them on one block, called once for each of the four with that
//! block's zeta table, so that no zeta is indexed at run time. The inverse is
//! the same in reverse, its scaling in `inv_ntt_top`; the products are one
//! call each, over the whole polynomial. Each kernel is one straight-line
//! `asm!` block, so the loops are here, over public counts, and a proof of a
//! kernel covers every call.
//!
//! # Safety
//!
//! The kernels need AVX2, which [`crate::poly`] establishes once through
//! `avx2()` before calling any of these. Every pointer handed to a kernel
//! points into the 256-coefficient arrays the references name, with as many
//! coefficients after it as the kernel's `# Safety` section asks for: a
//! group at `8 i` reaches `8 i + 232 <= 256`, a block at `64 b` reaches
//! `64 b + 64 <= 256`, and the products take the whole arrays.
//!
//! # Constant time
//!
//! No branch and no memory index here or in the kernels depends on a
//! coefficient: the loops run a fixed number of times and every address is a
//! pointer plus a constant. The kernels' instructions are integer-domain
//! AVX2 ones whose timing does not depend on their operands. The vector
//! registers they leave behind are cleared by the caller's
//! `ic_core::vregs::Wipe`, held for each whole key generation and signature
//! (`crate::scheme::mcdt_and_wipe`), not here. The exception is
//! [`rej_uniform`], which indexes a table by which candidates were accepted
//! and counts them, all a function of the public `rho`.

use crate::avx2_kernels as k;
use crate::avx2_round as r;
use crate::poly::N;
use crate::rounding::Flags;

/// The forward NTT, as [`crate::poly::Poly::ntt`].
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn ntt(c: &mut [i32; N]) {
    let p = c.as_mut_ptr();
    // SAFETY: AVX2, as the caller guarantees. `ntt_top` reads and writes 232
    // coefficients from its pointer, `8 i + 232 <= 256`; `ntt_bottom` 64,
    // `64 b + 64 <= 256`, and reads its table, a whole `ZetaTable`.
    unsafe {
        for i in 0..4 {
            k::ntt_top(p.add(8 * i));
        }
        for (b, z) in k::NTT_ZETAS.iter().enumerate() {
            k::ntt_bottom(p.add(64 * b), z.0.as_ptr());
        }
    }
}

/// The inverse NTT, as [`crate::poly::Poly::inv_ntt`], scaling included.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn inv_ntt(c: &mut [i32; N]) {
    let p = c.as_mut_ptr();
    // SAFETY: as in `ntt`, the same extents.
    unsafe {
        for (b, z) in k::INV_NTT_ZETAS.iter().enumerate() {
            k::inv_ntt_bottom(p.add(64 * b), z.0.as_ptr());
        }
        for i in 0..4 {
            k::inv_ntt_top(p.add(8 * i));
        }
    }
}

/// `out = a o b`, as [`crate::poly::Poly::pointwise`].
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn pointwise(out: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    // SAFETY: AVX2, as the caller guarantees; each pointer is a whole array of
    // 256 coefficients, and `out` is a distinct array from `a` and `b`, as
    // `&mut` guarantees.
    unsafe { k::pointwise(out.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
}

/// `acc += a o b`, as [`crate::poly::Poly::pointwise_acc`].
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn pointwise_acc(acc: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    // SAFETY: as in `pointwise`.
    unsafe { k::pointwise_acc(acc.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
}

/// Eight lanes of `bound - 1`, the vector the rounding kernels' bound
/// checks read at `k`.
#[repr(C, align(32))]
pub(crate) struct Bound(pub(crate) [i32; 8]);

/// `c = reduce32(c)`, as [`crate::poly::Poly::reduce`], for a sum of at
/// most seven products from `pointwise_acc`, the input bound the
/// generator's `reduce` takes.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn reduce(c: &mut [i32; N]) {
    // SAFETY: AVX2, as the caller guarantees; the whole array.
    unsafe { r::reduce(c.as_mut_ptr()) };
}

/// `w = caddq(reduce32(w))` and `w1 = HighBits(w)`, for `gamma2`
/// `(q - 1) / 32` (`wide`) or `(q - 1) / 88`, `w` an inverse transform's
/// output.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn w1(wide: bool, w: &mut [i32; N], w1: &mut [i32; N]) {
    // SAFETY: AVX2, as the caller guarantees; two distinct whole arrays, as
    // `&mut` guarantees.
    unsafe {
        if wide {
            r::w1_32(w1.as_mut_ptr(), w.as_mut_ptr())
        } else {
            r::w1_88(w1.as_mut_ptr(), w.as_mut_ptr())
        }
    };
}

/// `z = reduce32(z + cs1)`, and `f` marked if any `|z| > k`.
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn z(z: &mut [i32; N], cs1: &[i32; N], f: &mut Flags, k: &Bound) {
    // SAFETY: AVX2, as the caller guarantees; whole arrays and vectors,
    // `z` and `f` distinct from everything else, as `&mut` guarantees.
    unsafe { r::z(z.as_mut_ptr(), cs1.as_ptr(), f.0.as_mut_ptr(), k.0.as_ptr()) };
}

/// `w = w - cs2`, and `f` marked if any `|LowBits(w)| > k`, for `gamma2`
/// as in [`w1`].
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn r0(wide: bool, w: &mut [i32; N], cs2: &[i32; N], f: &mut Flags, k: &Bound) {
    // SAFETY: as in `z`.
    unsafe {
        if wide {
            r::r0_32(w.as_mut_ptr(), cs2.as_ptr(), f.0.as_mut_ptr(), k.0.as_ptr())
        } else {
            r::r0_88(w.as_mut_ptr(), cs2.as_ptr(), f.0.as_mut_ptr(), k.0.as_ptr())
        }
    };
}

/// `h = MakeHint(-ct0, w + ct0)`, `0` or `1` in each coefficient, and `f`
/// marked if any `|reduce32(ct0)| >= gamma2`, for `gamma2` as in [`w1`].
///
/// # Safety
///
/// The CPU must support AVX2.
pub(crate) unsafe fn hint(
    wide: bool,
    h: &mut [i32; N],
    ct0: &[i32; N],
    w: &[i32; N],
    f: &mut Flags,
) {
    // SAFETY: as in `z`.
    unsafe {
        if wide {
            r::hint_32(h.as_mut_ptr(), ct0.as_ptr(), w.as_ptr(), f.0.as_mut_ptr())
        } else {
            r::hint_88(h.as_mut_ptr(), ct0.as_ptr(), w.as_ptr(), f.0.as_mut_ptr())
        }
    };
}

/// For each acceptance mask `m` of [`rej_uniform`]'s eight candidates, the
/// accepted lanes in order, one byte each, then zeros: the lane indices that
/// move them to the front.
static COMPACTION: [u64; 256] = compaction_table();

const fn compaction_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut m = 0;
    while m < 256 {
        let (mut entry, mut kept, mut lane) = (0u64, 0, 0);
        while lane < 8 {
            if (m >> lane) & 1 == 1 {
                entry |= (lane as u64) << (8 * kept);
                kept += 1;
            }
            lane += 1;
        }
        table[m] = entry;
        m += 1;
    }
    table
}

/// Byte pattern that spreads 24 bytes, held as bytes 0..16 in the low half
/// and 8..24 in the high, into eight 32-bit lanes, candidate `k` in bytes
/// `3k..3k + 3` of the 24 with its top byte zero.
const SPREAD: [i8; 32] = [
    0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1, //
    4, 5, 6, -1, 7, 8, 9, -1, 10, 11, 12, -1, 13, 14, 15, -1,
];

/// The rejection step of `RejNTTPoly`, eight candidates at a time:
/// `crate::sample::rej_uniform_scalar`'s result, from the same bytes.
///
/// Each candidate is its three bytes with the top bit cleared
/// (`CoeffFromThreeBytes`); those below `q` are moved to the front of the
/// register by a permutation looked up from the comparison's mask, and
/// stored at the end of what has been accepted so far, which writes up to
/// seven rejected lanes past the returned count. The lookup is indexed by
/// which candidates were accepted, which depends only on the public seed
/// `rho`: this function never sees a secret, and is intrinsics rather than
/// a generated kernel for that reason, as ML-KEM's `rej_uniform` is.
/// Whatever is left over -- the last few coefficients, or a tail of the
/// block shorter than 24 bytes -- goes through the scalar function.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn rej_uniform(out: &mut [i32; N], mut filled: usize, block: &[u8]) -> usize {
    use core::arch::x86_64::*;
    let spread = _mm256_loadu_si256(SPREAD.as_ptr().cast());
    let low23 = _mm256_set1_epi32(0x007f_ffff);
    let q = _mm256_set1_epi32(crate::poly::Q);
    let mut pos = 0;
    // One eight-lane store must fit below `N`.
    while filled + 8 <= N && pos + 24 <= block.len() {
        // SAFETY: `pos + 24 <= block.len()`, so both sixteen-byte loads, at
        // `pos` and `pos + 8`, are in bounds; they are unaligned.
        let (lo, hi) = unsafe {
            (
                _mm_loadu_si128(block.as_ptr().add(pos).cast()),
                _mm_loadu_si128(block.as_ptr().add(pos + 8).cast()),
            )
        };
        let f = _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi);
        let f = _mm256_and_si256(_mm256_shuffle_epi8(f, spread), low23);
        let good = _mm256_cmpgt_epi32(q, f);
        let m = _mm256_movemask_ps(_mm256_castsi256_ps(good)) as usize;
        let lanes = _mm256_cvtepu8_epi32(_mm_cvtsi64_si128(COMPACTION[m & 0xff] as i64));
        // SAFETY: `filled + 8 <= N`, so the eight-lane store from `filled`
        // stays inside `out`; it is unaligned.
        unsafe {
            _mm256_storeu_si256(
                out.as_mut_ptr().add(filled).cast(),
                _mm256_permutevar8x32_epi32(f, lanes),
            )
        };
        filled += m.count_ones() as usize;
        pos += 24;
    }
    crate::sample::rej_uniform_scalar(out, filled, &block[pos..])
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::avx2_oracle as oracle;
    use crate::poly::{Poly, Q};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        /// A value in `[-b, b]`.
        fn within(&mut self, b: i32) -> i32 {
            (self.next() % (2 * b as u64 + 1)) as i32 - b
        }
    }

    /// Polynomials at the edges of the bound `b` and inside it: every
    /// coefficient `b`, every one `-b`, alternating, zero, the two edges and
    /// zero at random, and random values in `[-b, b]`; then, past every
    /// bound, values anywhere in `i32`.
    fn inputs(rng: &mut Rng, b: i32, random: usize, wide: usize) -> Vec<[i32; N]> {
        let mut out = vec![
            [b; N],
            [-b; N],
            core::array::from_fn(|i| if i % 2 == 0 { b } else { -b }),
            [0; N],
        ];
        out.push(core::array::from_fn(|_| {
            [b, -b, 0][(rng.next() % 3) as usize]
        }));
        for _ in 0..random {
            out.push(core::array::from_fn(|_| rng.within(b)));
        }
        for _ in 0..wide {
            out.push(core::array::from_fn(|_| rng.next() as i32));
        }
        out
    }

    /// The generated kernels against the intrinsics they replaced and the
    /// portable code, every coefficient equal: the transforms over inputs at
    /// and inside `q - 1` in magnitude (the forward transform's input, and
    /// the inverse's, the reduced products), the products over operands at
    /// and inside `9q - 1` with accumulators at and inside `8q` (the bounds
    /// `scripts/gen_mldsa_avx2.py` proves the kernels for), all of them at
    /// every coefficient being `q - 1`, its negative, and alternating. Then
    /// over values anywhere in `i32`, where the sums wrap, against the
    /// intrinsics, which wrap as the assembly does, and the portable
    /// products, which cannot overflow.
    #[test]
    fn the_assembly_matches_the_intrinsics_and_the_portable_code() {
        if !crate::poly::avx2() {
            return;
        }
        let mut rng = Rng(0x6d6c_6473_6176_7832);
        let mut checked = 0;
        for (n, c) in inputs(&mut rng, Q - 1, 200, 50).into_iter().enumerate() {
            let wide = n >= 205;
            let (mut asm, mut old, mut slow) = (c, c, Poly { c });
            // SAFETY: the CPU has AVX2, tested above.
            unsafe {
                ntt(&mut asm);
                oracle::ntt(&mut old);
            }
            assert_eq!(asm, old, "ntt, input {n}");
            if !wide {
                slow.ntt_portable();
                assert_eq!(asm, slow.c, "ntt, input {n}");
            }
            let (mut asm, mut old, mut slow) = (c, c, Poly { c });
            // SAFETY: as above.
            unsafe {
                inv_ntt(&mut asm);
                oracle::inv_ntt(&mut old);
            }
            assert_eq!(asm, old, "inv_ntt, input {n}");
            if !wide {
                slow.inv_ntt_portable();
                assert_eq!(asm, slow.c, "inv_ntt, input {n}");
            }
            checked += 1;
        }
        let a = inputs(&mut rng, 9 * Q - 1, 100, 25);
        let b = inputs(&mut rng, 9 * Q - 1, 100, 25);
        let acc = inputs(&mut rng, 8 * Q, 100, 25);
        for (n, ((x, y), z)) in a.iter().zip(b.iter().rev()).zip(acc.iter()).enumerate() {
            let wide = n >= 105;
            let (mut asm, mut old) = ([0; N], [0; N]);
            // SAFETY: as above.
            unsafe {
                pointwise(&mut asm, x, y);
                oracle::pointwise(&mut old, x, y);
            }
            assert_eq!(asm, old, "pointwise, input {n}");
            assert_eq!(
                asm,
                Poly { c: *x }.pointwise_portable(&Poly { c: *y }).c,
                "pointwise, input {n}"
            );
            let (mut asm, mut old, mut slow) = (*z, *z, Poly { c: *z });
            // SAFETY: as above.
            unsafe {
                pointwise_acc(&mut asm, x, y);
                oracle::pointwise_acc(&mut old, x, y);
            }
            assert_eq!(asm, old, "pointwise_acc, input {n}");
            if !wide {
                slow.pointwise_acc_portable(&Poly { c: *x }, &Poly { c: *y });
                assert_eq!(asm, slow.c, "pointwise_acc, input {n}");
            }
            checked += 1;
        }
        assert_eq!(checked, 255 + 130, "the comparison did not run");
    }

    /// The rounding kernels (`crate::avx2_round`) against the portable
    /// code in `crate::rounding` and `crate::poly`, every coefficient
    /// equal and every flag the same: over inputs at and inside the bounds
    /// `scripts/gen_mldsa_avx2.py` proves each kernel for, and for `w1`
    /// and the check on `w - c s2`, over every value of `[0, q)`, which
    /// covers each of `Decompose`'s buckets and its fold.
    #[test]
    fn the_rounding_kernels_match_the_portable_code() {
        use crate::rounding::{decompose, decompose_poly, make_hint_poly, GAMMA2_32, GAMMA2_88};
        if !crate::poly::avx2() {
            return;
        }
        // The bounds the generator states: an inverse transform's output,
        // `w` normalised, `y`, and a sum of seven products.
        const INV: i32 = 4_211_177;
        let mut rng = Rng(0x726f_756e_6469_6e67);
        let mut checked = 0;

        // reduce, on sums of products.
        for c in inputs(&mut rng, 8 * Q, 60, 0) {
            let (mut asm, mut slow) = (c, Poly { c });
            // SAFETY: the CPU has AVX2, tested above.
            unsafe { reduce(&mut asm) };
            slow.reduce();
            assert_eq!(asm, slow.c, "reduce");
            assert!(asm.iter().all(|x| x.abs() < Q), "reduce: past q");
            checked += 1;
        }

        for (gamma2, wide) in [(GAMMA2_32, true), (GAMMA2_88, false)] {
            // w1 over inverse-transform outputs.
            for c in inputs(&mut rng, INV, 60, 0) {
                let (mut asm, mut hi) = (c, [0; N]);
                // SAFETY: as above.
                unsafe { w1(wide, &mut asm, &mut hi) };
                let mut slow = Poly { c };
                slow.normalize();
                assert_eq!(asm, slow.c, "w1: normalised w");
                assert_eq!(hi, decompose_poly(&slow, gamma2).0.c, "w1: high bits");
                checked += 1;
            }
            // Every value in [0, q), through w1 and the low-bits check.
            let k = Bound([gamma2 - 196 - 1; 8]);
            let mut start = 0;
            while start < Q {
                let c: [i32; N] = core::array::from_fn(|i| (start + i as i32).min(Q - 1));
                let (mut asm, mut hi) = (c, [0; N]);
                // SAFETY: as above.
                unsafe { w1(wide, &mut asm, &mut hi) };
                assert_eq!(asm, c, "w1 moved a normalised value");
                for (h, x) in hi.iter().zip(c.iter()) {
                    assert_eq!(*h, decompose(*x, gamma2).0, "w1 at {x}");
                }
                let (mut d, mut f) = (c, Flags::CLEAR);
                // SAFETY: as above.
                unsafe { r0(wide, &mut d, &[0; N], &mut f, &k) };
                assert_eq!(d, c);
                let r0s = decompose_poly(&Poly { c }, gamma2).1;
                assert_eq!(f.failed(), r0s.exceeds(k.0[0] + 1), "r0 check from {start}");
                start += N as i32;
            }
            // The low-bits check on w - c s2, at its bounds.
            let ws = inputs(&mut rng, (Q - 1) / 2, 60, 0);
            let cs = inputs(&mut rng, INV, 60, 0);
            for (n, (w, cs2)) in ws.iter().zip(cs.iter().rev()).enumerate() {
                let w: [i32; N] = core::array::from_fn(|i| w[i] + (Q - 1) / 2);
                for bound in [gamma2 - 78, gamma2 - 196, 1, 1 << 19] {
                    let k = Bound([bound - 1; 8]);
                    let (mut asm, mut f) = (w, Flags::CLEAR);
                    // SAFETY: as above.
                    unsafe { r0(wide, &mut asm, cs2, &mut f, &k) };
                    let mut slow = Poly { c: w };
                    slow.sub_assign(&Poly { c: *cs2 });
                    assert_eq!(asm, slow.c, "r0: w - c s2, input {n}");
                    let want = decompose_poly(&slow, gamma2).1.exceeds(bound);
                    assert_eq!(f.failed(), want, "r0: flag, input {n}, bound {bound}");
                    checked += 1;
                }
            }
            // The hints, c t0 against w - c s2.
            let ct0s = inputs(&mut rng, INV, 60, 0);
            let wps = inputs(&mut rng, 8_391_385, 60, 0);
            for (n, (ct0, wp)) in ct0s.iter().zip(wps.iter().rev()).enumerate() {
                // Inside the bound `r0` proves for its output.
                let wp: [i32; N] = core::array::from_fn(|i| wp[i] + 4_200_208);
                let (mut h, mut f) = ([0; N], Flags::CLEAR);
                // SAFETY: as above.
                unsafe { hint(wide, &mut h, ct0, &wp, &mut f) };
                let negated = Poly {
                    c: core::array::from_fn(|i| -ct0[i]),
                };
                let mut target = Poly { c: wp };
                target.add_assign(&Poly { c: *ct0 });
                let (bits, weight) = make_hint_poly(&negated, &target, gamma2);
                for (x, b) in h.iter().zip(bits.iter()) {
                    assert_eq!(*x, *b as i32, "hint, input {n}");
                }
                assert_eq!(h.iter().sum::<i32>() as usize, weight);
                let mut probe = Poly { c: *ct0 };
                probe.reduce();
                assert_eq!(f.failed(), probe.exceeds(gamma2), "hint: flag, input {n}");
                checked += 1;
            }
        }

        // z = y + c s1 and its check.
        let ys = inputs(&mut rng, (1 << 19) - 1, 60, 0);
        let cs = inputs(&mut rng, INV, 60, 0);
        for (n, (y, cs1)) in ys.iter().zip(cs.iter().rev()).enumerate() {
            for bound in [(1 << 19) - 196, (1 << 17) - 78, 1, 1 << 19] {
                let k = Bound([bound - 1; 8]);
                let (mut asm, mut f) = (*y, Flags::CLEAR);
                // SAFETY: as above.
                unsafe { z(&mut asm, cs1, &mut f, &k) };
                let mut slow = Poly { c: *y };
                slow.add_assign(&Poly { c: *cs1 });
                slow.reduce();
                assert_eq!(asm, slow.c, "z, input {n}");
                assert_eq!(
                    f.failed(),
                    slow.exceeds(bound),
                    "z: flag, input {n}, bound {bound}"
                );
                checked += 1;
            }
        }
        // A flag already set stays set.
        let mut f = Flags::CLEAR;
        f.0[3] = -1;
        let mut y = [0; N];
        // SAFETY: as above.
        unsafe { z(&mut y, &[0; N], &mut f, &Bound([100; 8])) };
        assert!(f.failed(), "z cleared a flag");
        assert_eq!(
            checked,
            65 + 2 * (65 + 4 * 65 + 65) + 4 * 65,
            "the comparison did not run"
        );
    }

    /// The whole multiplication through the kernels against schoolbook
    /// multiplication: the check that the transform is the right one, not
    /// only the same as another.
    #[test]
    fn the_assembly_multiplies_correctly() {
        if !crate::poly::avx2() {
            return;
        }
        let mut rng = Rng(0x0204_0608_0a0c_0e10);
        for round in 0..4 {
            let a: [i32; N] = core::array::from_fn(|_| (rng.next() % Q as u64) as i32);
            let b: [i32; N] = core::array::from_fn(|_| (rng.next() % Q as u64) as i32);
            let mut want = [0i64; N];
            for i in 0..N {
                for j in 0..N {
                    let p = a[i] as i64 * b[j] as i64;
                    if i + j < N {
                        want[i + j] += p;
                    } else {
                        want[i + j - N] -= p;
                    }
                }
            }
            let (mut fa, mut fb, mut got) = (a, b, [0; N]);
            // SAFETY: the CPU has AVX2, tested above.
            unsafe {
                ntt(&mut fa);
                ntt(&mut fb);
                pointwise(&mut got, &fa, &fb);
                inv_ntt(&mut got);
            }
            for (g, w) in got.iter().zip(want.iter()) {
                assert_eq!(
                    (*g as i64).rem_euclid(Q as i64),
                    w.rem_euclid(Q as i64),
                    "round {round}"
                );
            }
        }
    }

    /// The eight-way rejection step against the scalar one: the same count,
    /// and the same coefficients below it, over random blocks; blocks of
    /// candidates at and around `q` and with the discarded top bit set;
    /// every starting count from `N - 12` to `N` and a sample of lower ones;
    /// and lengths that leave a tail shorter than 24 bytes, or no full group.
    #[test]
    fn rej_uniform_matches_the_scalar_step() {
        if !crate::poly::avx2() {
            return;
        }
        let mut rng = Rng(0x7265_6a5f_756e_6966);
        // Little-endian three-byte candidates: q - 1, q, q + 1, 2^23 - 1,
        // zero, and q - 1 with the discarded bit set.
        let edges: [[u8; 3]; 6] = [
            [0x00, 0xe0, 0x7f],
            [0x01, 0xe0, 0x7f],
            [0x02, 0xe0, 0x7f],
            [0xff, 0xff, 0x7f],
            [0x00, 0x00, 0x00],
            [0x00, 0xe0, 0xff],
        ];
        let mut checked = 0;
        for round in 0..3000 {
            let len = match round % 5 {
                0 => 3 * (rng.next() % 64) as usize,
                _ => 168,
            };
            let block: Vec<u8> = match round % 3 {
                0 => (0..len).map(|_| rng.next() as u8).collect(),
                1 => (0..len / 3)
                    .flat_map(|_| edges[(rng.next() % 6) as usize])
                    .collect(),
                _ => (0..len)
                    .map(|i| {
                        if i % 3 == 2 {
                            0x7f | (rng.next() as u8 & 0x80)
                        } else {
                            rng.next() as u8
                        }
                    })
                    .collect(),
            };
            let start = if round % 2 == 0 {
                N - (rng.next() % 13) as usize
            } else {
                (rng.next() % N as u64) as usize
            };
            let seed: [i32; N] = core::array::from_fn(|_| rng.next() as i32);
            let (mut want, mut got) = (seed, seed);
            let n_want = crate::sample::rej_uniform_scalar(&mut want, start, &block);
            // SAFETY: the CPU has AVX2, tested above.
            let n_got = unsafe { rej_uniform(&mut got, start, &block) };
            assert_eq!(n_got, n_want, "round {round}");
            assert_eq!(got[..n_got], want[..n_want], "round {round}");
            assert_eq!(
                got[..start],
                seed[..start],
                "round {round}: below the start"
            );
            checked += n_got - start;
        }
        assert!(checked > 20_000, "{checked}");
    }
}
