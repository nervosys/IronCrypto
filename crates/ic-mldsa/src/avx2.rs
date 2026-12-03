//! The NTT, its inverse and pointwise multiplication with AVX2, eight
//! coefficients to a register: the calls into the generated kernels of
//! [`crate::avx2_kernels`].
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
//! (`crate::scheme::mcdt_and_wipe`), not here.

use crate::avx2_kernels as k;
use crate::poly::N;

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
}
