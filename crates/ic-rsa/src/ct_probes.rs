//! Hooks for `scripts/ct-audit` and `ctgrind`, not API and not covered by
//! semver; behind the `ct-probes` feature.

use crate::uint::{select, MAX_LIMBS, WIDE_LIMBS};
use core::sync::atomic::Ordering;

/// The masked table read of the windowed exponentiation at 2048 bits: entry
/// `digit` of a 16-entry table of 32-word values, written to `out`. This is
/// the `select` the private-key path calls for every window.
pub fn select_2048(table: &[[u64; MAX_LIMBS]; 16], digit: u64, out: &mut [u64; MAX_LIMBS]) {
    select(table, 32, digit, out);
}

/// The same read from a 32-entry table, the five-bit window's: entry
/// `digit` of 32-word values. Without `std` this is the SSE2 scan; with it,
/// the AVX2 read where the CPU has AVX2, which `x86::select32_avx2_2048`
/// reads directly.
pub fn select32_2048(table: &[[u64; MAX_LIMBS]; 32], digit: u64, out: &mut [u64; MAX_LIMBS]) {
    select(table, 32, digit, out);
}

/// The masked table read at 8192 bits, the 128-word capacity's: entry
/// `digit` of a 16-entry table of 128-word values. That capacity has no
/// vector scan, so on every target this is the portable loop that reads and
/// masks every word of every entry.
pub fn select_8192(table: &[[u64; WIDE_LIMBS]; 16], digit: u64, out: &mut [u64; WIDE_LIMBS]) {
    select(table, WIDE_LIMBS, digit, out);
}

/// Runs `f` with the MULX/ADX Montgomery backend taken and IFMA declined,
/// whatever CPUID reports. Valgrind executes ADX but hides the bit from CPUID,
/// so this is how a harness reaches that path under it. Calling it on a CPU
/// without BMI2 and ADX makes the backend's instructions fault.
///
/// # Safety
///
/// The CPU must have BMI2 and ADX.
pub unsafe fn with_forced_adx<T>(f: impl FnOnce() -> T) -> T {
    crate::uint::FORCE_ADX.store(true, Ordering::Relaxed);
    let out = f();
    crate::uint::FORCE_ADX.store(false, Ordering::Relaxed);
    out
}

/// The portable CIOS Montgomery product at 2048 bits, `a * b / 2^2048 mod n`
/// into `out`: the copy [`crate::uint::Modulus`]'s multiplication takes at
/// 32 words, with the final masked subtraction.
pub fn cios_2048(a: &[u64; 32], b: &[u64; 32], n: &[u64; 32], n0inv: u64, out: &mut [u64; 32]) {
    let mut t = [0u64; 34];
    crate::uint::cios(&mut t, a, b, n, n0inv, out);
}

/// The portable CIOS Montgomery product at 8192 bits, the copy an RSA-8192
/// modulus takes where there is no MULX/ADX: 128 words, with the final
/// masked subtraction.
pub fn cios_8192(
    a: &[u64; WIDE_LIMBS],
    b: &[u64; WIDE_LIMBS],
    n: &[u64; WIDE_LIMBS],
    n0inv: u64,
    out: &mut [u64; WIDE_LIMBS],
) {
    let mut t = [0u64; WIDE_LIMBS + 2];
    crate::uint::cios(&mut t, a, b, n, n0inv, out);
}

/// The x86-64 Montgomery products, compiled to be read and never run here:
/// they need BMI2 and ADX, or AVX-512F, IFMA and BMI2.
#[cfg(all(target_arch = "x86_64", not(ic_limb32)))]
#[allow(unsafe_code)]
pub mod x86 {
    use crate::uint::{ifma, select_masks, x86, Modulus, Uint, MAX_LIMBS};

    /// The IFMA context at 2048 bits, opaque: the probe takes one by
    /// reference, so that nothing copies or zeroes its buffer around the
    /// product.
    pub struct IfmaCtx(ifma::Ctx<40>);

    /// The MULX/ADCX/ADOX product at 2048 bits, as the multiplication takes
    /// it on that backend: the product by one level of Karatsuba over the
    /// 16-word kernels, the reduction, and the masked subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_mul_2048(
        a: &[u64; 32],
        b: &[u64; 32],
        n: &[u64; 32],
        n0inv: u64,
        out: &mut [u64; 32],
    ) {
        // Not cleared: the kernels write every word of it before reading it,
        // as on the real path.
        let mut t = core::mem::MaybeUninit::<[u64; x86::KARA_T]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_mul_2048(&mut t, a, b, n, n0inv, out) };
    }

    /// The MULX/ADCX/ADOX product at 1536 bits, the width of an RSA-3072
    /// prime: the eight-word blocks, the reduction, and the masked
    /// subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_mul_1536(
        a: &[u64; 24],
        b: &[u64; 24],
        n: &[u64; 24],
        n0inv: u64,
        out: &mut [u64; 24],
    ) {
        // Not cleared, as above.
        let mut t = core::mem::MaybeUninit::<[u64; 50]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_mul_1536(&mut t, a, b, n, n0inv, out) };
    }

    /// The MULX/ADCX/ADOX square at 1536 bits: the eight-word blocks' cross
    /// products and diagonal, the reduction, and the masked subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_sqr_1536(a: &[u64; 24], n: &[u64; 24], n0inv: u64, out: &mut [u64; 24]) {
        // Not cleared, as above.
        let mut t = core::mem::MaybeUninit::<[u64; 50]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_sqr_1536(&mut t, a, n, n0inv, out) };
    }

    /// The AVX2 read of a 32-entry table at 1024 bits, the width of an
    /// RSA-2048 prime: the masks from the secret digit, then four
    /// accumulators over every entry.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn select32_avx2_1024(
        table: &[[u64; MAX_LIMBS]; 32],
        digit: u64,
        out: &mut [u64; MAX_LIMBS],
    ) {
        let mut masks = [0u64; 32];
        select_masks::<32>(digit, &mut masks);
        // SAFETY: as the caller guarantees; 32 entries at 16 words.
        unsafe { x86::select_avx2_unchecked(table, 16, &masks, out) };
        ic_core::Zeroize::zeroize(&mut masks);
    }

    /// The same at 1536 bits, an RSA-3072 prime: six accumulators.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn select32_avx2_1536(
        table: &[[u64; MAX_LIMBS]; 32],
        digit: u64,
        out: &mut [u64; MAX_LIMBS],
    ) {
        let mut masks = [0u64; 32];
        select_masks::<32>(digit, &mut masks);
        // SAFETY: as the caller guarantees; 32 entries at 24 words.
        unsafe { x86::select_avx2_unchecked(table, 24, &masks, out) };
        ic_core::Zeroize::zeroize(&mut masks);
    }

    /// The same at 2048 bits, an RSA-4096 prime: eight accumulators.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn select32_avx2_2048(
        table: &[[u64; MAX_LIMBS]; 32],
        digit: u64,
        out: &mut [u64; MAX_LIMBS],
    ) {
        let mut masks = [0u64; 32];
        select_masks::<32>(digit, &mut masks);
        // SAFETY: as the caller guarantees; 32 entries at 32 words.
        unsafe { x86::select_avx2_unchecked(table, 32, &masks, out) };
        ic_core::Zeroize::zeroize(&mut masks);
    }

    /// The MULX/ADCX/ADOX product at 1024 bits, the width of an RSA-2048
    /// prime: the straight-line kernel and the masked subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_mul_1024(
        a: &[u64; 16],
        b: &[u64; 16],
        n: &[u64; 16],
        n0inv: u64,
        out: &mut [u64; 16],
    ) {
        // Not cleared, as above.
        let mut t = core::mem::MaybeUninit::<[u64; 34]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_mul_1024(&mut t, a, b, n, n0inv, out) };
    }

    /// The MULX/ADCX/ADOX square at 1024 bits: the straight-line kernel and
    /// the masked subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_sqr_1024(a: &[u64; 16], n: &[u64; 16], n0inv: u64, out: &mut [u64; 16]) {
        // Not cleared, as above.
        let mut t = core::mem::MaybeUninit::<[u64; 34]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_sqr_1024(&mut t, a, n, n0inv, out) };
    }

    /// The MULX/ADCX/ADOX square at 2048 bits, as the squaring takes it on
    /// that backend: three 16-word squares combined by Karatsuba, the
    /// reduction, and the masked subtraction.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn adx_mont_sqr_2048(a: &[u64; 32], n: &[u64; 32], n0inv: u64, out: &mut [u64; 32]) {
        // Not cleared: the kernels write every word of it before reading it,
        // as on the real path.
        let mut t = core::mem::MaybeUninit::<[u64; x86::KARA_T]>::uninit();
        // SAFETY: as the caller guarantees.
        unsafe { x86::mont_sqr_2048(&mut t, a, n, n0inv, out) };
    }

    /// The absolute difference of the 2048-bit Karatsuba: `z = |x - y|` over
    /// 16 words, returning all ones if `x < y`, else zero.
    pub fn abs_diff_16(z: &mut [u64; 16], x: &[u64; 16], y: &[u64; 16]) -> u64 {
        // SAFETY: `x` and `y` are 16 words to read and `z` 16 to write, and a
        // `&mut` cannot overlap either shared borrow.
        unsafe { x86::abs_diff_16(z.as_mut_ptr(), x.as_ptr(), y.as_ptr()) }
    }

    /// The middle term of the 2048-bit Karatsuba product, added into
    /// `t[16..64]`: `L + H - p` when `m` is all ones, `L + H + p` when it is
    /// zero, where `L` and `H` are `t`'s halves. Any other `m` is taken as
    /// all ones. The result is that only where the middle term itself,
    /// `L + H - p` or `L + H + p`, is in `[0, 2^2049)`, as it is in
    /// `kmul_32`, where it is `a0 b1 + a1 b0` (the identity above `kmul_32` in
    /// `uint/x86.rs`); outside that range the kernel's top bit is not the
    /// middle term's.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn kara_mid(t: &mut [u64; 64], p: &mut [u64; 32], m: u64) {
        let m = 0u64.wrapping_sub((m != 0) as u64);
        // SAFETY: `t` is 64 words and `p` 32, both writable and, as two `&mut`,
        // not overlapping; `m` is zero or all ones; the caller guarantees
        // BMI2 and ADX.
        unsafe { x86::kara_mid(t.as_mut_ptr(), p.as_mut_ptr(), m) }
    }

    /// The middle term of the 2048-bit Karatsuba square, always subtracted:
    /// [`kara_mid`] with `m` all ones, under the same range for `L + H - p`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn kara_mid_sub(t: &mut [u64; 64], p: &mut [u64; 32]) {
        // SAFETY: as in `kara_mid`.
        unsafe { x86::kara_mid_sub(t.as_mut_ptr(), p.as_mut_ptr()) }
    }

    /// The final conditional subtraction of a 2048-bit product: `out = R - n`
    /// if `R >= n`, else `R`, where `R = top * 2^2048 + r`. Any `top` other
    /// than zero is taken as one.
    pub fn finish_2048(out: &mut [u64; 32], r: &[u64; 32], top: u64, n: &[u64; 32]) {
        let top = (top != 0) as u64;
        // SAFETY: `out` is 32 words to write and `r` and `n` 32 to read, and a
        // `&mut` cannot overlap either; `top` is zero or one; 32 is a non-zero
        // multiple of four; SSE2 is part of x86-64.
        unsafe { x86::finish(out.as_mut_ptr(), r.as_ptr(), top, n.as_ptr(), 32) }
    }

    /// One block of the 2048-bit Montgomery reduction: eight quotient words
    /// from the columns `z[0..8]`, each zeroing its column, stored in their
    /// place; then `z[8..32]` plus those words times `n[8..32]`; then the
    /// window added to `z[32..40]` with `carry` in. Returns the carry out.
    /// Any `carry` other than zero is taken as one. `n0inv` is
    /// `-n[0]^-1 mod 2^64` in the reduction; the kernel does not check it.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn redc_block_2048(z: &mut [u64; 40], n: &[u64; 32], n0inv: u64, carry: u64) -> u64 {
        let carry = (carry != 0) as u64;
        // SAFETY: with `g` 3, the block reads `n[0..32]` and reads and writes
        // `z[0..40]`, and a `&mut` cannot overlap a shared borrow; `carry` is
        // zero or one; the caller guarantees BMI2 and ADX.
        unsafe { x86::redc_block(z.as_mut_ptr(), n.as_ptr(), n0inv, 3, carry) }
    }

    /// The whole 2048-bit Montgomery reduction of the 64-word `t` in place:
    /// four blocks of eight quotient words, the result, below `2n` when
    /// `t < n * 2^2048`, in `t[32..=64]`. `n0inv` is `-n[0]^-1 mod 2^64`.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn redc_2048(t: &mut [u64; 65], n: &[u64; 32], n0inv: u64) {
        // SAFETY: `t` is 2 * 32 + 1 words to read and write and `n` 32 to
        // read, not overlapping; 32 is a non-zero multiple of eight; the
        // caller guarantees BMI2 and ADX.
        unsafe { x86::redc_8n(t.as_mut_ptr(), n.as_ptr(), n0inv, 32) }
    }

    /// The schoolbook product of two 16-word halves: `z = a * b`, 32 words,
    /// with no reduction. This is the product that the 2048-bit Karatsuba
    /// takes three of.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn mul_16(z: &mut [u64; 32], a: &[u64; 16], b: &[u64; 16]) {
        // SAFETY: `z` is 32 words to write and `a` and `b` 16 to read, and a
        // `&mut` cannot overlap either shared borrow; the caller guarantees
        // BMI2 and ADX.
        unsafe { x86::mul_16(z.as_mut_ptr(), a.as_ptr(), b.as_ptr()) }
    }

    /// The schoolbook square of a 16-word half: `z = a^2`, 32 words, with no
    /// reduction. The cross products are doubled, not computed twice.
    ///
    /// # Safety
    ///
    /// The CPU must support BMI2 and ADX.
    pub unsafe fn sqr_16(z: &mut [u64; 32], a: &[u64; 16]) {
        // SAFETY: `z` is 32 words to write and `a` 16 to read, and a `&mut`
        // cannot overlap a shared borrow; the caller guarantees BMI2 and ADX.
        unsafe { x86::sqr_16(z.as_mut_ptr(), a.as_ptr()) }
    }

    /// One almost-Montgomery product on AVX-512 IFMA at 2048 bits, 40 limbs
    /// of 52 bits: the kernel and the carry of its columns into limbs.
    ///
    /// Not inlined: the kernel, `ifma::amm5`, writes registers above `zmm15`
    /// that a build without AVX-512F cannot declare.
    #[inline(never)]
    pub fn ifma_amm_2048(ctx: &mut IfmaCtx, a: &[u64; 40], b: &[u64; 40], out: &mut [u64; 40]) {
        ctx.0.mul_inline(a, b, out);
    }

    /// The whole IFMA exponentiation for a 1024-bit modulus -- each of the
    /// two in an RSA-2048 signature -- from the modulus, base and secret
    /// exponent to the reduced result: into the domain, the table, the
    /// windows, and out. `m` must be 16 words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    pub unsafe fn ifma_pow_1024(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 24],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { ifma::pow_fixed::<24>(m, base, exp, exp_bits, out) }
    }

    /// Both CRT exponentiations of an RSA-2048 private operation together,
    /// on the dual kernel: two 1024-bit moduli, bases and secret exponents
    /// of `exp_bits` bits, to both reduced results. Each `m` must be 16
    /// words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ifma_pow2_1024(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 24],
        out1: &mut [u64; 24],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            ifma::pow2_fixed::<24>(
                [m0, m1],
                [base0, base1],
                [exp0, exp1],
                exp_bits,
                [out0, out1],
            )
        }
    }

    /// Both CRT exponentiations of an RSA-3072 private operation together,
    /// on the dual kernel at 1536 bits (`amm4x2`): two 1536-bit moduli, bases
    /// and secret exponents of `exp_bits` bits, to both reduced results. Each
    /// `m` must be 24 words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ifma_pow2_1536(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 32],
        out1: &mut [u64; 32],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            ifma::pow2_fixed::<32>(
                [m0, m1],
                [base0, base1],
                [exp0, exp1],
                exp_bits,
                [out0, out1],
            )
        }
    }

    /// Both CRT exponentiations of an RSA-4096 private operation together,
    /// on the dual kernel at 2048 bits (`amm5x2`): two 2048-bit moduli, bases
    /// and secret exponents of `exp_bits` bits, to both reduced results. Each
    /// `m` must be 32 words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn ifma_pow2_2048(
        m0: &Modulus,
        m1: &Modulus,
        base0: &Uint,
        base1: &Uint,
        exp0: &Uint,
        exp1: &Uint,
        exp_bits: usize,
        out0: &mut [u64; 40],
        out1: &mut [u64; 40],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            ifma::pow2_fixed::<40>(
                [m0, m1],
                [base0, base1],
                [exp0, exp1],
                exp_bits,
                [out0, out1],
            )
        }
    }

    /// The same at 1536 bits, a prime of RSA-3072, through the kernel only
    /// this width uses (`amm4`). `m` must be 24 words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    pub unsafe fn ifma_pow_1536(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 32],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { ifma::pow_fixed::<32>(m, base, exp, exp_bits, out) }
    }

    /// The same at 2048 bits, the modulus of RSA-2048 or a prime of RSA-4096.
    /// `m` must be 32 words wide.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F, IFMA and BMI2.
    pub unsafe fn ifma_pow_2048(
        m: &Modulus,
        base: &Uint,
        exp: &Uint,
        exp_bits: usize,
        out: &mut [u64; 40],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { ifma::pow_fixed::<40>(m, base, exp, exp_bits, out) }
    }
}
