//! Montgomery multiplication on AVX-512 IFMA, in radix `2^52`.
//!
//! # Why this exists
//!
//! On x86-64 the scalar multiply-accumulate is bounded by the integer ports:
//! [`super::x86`] runs at about 1.4 cycles a word-product on Zen 5, however the
//! carry chains are arranged, which leaves RSA-2048 signing at parity with the
//! fastest assembly around and no further. `VPMADD52LUQ` and `VPMADD52HUQ`
//! multiply eight pairs of 52-bit lanes and add the low or high 52 bits of each
//! product into 64-bit accumulators, two instructions a cycle. Twelve spare
//! bits in each lane mean a column can absorb hundreds of products before
//! anything has to carry, so the vector work has no carry chain at all.
//!
//! # The algorithm
//!
//! Almost-Montgomery multiplication, word-serial over `b`, with `W` limbs of 52
//! bits and `R' = 2^(52W)`, where `52W` exceeds the modulus width by 16 bits or
//! more:
//!
//! ```text
//! for i in 0..W:
//!     acc += a * b[i]                       (low halves at lane j, high at j+1)
//!     u    = acc[0] * k0 mod 2^52           (k0 = -m^-1 mod 2^52)
//!     acc += m * u                          (acc[0] becomes 0 mod 2^52)
//!     acc  = acc / 2^52                     (drop lane 0, carry into lane 1)
//! ```
//!
//! Lanes are never normalised inside the loop: every lane stays below `2^61`.
//! The accumulator is split across register sets -- low and high halves, and
//! for the 1024-bit kernel also `a * b[i]` and `m * u` -- because each set is a
//! dependency chain of its multiply-adds plus a lane shift, and a multiply-add
//! takes four cycles and the shift five.
//!
//! The serial dependency is `u`, which needs lane 0 exactly, carries and all.
//! Reading it back from the vector unit each row would put a broadcast, two
//! multiply-adds, a shift and an extraction on that path. Instead the scalar
//! registers track the next two columns: column `i + 1` is what the vector
//! held for it before row `i`, plus the four products of row `i` that land
//! there, plus the carry out of column `i`, which is `(x0 + 2^52 - 1) >> 52`
//! because `x0 + (m0 u mod 2^52)` is a multiple of `2^52`; column `i + 2`
//! likewise, without the carry. Only the vector's part of column `i + 2` is
//! read back, a row and a half before it is needed. The products use `a[j]`
//! and `m[j]` shifted left by twelve, so one `MULX` gives the high 52 bits in
//! its high word and the low 52 bits, shifted, in its low word. About eleven
//! cycles a row remain on the critical path.
//!
//! At 1536 and 2048 bits the kernels hold `a` and the modulus in `zmm16`
//! and up for the whole product ([`amm4`], [`amm5`]): on Zen 5 a 512-bit
//! multiply-add issues at one a cycle with a memory operand and two from
//! registers, and at those widths that, not the chain through `u`, was the
//! limit. At 1024 bits the chain is the limit, and the two halves of an
//! RSA-2048 private operation run together ([`pow2_fixed`], [`amm3x2`]), two
//! independent chains in one loop (docs/CONSTANT_TIME.md, "The dual IFMA
//! exponentiation"). So do RSA-3072's and RSA-4096's ([`amm4x2`],
//! [`amm5x2`]), with one accumulator set a half rather than two, which is
//! what lets both halves' operands stay in registers (docs/CONSTANT_TIME.md,
//! "The dual IFMA exponentiation at 1536 and 2048 bits").
//!
//! Inputs below `2^(B+1)`, for a `B`-bit modulus, give an output below
//! `2^(B+1)`, because `R'` is at least `2^(B+16)`; so outputs chain into
//! inputs without the conditional subtraction the 64-bit form needs, and
//! nothing here compares or branches on a value. The exponentiation converts
//! out at the end with one more multiplication by one, which lands at or below
//! `m`, and one masked subtraction.
//!
//! # Constant time
//!
//! The width is matched once, in [`pow`] and [`pow_public`], and each arm is
//! a copy of the whole exponentiation compiled for that width
//! ([`pow_fixed`]), so inside it every bound, offset and kernel choice is a
//! constant. What branches there are the loops: the kernel's rows, the table,
//! the windows, the conversions. `scripts/check-ct.py` reads the compiled
//! exponentiation at 1024 and 2048 bits (`ct_rsa_ifma_pow_1024`,
//! `ct_rsa_ifma_pow_2048`) and accepts no branch but a loop's own counter.
//! That took more than the arithmetic: no value is copied or zeroed by a call,
//! and nothing the compiler would hold in a register across the kernel, which
//! takes twelve, is left for it to hold, so that the loop counters keep
//! theirs rather than going to the stack. The comments where that was done
//! say why.
//!
//! Every address is a base pointer plus a constant, the row pointer into `b`,
//! which advances one word per row whatever the values, or a public loop
//! index. IFMA, `MULX`, `IMUL` and the lane moves have data-independent
//! latency.
//!
//! # Safety
//!
//! [`Ctx::product`] is the only way into the assembly. It takes fixed-size
//! arrays, of a width with a kernel or the code does not compile, and a
//! context that [`Ctx::init`], which is `unsafe`, prepared on a CPU with the
//! instructions. The comment on the assembly says which words each address
//! reaches.

use core::arch::asm;
use core::mem::MaybeUninit;

use super::{finish, Modulus, Uint, MAX_LIMBS};
use ic_core::Zeroize;

/// The low 52 bits.
const MASK: u64 = (1 << 52) - 1;

/// The widest vector this module handles, in words: five registers of eight.
const MAX_WORDS: usize = 40;

/// Where the kernel writes its output columns in the context buffer: past the
/// widest modulus and the four words after it, `k0` and `a[0..3]`, each
/// shifted left by twelve.
const LANES: usize = MAX_WORDS + 4;

/// Where the context buffer holds `MASK`, past the output columns, for the
/// kernel to add from memory: one fewer register for it to hold, which leaves
/// the exponentiation's loop counters room to stay in registers.
const MASK_AT: usize = LANES + MAX_WORDS;

/// Words in the context buffer.
const CTX_WORDS: usize = MASK_AT + 1;

/// Whether this CPU has AVX-512F, IFMA and BMI2, asked once.
pub(crate) fn available() -> bool {
    if super::adx_forced() {
        return false;
    }
    #[cfg(feature = "std")]
    {
        use core::sync::atomic::{AtomicU8, Ordering};
        // 0 not yet asked, 1 yes, 2 no.
        static CACHED: AtomicU8 = AtomicU8::new(0);
        match CACHED.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                // `--cfg ic_no_avx512` reports this false, for measuring the AVX2 paths.
                let have = !cfg!(ic_no_avx512)
                    && std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512ifma")
                    && std::is_x86_feature_detected!("bmi2");
                CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
                have
            }
        }
    }
    // Without `std` there is no detection; this module is compiled only for
    // `scripts/ct-audit` to read, and nothing selects it.
    #[cfg(not(feature = "std"))]
    false
}

/// 52-bit limbs `W` for a vector of `n = 8K` words, where there is a kernel
/// for it: 1024, 1536 and 2048-bit moduli, `L = n - 8` 64-bit words each --
/// the primes of RSA-2048, -3072 and -4096, and the modulus of RSA-2048. Each
/// has at least 16 bits of headroom in `52W`. Any other `n` is a compile-time
/// error where it is used.
const fn words_for(n: usize) -> usize {
    match n {
        24 => 20,
        32 => 30,
        40 => 40,
        _ => panic!("no IFMA kernel for this width"),
    }
}

/// Whether [`pow`] and [`pow_public`] will take a modulus of `limbs` words on
/// this CPU.
pub(crate) fn handles(limbs: usize) -> bool {
    matches!(limbs, 16 | 24 | 32) && available()
}

/// `base^exp mod m` over the low `exp_bits` bits of `exp`, as
/// [`Modulus::pow`] defines it, written into `out`; `false`, with `out`
/// untouched, where [`handles`] says no. Into the caller's, because the
/// result may be secret: built in a local and returned, it was left in this
/// frame and in the caller's.
///
/// The width is matched here, once, and each arm is a copy of the whole
/// exponentiation compiled for that width: every loop bound, offset and
/// kernel inside it is a constant.
///
/// Runs under Intel's MCDT mitigation (`ic_core::mcdt`): the products'
/// `vpmadd52luq` and `vpmadd52huq` are on its list. Here, around the
/// exponentiation, and not in its kernel, which IronProof has proved;
/// `pow_fixed` clears the vector registers at its end.
pub(crate) fn pow_into(
    m: &Modulus,
    base: &Uint,
    exp: &Uint,
    exp_bits: usize,
    out: &mut Uint,
) -> bool {
    if !handles(m.limbs) {
        return false;
    }
    let _mcdt = ic_core::mcdt::Guard::enter();
    *out = Uint::ZERO;
    // SAFETY: `handles` asked the CPU for AVX-512F, IFMA and BMI2, and
    // matched the width each arm is compiled for.
    unsafe {
        match m.limbs {
            16 => pow_fixed::<24>(m, base, exp, exp_bits, prefix(out)),
            24 => pow_fixed::<32>(m, base, exp, exp_bits, prefix(out)),
            _ => pow_fixed::<40>(m, base, exp, exp_bits, prefix(out)),
        }
    }
    true
}

/// `base^e mod m` for a non-zero public `e`, as [`Modulus::pow_public`]
/// defines it; `None` where [`handles`] says no.
///
/// Under the MCDT mitigation too, and clearing the vector registers at the
/// end, as `pow_fixed` does: the exponent is public, but the base may not be
/// (RSA encryption raises the padded message).
pub(crate) fn pow_public(m: &Modulus, base: &Uint, e: u64) -> Option<Uint> {
    if !handles(m.limbs) {
        return None;
    }
    // Declared first, so dropped last.
    let _wipe = ic_core::vregs::Wipe::new();
    let _mcdt = ic_core::mcdt::Guard::enter();
    let mut out = Uint::ZERO;
    // SAFETY: as in `pow`.
    unsafe {
        match m.limbs {
            16 => pow_public_fixed::<24>(m, base, e, prefix(&mut out)),
            24 => pow_public_fixed::<32>(m, base, e, prefix(&mut out)),
            _ => pow_public_fixed::<40>(m, base, e, prefix(&mut out)),
        }
    }
    Some(out)
}

/// The first `N` words of `x`.
fn prefix<const N: usize>(x: &mut Uint) -> &mut [u64; N] {
    const { assert!(N <= MAX_LIMBS) };
    match x.0.first_chunk_mut::<N>() {
        Some(p) => p,
        None => unreachable!(),
    }
}

/// Everything one exponentiation holds besides the context, in one place so
/// that it is zeroed once on the way in and wiped once on the way out. In
/// this order, so that `exp` is not at its start.
#[repr(C)]
struct Work<const N: usize> {
    /// `base^0 .. base^15` in the domain.
    table: [[u64; N]; 16],
    acc: [u64; N],
    sel: [u64; N],
    /// One, as a value: the multiplier that converts out of the domain.
    unit: [u64; N],
    /// `R^2` in radix `2^52`, then the result in 64-bit words.
    wide: [u64; N],
    /// `R'^2` in radix `2^52`.
    spare: [u64; N],
    /// The exponent's low `exp_bits` bits, and zero above.
    exp: [u64; MAX_LIMBS],
}

impl<const N: usize> Work<N> {
    /// Every word to zero, through volatile stores, as one run of words:
    /// field by field, the compiler unrolled each wipe, which was most of the
    /// exponentiation's code.
    #[inline(always)]
    fn wipe(&mut self) {
        let words = core::mem::size_of::<Self>() / 8;
        let ptr = (self as *mut Self).cast::<u64>();
        // SAFETY: `Work` is `repr(C)` and made of `u64` arrays only, so it is
        // `words` initialised `u64`s with no padding, and `self` is borrowed
        // uniquely for the slice's life.
        let all = unsafe { core::slice::from_raw_parts_mut(ptr, words) };
        all.zeroize();
    }

    /// Both halves of `[Work<N>; 2]` wiped in one contiguous run of volatile
    /// stores, saving one loop in [`pow2_fixed`].
    #[inline(always)]
    fn wipe_pair(pair: &mut [Self; 2]) {
        let words = core::mem::size_of::<[Self; 2]>() / 8;
        let ptr = pair.as_mut_ptr().cast::<u64>();
        // SAFETY: `[Work<N>; 2]` is `repr(C)` `u64` arrays with no padding,
        // and `pair` is borrowed uniquely for the slice's life.
        let all = unsafe { core::slice::from_raw_parts_mut(ptr, words) };
        all.zeroize();
    }
}

/// `base^exp mod m`, a fixed four-bit window as [`super::pow_windowed`] takes
/// below 16 words or without `std`, in the IFMA domain at one width, into `out`: the first
/// `L = N - 8` words, and zero above. `m` must be `L` words wide.
///
/// Constant-time in `exp`. The sequence of products depends only on
/// `exp_bits`, and each window's value reaches only [`select`]. Every loop
/// runs a constant number of times except the window loop, which runs
/// `max(1, ceil(exp_bits / 4))` times, entered unconditionally and counted
/// down to zero; nothing else here branches. Nothing is copied or zeroed by
/// a call either, but the work area once: every value is computed where it
/// is kept.
///
/// The top window is handled like the others rather than by a branch on the
/// window index, so the first four squarings square one: four products in the
/// thirteen hundred of a 1024-bit exponent. The values in the domain may be
/// different almost-reduced representatives from the ones a separate first
/// window would give; the conversion out reduces fully, so the result is the
/// same residue.
///
/// Not inlined: it ends by writing registers above `zmm15`
/// ([`clear_vregs_upper`]), which a build without AVX-512F cannot declare.
///
/// # Safety
///
/// The CPU must have AVX-512F, IFMA and BMI2.
#[inline(never)]
pub(crate) unsafe fn pow_fixed<const N: usize>(
    m: &Modulus,
    base: &Uint,
    exp: &Uint,
    exp_bits: usize,
    out: &mut [u64; N],
) {
    let mut ctx = Ctx::<N> {
        k: [const { MaybeUninit::uninit() }; CTX_WORDS],
    };
    // SAFETY: as the caller guarantees.
    unsafe { ctx.init(m) };
    let mut w = Work::<N> {
        table: [[0u64; N]; 16],
        acc: [0u64; N],
        sel: [0u64; N],
        unit: [0u64; N],
        wide: [0u64; N],
        spare: [0u64; N],
        exp: [0u64; MAX_LIMBS],
    };
    // All of it zeroed here, in one `memset` of a constant length on the
    // stack. The barrier keeps the compiler from trimming the stores that
    // follow out of it, which split it into several calls through a register;
    // it names a field other than the first so that the call's destination is
    // not a register kept for after it.
    core::hint::black_box(&mut w.exp);
    w.unit[0] = 1;

    // Into the domain: one, in the table and in the accumulator, and the
    // base. Each is made where it is kept, rather than copied there, which
    // would be a call to `memcpy`.
    ctx.rr(m, &mut w.spare, &mut w.wide);
    for x in [&mut w.table[0], &mut w.acc] {
        x[0] = 1;
        ctx.mul_assign(x, &w.spare);
    }
    to_radix52::<MAX_LIMBS, N>(&base.0, &mut w.table[1]);
    ctx.mul_assign(&mut w.table[1], &w.spare);

    // Entry 2k is entry k squared, and 2k + 1 is that times the base. Written
    // out rather than a loop: the products here are calls, and the gate
    // excuses no loop with a call in it.
    let mut entries = |k: usize| {
        let (lo, hi) = w.table.split_at_mut(2 * k);
        let (even, odd) = hi.split_at_mut(1);
        ctx.mul(&lo[k], &lo[k], &mut even[0]);
        ctx.mul(&even[0], &lo[1], &mut odd[0]);
    };
    entries(1);
    entries(2);
    entries(3);
    entries(4);
    entries(5);
    entries(6);
    entries(7);

    // The top window may run past `exp_bits`; those bits are not part of the
    // exponent, and are cleared here, in a copy, rather than in the loop. How
    // many there are is public. An exponent wider than `Uint` has no bits up
    // there to read.
    let exp_bits = exp_bits.min(64 * MAX_LIMBS);
    for (t, (e, &x)) in w.exp.iter_mut().zip(&exp.0).enumerate() {
        let r = exp_bits.saturating_sub(64 * t).min(64);
        // 2^r - 1, with r = 64 as two shifts rather than one too wide.
        *e = x & ((1u64 << (r / 2)) << (r - r / 2)).wrapping_sub(1);
    }
    // At least one window, so that the loop is entered unconditionally and
    // its only test is its counter's. Inside it, only the counter is live
    // across the kernel, which leaves it a register.
    let mut i = core::cmp::max(exp_bits.div_ceil(4), 1);
    loop {
        i -= 1;
        // The products in the loop are the kernel itself, inlined: a call
        // would end the gate's excuse for the loop.
        for _ in 0..4 {
            ctx.square_inline(&mut w.acc);
        }
        // SAFETY: AVX-512F, as the caller of `pow_fixed` guarantees.
        unsafe { select(&w.table, window(&w.exp, i), &mut w.sel) };
        ctx.mul_assign_inline(&mut w.acc, &w.sel);
        if i == 0 {
            break;
        }
    }

    leave(&mut ctx, m, &mut w.acc, &w.unit, &mut w.wide, out);
    w.wipe();
    // The kernel ends with `vzeroupper`, which leaves the low 128 bits of
    // `zmm0`-`zmm15` as the last product left them: limbs of the result.
    // At 1536 and 2048 bits it also leaves its operands above `zmm15`: the
    // last accumulator and the modulus, a prime of the key. Cleared once
    // per exponentiation rather than per product, where it would be paid
    // some fifteen hundred times (hardening; `docs/CONSTANT_TIME.md`).
    // SAFETY: AVX-512F, as the caller guarantees.
    unsafe { clear_vregs_upper() };
}

/// Whether [`pow2_into`] will take a pair of moduli of `limbs` words each on
/// this CPU: the primes of RSA-2048, -3072 and -4096, 1024, 1536 and 2048
/// bits, the widths with a dual kernel.
pub(crate) fn handles2(limbs: usize) -> bool {
    matches!(limbs, 16 | 24 | 32) && available()
}

/// `base[h]^exp[h] mod m[h]` for both `h`, over the low `exp_bits` bits of
/// each exponent, into `out[h]`, as two calls of [`pow_into`] would write
/// them; `false`, with `out` untouched, where [`handles2`] says no for the
/// width or the two moduli differ in width. Both widths and `exp_bits` are
/// public.
///
/// The two halves of an RSA private operation, `c^dP mod p` and
/// `c^dQ mod q`, run in one loop through [`pow2_fixed`]: each product of
/// the one is interleaved with the same product of the other, so that the
/// CPU has two independent dependency chains to schedule rather than one
/// (see [`pow2_fixed`]).
pub(crate) fn pow2_into(
    m: [&Modulus; 2],
    base: [&Uint; 2],
    exp: [&Uint; 2],
    exp_bits: usize,
    out: [&mut Uint; 2],
) -> bool {
    if !handles2(m[0].limbs) || m[1].limbs != m[0].limbs {
        return false;
    }
    let _mcdt = ic_core::mcdt::Guard::enter();
    let [o0, o1] = out;
    *o0 = Uint::ZERO;
    *o1 = Uint::ZERO;
    // SAFETY: `handles2` asked the CPU for AVX-512F, IFMA and BMI2, and
    // matched the width each arm is compiled for, which both moduli have.
    unsafe {
        match m[0].limbs {
            16 => pow2_fixed::<24>(m, base, exp, exp_bits, [prefix(o0), prefix(o1)]),
            24 => pow2_fixed::<32>(m, base, exp, exp_bits, [prefix(o0), prefix(o1)]),
            _ => pow2_fixed::<40>(m, base, exp, exp_bits, [prefix(o0), prefix(o1)]),
        }
    }
    true
}

/// Two exponentiations as [`pow_fixed`] computes each, under two moduli of
/// the same width, advanced together: one window loop, in which each of the
/// five products of a window is a single call of the dual kernel ([`amm3x2`],
/// [`amm4x2`] or [`amm5x2`], by width)
/// that runs row `i` of the first product and then row `i` of the second.
/// The kernel's rows are a serial chain through `u`, about eleven cycles a
/// row of latency with execution units to spare; two independent chains
/// interleaved fill them.
///
/// Constant-time in both exponents, as [`pow_fixed`] is in its one: the
/// sequence of products depends only on `exp_bits`, both exponents are read
/// window by window at the same public position, and each window's value
/// reaches only [`select`]. Every result, and every intermediate value, is
/// the one [`pow_fixed`] computes for its half alone: the two halves share
/// no data, only the loop.
///
/// The two halves' work areas are one array, `[Work<N>; 2]`, and their
/// contexts another, so that the second half's operands are the first's at a
/// constant offset, and the kernel reaches both through three pointers.
///
/// Not inlined: the dual kernels write registers above `zmm15` (and
/// [`amm5x2`] `k1`), which a build
/// without AVX-512F cannot declare, and that is sound only in a function
/// compiled without the feature and called, never inlined, from any other
/// (see [`amm3x2`]).
///
/// # Safety
///
/// The CPU must have AVX-512F, IFMA and BMI2, and both moduli must be
/// `N - 8` words wide: 16, 24 or 32 (`words_for` refuses any other `N` at
/// compile time).
#[inline(never)]
pub(crate) unsafe fn pow2_fixed<const N: usize>(
    m: [&Modulus; 2],
    base: [&Uint; 2],
    exp: [&Uint; 2],
    exp_bits: usize,
    out: [&mut [u64; N]; 2],
) {
    let mut ctx = [
        Ctx::<N> {
            k: [const { MaybeUninit::uninit() }; CTX_WORDS],
        },
        Ctx::<N> {
            k: [const { MaybeUninit::uninit() }; CTX_WORDS],
        },
    ];
    // SAFETY: as the caller guarantees.
    unsafe {
        ctx[0].init(m[0]);
        ctx[1].init(m[1]);
    }
    let mut w = [
        Work::<N> {
            table: [[0u64; N]; 16],
            acc: [0u64; N],
            sel: [0u64; N],
            unit: [0u64; N],
            wide: [0u64; N],
            spare: [0u64; N],
            exp: [0u64; MAX_LIMBS],
        },
        Work::<N> {
            table: [[0u64; N]; 16],
            acc: [0u64; N],
            sel: [0u64; N],
            unit: [0u64; N],
            wide: [0u64; N],
            spare: [0u64; N],
            exp: [0u64; MAX_LIMBS],
        },
    ];
    // Zeroed in one `memset`, as in `pow_fixed`.
    core::hint::black_box(&mut w[0].exp);

    // Each half into its domain, its table built and its exponent masked,
    // as `pow_fixed` does its one. Two calls rather than a loop over the
    // halves, which the gate would not excuse with calls in it.
    let exp_bits = exp_bits.min(64 * MAX_LIMBS);
    {
        let [c0, c1] = &mut ctx;
        let [w0, w1] = &mut w;
        enter(c0, w0, m[0], base[0], exp[0], exp_bits);
        enter(c1, w1, m[1], base[1], exp[1], exp_bits);
    }

    let mut i = core::cmp::max(exp_bits.div_ceil(4), 1);
    if N == 24 {
        loop {
            i -= 1;
            {
                let [w0, w1] = &mut w;
                // SAFETY: AVX-512F, as the caller of `pow2_fixed` guarantees.
                unsafe {
                    select(&w0.table, window(&w0.exp, i), &mut w0.sel);
                    select(&w1.table, window(&w1.exp, i), &mut w1.sel);
                }
            }
            window2_24(&mut ctx, &mut w);
            if i == 0 {
                break;
            }
        }
    } else {
        loop {
            i -= 1;
            for _ in 0..4 {
                product2(&mut ctx, &mut w, false);
            }
            {
                let [w0, w1] = &mut w;
                // SAFETY: AVX-512F, as the caller of `pow2_fixed` guarantees.
                unsafe {
                    select(&w0.table, window(&w0.exp, i), &mut w0.sel);
                    select(&w1.table, window(&w1.exp, i), &mut w1.sel);
                }
            }
            product2(&mut ctx, &mut w, true);
            if i == 0 {
                break;
            }
        }
    }

    let [o0, o1] = out;
    {
        let [c0, c1] = &mut ctx;
        let [w0, w1] = &mut w;
        leave(c0, m[0], &mut w0.acc, &w0.unit, &mut w0.wide, o0);
        leave(c1, m[1], &mut w1.acc, &w1.unit, &mut w1.wide, o1);
    }
    Work::wipe_pair(&mut w);
    // As at the end of `pow_fixed`, and the kernels' operands above
    // `zmm15` and mask `k1` too: both halves' last accumulators and the
    // primes, which `vzeroall` does not reach. `amm3x2`, `amm4x2` and
    // `amm5x2` all use up to `zmm31`, and `amm3x2` and `amm5x2` use `k1`.
    // SAFETY: AVX-512F, as the caller guarantees.
    unsafe { clear_vregs_dual() };
}

/// `vzeroall`, and `zmm16`-`zmm27` zeroed: what [`amm3x2`], [`amm4`] and
/// [`amm5`] leave holding operands. Called at the end of [`pow_fixed`] and
/// [`pow2_fixed`].
///
/// Not inlined, and not generic, for the reason [`amm4`] gives: where the
/// build does not enable AVX-512F, `zmm16`-`zmm27` are written undeclared
/// (`ic-core/tests/avx512_clobbers.rs` lists the site). check-ct's wipe
/// check follows the call.
///
/// # Safety
///
/// The CPU must have AVX-512F.
#[inline(never)]
unsafe fn clear_vregs_upper() {
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                "vzeroall",
                "vpxord zmm16, zmm16, zmm16",
                "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18",
                "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20",
                "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22",
                "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24",
                "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26",
                "vpxord zmm27, zmm27, zmm27",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nomem, nostack, preserves_flags),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: AVX-512F, as the caller guarantees. No memory, no flags;
    // `zmm16`-`zmm27` undeclared, as [`amm3x2`] explains.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
        )
    }
}

/// `vzeroall`, and `zmm16`-`zmm31` and `k1` zeroed: what [`amm4x2`] and
/// [`amm5x2`] leave holding operands, and `amm5x2`'s mask. Called at the end
/// of [`pow2_fixed`] at 1536 and 2048 bits; [`clear_vregs_upper`], which the
/// other exponentiations' probes follow, is left as it is.
///
/// Not inlined, and not generic, for the reason [`amm4`] gives
/// (`ic-core/tests/avx512_clobbers.rs` lists the site). check-ct's wipe
/// check follows the call.
///
/// # Safety
///
/// The CPU must have AVX-512F.
#[inline(never)]
unsafe fn clear_vregs_dual() {
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                "vzeroall",
                "vpxord zmm16, zmm16, zmm16",
                "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18",
                "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20",
                "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22",
                "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24",
                "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26",
                "vpxord zmm27, zmm27, zmm27",
                "vpxord zmm28, zmm28, zmm28",
                "vpxord zmm29, zmm29, zmm29",
                "vpxord zmm30, zmm30, zmm30",
                "vpxord zmm31, zmm31, zmm31",
                "kxorw k1, k1, k1",
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nomem, nostack, preserves_flags),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: AVX-512F, as the caller guarantees. No memory, no flags;
    // `zmm16`-`zmm31` and `k1` undeclared, as [`amm3x2`] explains.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
            out("k1") _,
        )
    }
}

/// One half of [`pow2_fixed`] made ready, as [`pow_fixed`] makes its one:
/// one and the base into the domain, the table, and the exponent's low
/// `exp_bits` bits into `w.exp`.
#[inline(always)]
fn enter<const N: usize>(
    c: &mut Ctx<N>,
    w: &mut Work<N>,
    m: &Modulus,
    base: &Uint,
    exp: &Uint,
    exp_bits: usize,
) {
    w.unit[0] = 1;
    c.rr(m, &mut w.spare, &mut w.wide);
    for x in [&mut w.table[0], &mut w.acc] {
        x[0] = 1;
        c.mul_assign(x, &w.spare);
    }
    to_radix52::<MAX_LIMBS, N>(&base.0, &mut w.table[1]);
    c.mul_assign(&mut w.table[1], &w.spare);
    let mut entries = |k: usize| {
        let (lo, hi) = w.table.split_at_mut(2 * k);
        let (even, odd) = hi.split_at_mut(1);
        c.mul(&lo[k], &lo[k], &mut even[0]);
        c.mul(&even[0], &lo[1], &mut odd[0]);
    };
    entries(1);
    entries(2);
    entries(3);
    entries(4);
    entries(5);
    entries(6);
    entries(7);
    for (t, (e, &x)) in w.exp.iter_mut().zip(&exp.0).enumerate() {
        let r = exp_bits.saturating_sub(64 * t).min(64);
        *e = x & ((1u64 << (r / 2)) << (r - r / 2)).wrapping_sub(1);
    }
}

/// One full four-bit window in both halves of [`pow2_fixed::<24>`]: four
/// fused symmetric squarings followed by multiplication by each half's
/// selected entry `sel`, leaving normalised 52-bit limbs directly in
/// `w[0].acc` and `w[1].acc`.
#[inline(always)]
fn window2_24<const N: usize>(ctx: &mut [Ctx<N>; 2], w: &mut [Work<N>; 2]) {
    let wp: *mut Work<N> = w.as_mut_ptr();
    // SAFETY: `wp` points to `w[0]`, a valid `Work<N>`; nothing is read yet.
    let acc = unsafe { &raw mut (*wp).acc }.cast::<u64>();
    let k = ctx.as_mut_ptr().cast::<u64>();
    // SAFETY: `pow2_fixed` calls this only when `N == 24`, on a CPU with
    // AVX-512F, IFMA and BMI2. `acc` points to `w[0].acc`, `w[0].sel` lies
    // immediately after it (`24 * 8` bytes on), and `w[1].acc` / `w[1].sel`
    // lie `size_of::<Work<24>>()` bytes on; `k` points to `ctx[0]` and
    // `ctx[1]` lies `size_of::<Ctx<24>>()` bytes on.
    unsafe { amm3x2(acc, k) };
}

/// One product in each half of [`pow2_fixed`] at 1536 and 2048 bits: each
/// half's accumulator squared, or with `mul`, times its selected entry; into
/// the accumulator.
#[inline(always)]
fn product2<const N: usize>(ctx: &mut [Ctx<N>; 2], w: &mut [Work<N>; 2], mul: bool) {
    // From the arrays as a whole, so that each pointer reaches both halves.
    let wp: *const Work<N> = w.as_ptr();
    // SAFETY: `wp` points to `w[0]`, a valid `Work<N>`; nothing is read.
    let (acc, sel) = unsafe { (&raw const (*wp).acc, &raw const (*wp).sel) };
    let a = acc.cast::<u64>();
    let b = match mul {
        true => sel.cast::<u64>(),
        false => a,
    };
    let k = ctx.as_mut_ptr().cast::<u64>();
    // SAFETY: `init`'s caller promised AVX-512F, IFMA and BMI2. `a` and `b`
    // are fields of `w[0]`, and the same fields of `w[1]` lie
    // `size_of::<Work<N>>()` bytes on, which is where the kernel reads the
    // second half's; `k` is `ctx[0]`, and `ctx[1]` lies
    // `size_of::<Ctx<N>>()` bytes on. Within each, the kernel for `N` (32
    // or 40; `N == 24` uses `window2_24`) reads and writes what the single
    // kernel of that width does in its one, at `W = words_for(N)` rows.
    unsafe {
        match N {
            32 => amm4x2(a, b, k, Ctx::<N>::W),
            _ => amm5x2(a, b, k, Ctx::<N>::W),
        }
    };
    take2(ctx, w);
}

/// Both halves' columns of the last dual product into their accumulators,
/// as [`product2`] takes them at 1024 bits, out of line. At 1536 and 2048
/// bits the two carries inlined, 30 and 40 limbs each, took every general
/// register, and the window loop's squaring counter went to the stack in a
/// form `scripts/check-ct.py`'s counter rule does not accept; called, the
/// counter keeps a callee-saved register, as at 1024 bits. A call a product
/// of a thousand cycles or so.
#[inline(never)]
fn take2<const N: usize>(ctx: &[Ctx<N>; 2], w: &mut [Work<N>; 2]) {
    let [w0, w1] = w;
    ctx[0].take(&mut w0.acc);
    ctx[1].take(&mut w1.acc);
}

/// `base^e mod m` for a non-zero public `e`, left to right, branching on its
/// bits, into `out` as [`pow_fixed`] writes it.
///
/// # Safety
///
/// As [`pow_fixed`].
unsafe fn pow_public_fixed<const N: usize>(m: &Modulus, base: &Uint, e: u64, out: &mut [u64; N]) {
    let mut ctx = Ctx::<N> {
        k: [const { MaybeUninit::uninit() }; CTX_WORDS],
    };
    // SAFETY: as the caller guarantees.
    unsafe { ctx.init(m) };
    let (mut wide, mut rr52, mut base_mont) = ([0u64; N], [0u64; N], [0u64; N]);
    let mut unit = [0u64; N];
    unit[0] = 1;
    ctx.rr(m, &mut rr52, &mut wide);
    to_radix52::<MAX_LIMBS, N>(&base.0, &mut base_mont);
    ctx.mul_assign(&mut base_mont, &rr52);
    // The top bit is set, so start from the base rather than squaring one.
    let mut acc = base_mont;
    let bits = 64 - e.leading_zeros() as usize;
    for i in (0..bits.saturating_sub(1)).rev() {
        ctx.square(&mut acc);
        if (e >> i) & 1 == 1 {
            ctx.mul_assign(&mut acc, &base_mont);
        }
    }
    leave(&mut ctx, m, &mut acc, &unit, &mut wide, out);
    for x in [&mut wide, &mut rr52, &mut base_mont, &mut acc] {
        x.zeroize();
    }
}

/// Out of the domain: `acc / R' mod m`, fully reduced, into the first `L`
/// words of `out` and zero above, by way of `wide`. Multiplying by one leaves
/// a value at most `m`; one masked subtraction takes `m` itself to zero.
#[inline(never)]
fn leave<const N: usize>(
    ctx: &mut Ctx<N>,
    m: &Modulus,
    acc: &mut [u64; N],
    unit: &[u64; N],
    wide: &mut [u64; N],
    out: &mut [u64; N],
) {
    let l = N - 8;
    ctx.mul_assign(acc, unit);
    from_radix52::<N>(acc, wide);
    finish(&mut out[..l], &wide[..l], 0, &m.n.0[..l]);
    for o in &mut out[l..] {
        *o = 0;
    }
}

/// Bits `4i .. 4i + 4` of `exp`, for `4i < 64 * MAX_LIMBS`. The word index
/// is reduced into range, so there is nothing to check.
#[inline(always)]
fn window(exp: &[u64; MAX_LIMBS], i: usize) -> u64 {
    let bit = 4 * i;
    (exp[(bit / 64) % MAX_LIMBS] >> (bit % 64)) & 0xF
}

/// Constant-time AVX-512F read of entry `digit` of `table` into `out`.
///
/// Scans all 16 entries in one pass using `vpternlogq 0xf8` (`acc |= entry &
/// mask`) on `zmm0`-`zmm5` only (no upper `zmm16`-`zmm31` or mask registers,
/// and caller-saved on both System V and Windows x64). Out-of-line so that
/// [`pow2_fixed`]'s two calls share one audited counter loop.
///
/// # Safety
///
/// The CPU must have AVX-512F. `N` must be 24, 32 or 40.
#[inline(never)]
unsafe fn select<const N: usize>(table: &[[u64; N]; 16], digit: u64, out: &mut [u64; N]) {
    let tbl = table.as_ptr().cast::<u64>();
    let dst = out.as_mut_ptr();
    match N {
        24 => {
            // SAFETY: AVX-512F as guaranteed by caller. `table` holds 16
            // entries of 24 `u64`s (192 bytes each), and `dst` is writable
            // for 24 `u64`s. Only `zmm0`-`zmm3` are touched and declared
            // clobbered; `vzeroupper` cleans upper lanes before return.
            unsafe {
                asm!(
                    "vpxorq zmm0, zmm0, zmm0",
                    "vpxorq zmm1, zmm1, zmm1",
                    "vpxorq zmm2, zmm2, zmm2",
                    "xor {idx:e}, {idx:e}",
                    "2:",
                    "xor {m:e}, {m:e}",
                    "cmp {idx}, {digit}",
                    "sete {m:l}",
                    "neg {m}",
                    "vpbroadcastq zmm3, {m}",
                    "vpternlogq zmm0, zmm3, [{tbl}], 0xf8",
                    "vpternlogq zmm1, zmm3, [{tbl} + 64], 0xf8",
                    "vpternlogq zmm2, zmm3, [{tbl} + 128], 0xf8",
                    "add {tbl}, 192",
                    "inc {idx}",
                    "cmp {idx}, 16",
                    "jne 2b",
                    "vmovdqu64 [{dst}], zmm0",
                    "vmovdqu64 [{dst} + 64], zmm1",
                    "vmovdqu64 [{dst} + 128], zmm2",
                    "vzeroupper",
                    tbl = inout(reg) tbl => _,
                    dst = in(reg) dst,
                    digit = in(reg) digit,
                    idx = out(reg) _,
                    m = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    options(nostack),
                );
            }
        }
        32 => {
            // SAFETY: AVX-512F as guaranteed by caller. `table` holds 16
            // entries of 32 `u64`s (256 bytes each), and `dst` is writable
            // for 32 `u64`s. Only `zmm0`-`zmm4` are touched and declared
            // clobbered; `vzeroupper` cleans upper lanes before return.
            unsafe {
                asm!(
                    "vpxorq zmm0, zmm0, zmm0",
                    "vpxorq zmm1, zmm1, zmm1",
                    "vpxorq zmm2, zmm2, zmm2",
                    "vpxorq zmm3, zmm3, zmm3",
                    "xor {idx:e}, {idx:e}",
                    "2:",
                    "xor {m:e}, {m:e}",
                    "cmp {idx}, {digit}",
                    "sete {m:l}",
                    "neg {m}",
                    "vpbroadcastq zmm4, {m}",
                    "vpternlogq zmm0, zmm4, [{tbl}], 0xf8",
                    "vpternlogq zmm1, zmm4, [{tbl} + 64], 0xf8",
                    "vpternlogq zmm2, zmm4, [{tbl} + 128], 0xf8",
                    "vpternlogq zmm3, zmm4, [{tbl} + 192], 0xf8",
                    "add {tbl}, 256",
                    "inc {idx}",
                    "cmp {idx}, 16",
                    "jne 2b",
                    "vmovdqu64 [{dst}], zmm0",
                    "vmovdqu64 [{dst} + 64], zmm1",
                    "vmovdqu64 [{dst} + 128], zmm2",
                    "vmovdqu64 [{dst} + 192], zmm3",
                    "vzeroupper",
                    tbl = inout(reg) tbl => _,
                    dst = in(reg) dst,
                    digit = in(reg) digit,
                    idx = out(reg) _,
                    m = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _,
                    options(nostack),
                );
            }
        }
        _ => {
            // SAFETY: AVX-512F as guaranteed by caller. `words_for` restricts
            // `N` to 24, 32 or 40, so here `table` holds 16 entries of 40
            // `u64`s (320 bytes each), and `dst` is writable for 40 `u64`s.
            // Only `zmm0`-`zmm5` are touched and declared clobbered;
            // `vzeroupper` cleans upper lanes before return.
            unsafe {
                asm!(
                    "vpxorq zmm0, zmm0, zmm0",
                    "vpxorq zmm1, zmm1, zmm1",
                    "vpxorq zmm2, zmm2, zmm2",
                    "vpxorq zmm3, zmm3, zmm3",
                    "vpxorq zmm4, zmm4, zmm4",
                    "xor {idx:e}, {idx:e}",
                    "2:",
                    "xor {m:e}, {m:e}",
                    "cmp {idx}, {digit}",
                    "sete {m:l}",
                    "neg {m}",
                    "vpbroadcastq zmm5, {m}",
                    "vpternlogq zmm0, zmm5, [{tbl}], 0xf8",
                    "vpternlogq zmm1, zmm5, [{tbl} + 64], 0xf8",
                    "vpternlogq zmm2, zmm5, [{tbl} + 128], 0xf8",
                    "vpternlogq zmm3, zmm5, [{tbl} + 192], 0xf8",
                    "vpternlogq zmm4, zmm5, [{tbl} + 256], 0xf8",
                    "add {tbl}, 320",
                    "inc {idx}",
                    "cmp {idx}, 16",
                    "jne 2b",
                    "vmovdqu64 [{dst}], zmm0",
                    "vmovdqu64 [{dst} + 64], zmm1",
                    "vmovdqu64 [{dst} + 128], zmm2",
                    "vmovdqu64 [{dst} + 192], zmm3",
                    "vmovdqu64 [{dst} + 256], zmm4",
                    "vzeroupper",
                    tbl = inout(reg) tbl => _,
                    dst = in(reg) dst,
                    digit = in(reg) digit,
                    idx = out(reg) _,
                    m = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _,
                    options(nostack),
                );
            }
        }
    }
}

/// A modulus prepared for the kernel of one width, `N = 8K` words a vector,
/// and the kernel's scratch.
///
/// Values are `[u64; N]`: `W` normalised 52-bit limbs and zero above, which
/// is what the kernel reads, `8K` words of `a`.
pub(crate) struct Ctx<const N: usize> {
    /// The modulus in radix `2^52`, zero-padded to `N` words; then
    /// `k0 << 12`; then `a[0..3] << 12` for the call in progress, which the
    /// kernel writes itself, so that no word of `a` is held in a register
    /// across it; from `LANES`, the kernel's `N` output columns; and at
    /// `MASK_AT`, `MASK`. The kernel reaches all of it through one pointer,
    /// which is what lets it fit the registers.
    ///
    /// Not initialised as a whole: [`Ctx::init`] writes the first `N + 1`
    /// words and `MASK_AT`, the kernel the next three and the columns, and
    /// nothing reads a word before it is written. Zeroing all of it would be
    /// a call to `memset` whose destination the constant-time gate cannot
    /// place.
    k: [MaybeUninit<u64>; CTX_WORDS],
}

impl<const N: usize> Drop for Ctx<N> {
    fn drop(&mut self) {
        for w in self.k.iter_mut() {
            // SAFETY: `w` is a valid, aligned, uniquely-borrowed `u64` slot;
            // writing it needs no prior value.
            unsafe { core::ptr::write_volatile(w.as_mut_ptr(), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl<const N: usize> Ctx<N> {
    /// 52-bit limbs a value.
    pub(crate) const W: usize = words_for(N);
    /// 64-bit limbs of the modulus.
    const L: usize = N - 8;

    /// Prepare for `m`, which must be `N - 8` words wide.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, IFMA and BMI2: every product after this
    /// runs the kernel.
    #[inline(always)]
    unsafe fn init(&mut self, m: &Modulus) {
        radix52_each::<MAX_LIMBS, N>(&m.n.0, |j, v| {
            self.k[j].write(v);
        });
        // k0 = -n^-1 mod 2^52 is the low 52 bits of -n^-1 mod 2^64, and the
        // kernel wants it shifted left by twelve.
        self.k[N].write((m.n0inv & MASK) << 12);
        self.k[MASK_AT].write(MASK);
    }

    /// `R'^2 mod m`, almost reduced, into `out`, which must be zero, by way
    /// of `scratch`.
    ///
    /// Two products rather than a run of modular doublings, which would be a
    /// loop with sixteen to thirty-two words live in it. With `R^2 mod m`,
    /// which the modulus has, as `A = 2^(128L)`, and `P = 2^t` for
    /// `t = 208W - 256L` -- 64, 96 or 128, so `P` is a valid input -- the
    /// product `A P / R'` is `2^(156W - 128L)`, and `A` times that over `R'`
    /// is `2^(104W) = R'^2`.
    #[inline(never)]
    pub(crate) fn rr(&mut self, m: &Modulus, out: &mut [u64; N], scratch: &mut [u64; N]) {
        const { assert!(208 * Self::W - 256 * Self::L < 52 * Self::W) };
        let t = 208 * Self::W - 256 * Self::L;
        to_radix52::<MAX_LIMBS, N>(&m.r2.0, scratch);
        out[t / 52] = 1 << (t % 52);
        self.mul_assign(out, scratch);
        self.mul_assign(out, scratch);
    }

    /// `a * b / R' mod m` into `out`, almost: congruent, and below `2^(B+1)`
    /// when both inputs are. Inputs must be normalised, every limb below
    /// `2^52`, and zero above `W`; so is the output, given that `out` is
    /// zero above `W` already.
    ///
    /// A call to the one out-of-line copy of the kernel for this width. The
    /// exponentiation's window loop runs [`Ctx::square_inline`] and
    /// [`Ctx::mul_assign_inline`] instead; everything else calls this, which
    /// keeps a copy of the kernel per product out of the code.
    #[inline(always)]
    pub(crate) fn mul(&mut self, a: &[u64; N], b: &[u64; N], out: &mut [u64; N]) {
        // SAFETY: three valid arrays, and `out` is not either input.
        unsafe { self.mul_raw(a, b, out) }
    }

    /// `x = x * b / R' mod m`, as [`Ctx::mul`].
    #[inline(always)]
    pub(crate) fn mul_assign(&mut self, x: &mut [u64; N], b: &[u64; N]) {
        let x: *mut [u64; N] = x;
        // SAFETY: valid arrays; `x` is both an input and the output, which
        // `mul_raw` allows.
        unsafe { self.mul_raw(x, b, x) }
    }

    /// `x = x^2 / R' mod m`, as [`Ctx::mul`].
    #[inline(always)]
    pub(crate) fn square(&mut self, x: &mut [u64; N]) {
        let x: *mut [u64; N] = x;
        // SAFETY: as in `mul_assign`.
        unsafe { self.mul_raw(x, x, x) }
    }

    /// `*out = *a * *b / R' mod m`, out of line.
    ///
    /// # Safety
    ///
    /// Each pointer must be valid for its array, and nothing else may access
    /// them during the call. `out` may be `a` or `b`: the product has read
    /// them before anything is written through it.
    #[inline(never)]
    unsafe fn mul_raw(&mut self, a: *const [u64; N], b: *const [u64; N], out: *mut [u64; N]) {
        // SAFETY: as the caller guarantees. The shared borrows of the inputs
        // end with the product, before `out` is borrowed.
        unsafe {
            self.product(&*a, &*b);
            self.take(&mut *out);
        }
    }

    /// [`Ctx::mul`] with the kernel inlined here, as the exponentiation's
    /// window loop has it: the gate's probe of one product.
    #[cfg(feature = "ct-probes")]
    #[inline(always)]
    pub(crate) fn mul_inline(&mut self, a: &[u64; N], b: &[u64; N], out: &mut [u64; N]) {
        self.product(a, b);
        self.take(out);
    }

    /// [`Ctx::mul_assign`], inlined.
    #[inline(always)]
    fn mul_assign_inline(&mut self, x: &mut [u64; N], b: &[u64; N]) {
        self.product(x, b);
        self.take(x);
    }

    /// [`Ctx::square`], inlined.
    #[inline(always)]
    fn square_inline(&mut self, x: &mut [u64; N]) {
        self.product(x, x);
        self.take(x);
    }

    /// Run the kernel on `a` and `b`, leaving the product's columns in the
    /// context for [`Ctx::take`], which must follow.
    #[inline(always)]
    fn product(&mut self, a: &[u64; N], b: &[u64; N]) {
        let (a, b) = (a.as_ptr(), b.as_ptr());
        let k = self.k.as_mut_ptr().cast::<u64>();
        // SAFETY: `init`'s caller promised AVX-512F, IFMA and BMI2, and `N`
        // is 24, 32 or 40 (`words_for` refuses anything else at compile
        // time), so the kernel for `K = N / 8` reads `N` words of `a`, the
        // `N + 1` words of `k` and `MASK_AT` that `init` wrote, and `W <= N`
        // words of `b`; and writes the three words of `k` after `N + 1` and
        // then reads them, and writes `N` words of `k` from `LANES`, which
        // `k` has room for. `MaybeUninit<u64>` has the layout of `u64`.
        let s = unsafe {
            match N {
                24 => amm3(a, b, k, Self::W),
                32 => amm4(a, b, k, Self::W),
                _ => amm5(a, b, k, Self::W),
            }
        };
        self.k[LANES].write(s);
    }

    /// The last [`Ctx::product`], carried into the first `W` words of `out`
    /// as 52-bit limbs. `out` may be an input of that product. The words above
    /// `W` are left as they are, which is zero: every value here is.
    ///
    /// Column 0 is the scalar's; the rest are the vector's. Every lane is
    /// below 2^61 and the value below 2^(52W), so nothing carries out of the
    /// top.
    #[inline(always)]
    fn take(&self, out: &mut [u64; N]) {
        let mut carry = 0u64;
        for (o, v) in out.iter_mut().zip(&self.k[LANES..]).take(Self::W) {
            // SAFETY: the product before this wrote `N >= W` columns from
            // `LANES`.
            let v = unsafe { v.assume_init() } + carry;
            *o = v & MASK;
            carry = v >> 52;
        }
    }

    /// A context for `m`, where this CPU can run the kernel.
    #[cfg(test)]
    pub(crate) fn for_test(m: &Modulus) -> Option<Ctx<N>> {
        if !available() {
            return None;
        }
        let mut ctx = Ctx {
            k: [const { MaybeUninit::uninit() }; CTX_WORDS],
        };
        // SAFETY: `available` asked the CPU for AVX-512F, IFMA and BMI2.
        unsafe { ctx.init(m) };
        Some(ctx)
    }

    /// The first `L` words of `x` in radix `2^52`.
    #[cfg(test)]
    pub(crate) fn import(x: &Uint) -> [u64; N] {
        let mut out = [0u64; N];
        to_radix52::<MAX_LIMBS, N>(&x.0, &mut out);
        out
    }

    /// A normalised value below `2^(64L)` back to 64-bit words.
    #[cfg(test)]
    pub(crate) fn export(x: &[u64; N]) -> Uint {
        let mut out = Uint::ZERO;
        from_radix52::<N>(x, prefix(&mut out));
        out
    }
}

/// Bits `52j .. 52j + 52` of `x`, a value of `L = N - 8` words, into
/// `out[j]` for `j < W`, and zero above. Words of `x` at and above `L` count
/// as zero.
#[inline(never)]
fn to_radix52<const M: usize, const N: usize>(x: &[u64; M], out: &mut [u64; N]) {
    radix52_each::<M, N>(x, |j, v| out[j] = v);
}

/// [`to_radix52`], handing each of the `N` words to `put` in turn.
///
/// Branch-free however the compiler unrolls it. Every limb below `W` starts
/// in a word below `L`; those below `split` also take bits from the word
/// above, and the rest do not, because it is past `L`. So the loops are
/// split where that changes rather than a loaded word being masked, which
/// the compiler is free to turn into a branch around the load. A shift by
/// `64 - sh`, which is 64 when `sh` is zero, is two shifts.
#[inline(always)]
fn radix52_each<const M: usize, const N: usize>(x: &[u64; M], mut put: impl FnMut(usize, u64)) {
    let (w52, l) = (words_for(N), N - 8);
    let split = (64 * (l - 1)).div_ceil(52);
    let limb = |j: usize, above: bool| {
        let bit = 52 * j;
        let (w, sh) = (bit / 64, bit % 64);
        let lo = x[w.min(M - 1)] >> sh;
        let hi = match above {
            true => (x[(w + 1).min(M - 1)] << 1) << (63 - sh),
            false => 0,
        };
        (lo | hi) & MASK
    };
    for j in 0..split {
        put(j, limb(j, true));
    }
    for j in split..w52 {
        put(j, limb(j, false));
    }
    for j in w52..N {
        put(j, 0);
    }
}

/// The inverse of [`to_radix52`]: a value below `2^(64L)` as `W` normalised
/// limbs and zero above, into the first `L` words of `out`; the rest of `out`
/// is left as it is.
///
/// Each word gathers from the up to three limbs it overlaps. The limbs above
/// `W` are zero, so they need no mask; the third limb lands inside the word
/// only when it starts below bit 64, and a shift by up to 104 is two shifts,
/// which leave zero when it does not.
#[inline(always)]
fn from_radix52<const N: usize>(x: &[u64; N], out: &mut [u64; N]) {
    let l = N - 8;
    for (i, o) in out.iter_mut().enumerate().take(l) {
        let bit = 64 * i;
        let (j, sh) = (bit / 52, bit % 52);
        let s2 = 104 - sh;
        // At 2048 bits the last word's `j + 2` is `N`; the index is held
        // in range, and there `s2` is 96, so the shifts discard the limb.
        let v2 = (x[(j + 2).min(N - 1)] << (s2 / 2)) << (s2 - s2 / 2);
        *o = (x[j] >> sh) | (x[(j + 1).min(N - 1)] << (52 - sh)) | v2;
    }
}

/// One kernel per register count.
///
/// The lists name registers by number: `zero` every accumulator; `extract`
/// the first register of each accumulator set, whose lane 2 is read back;
/// `luq_b`/`luq_u` the low-half multiply-adds by `b[i]` and by `u`, as
/// `(register, word offset / 8)`; `shift` each one-lane shift as
/// `(register, the register above it)`, `zmm13` holding zero; `huq_b`/`huq_u`
/// the high halves; `sum` how the sets fold into the first; `store` where the
/// folded registers go.
macro_rules! kernel {
    (
        $name:ident, $regs:literal,
        zero: [$($z:literal),+],
        extract: [$($e:literal),+],
        luq_b: [$(($lb:literal, $lbc:literal)),+],
        luq_u: [$(($lu:literal, $luc:literal)),+],
        shift: [$(($sd:literal, $sn:literal)),+],
        huq_b: [$(($hb:literal, $hbc:literal)),+],
        huq_u: [$(($hu:literal, $huc:literal)),+],
        sum: [$(($fd:literal, $fs:literal)),+],
        store: [$(($st:literal, $stc:literal)),+]
    ) => {
        /// See the module docs.
        ///
        /// # Safety
        ///
        /// The CPU must have AVX-512F, IFMA and BMI2. `a` must be readable for
        /// `8 * regs` words; `k` readable for `8 * regs + 1` words and at
        /// `MASK_AT`, laid out as [`Ctx::k`] describes, and writable for the
        /// three words after those and for `8 * regs` words from `LANES`; `b` readable for `words` words; and
        /// `3 <= words <= 8 * regs`.
        #[inline(always)]
        unsafe fn $name(a: *const u64, b: *const u64, k: *mut u64, words: usize) -> u64 {
            let s: u64;
            // SAFETY: memory operands are `[a + 64c]` and `[k + 64c]` for
            // `c < regs` (words `0..8 * regs`); `[a + 8j]` for `j < 3`;
            // `[k + 64 * regs + 8j]` for `j < 4` (`k0`, read, and the shifted
            // words, written and then read); `[b]`, advanced one word
            // per row for `words` rows (words `0..words`); and
            // `[k + 8 * LANES + 64c]` for `c < regs`; and `[k + 8 * MASK_AT]`.
            // Nothing is pushed. Every general
            // register written is an operand or declared clobbered, and
            // `xmm0`-`xmm15` are declared clobbered, which in LLVM's model
            // covers the `zmm0`-`zmm15` they alias. `vzeroupper` leaves the
            // upper halves clean for whatever SSE code runs next.
            unsafe {
                asm!(
                    // a[0..3] << 12, for the scalar side's MULX.
                    "mov {x1}, [{a}]",
                    "shl {x1}, 12",
                    "mov [{k} + {ash}], {x1}",
                    "mov {x1}, [{a} + 8]",
                    "shl {x1}, 12",
                    "mov [{k} + {ash} + 8], {x1}",
                    "mov {x1}, [{a} + 16]",
                    "shl {x1}, 12",
                    "mov [{k} + {ash} + 16], {x1}",
                    $( concat!("vpxorq zmm", $z, ", zmm", $z, ", zmm", $z), )+
                    "vpxorq zmm13, zmm13, zmm13",
                    "xor {s:e}, {s:e}",
                    "xor {r:e}, {r:e}",
                    "2:",
                    // x3 = the vector's part of column i + 2: lane 2 of every
                    // accumulator set, before this row touches them.
                    "xor {x3:e}, {x3:e}",
                    $(
                        concat!("vextracti32x4 xmm12, zmm", $e, ", 1"),
                        "vmovq {x4}, xmm12",
                        "add {x3}, {x4}",
                    )+
                    "mov rdx, [{b}]",
                    "vpbroadcastq zmm14, rdx",
                    // s = x0 = column i + lo(a0 b); r = column i + 1 so far,
                    // plus hi(a0 b) + lo(a1 b); x3 += hi(a1 b) + lo(a2 b).
                    "mulx {x2}, {x1}, [{k} + {ash}]",
                    "shr {x1}, 12",
                    "add {s}, {x1}",
                    "add {r}, {x2}",
                    "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                    "shr {x1}, 12",
                    "add {r}, {x1}",
                    "add {x3}, {x2}",
                    "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                    "shr {x1}, 12",
                    "add {x3}, {x1}",
                    // rdx = u << 12 = x0 * (k0 << 12) mod 2^64, which is
                    // (x0 * k0 mod 2^52) << 12 with no masking; the vector
                    // side gets u itself. r += the carry out of column i.
                    "mov rdx, {s}",
                    "imul rdx, [{k} + {koff}]",
                    "mov {u}, rdx",
                    "shr {u}, 12",
                    "vpbroadcastq zmm15, {u}",
                    "mov {x4}, {s}",
                    "add {x4}, [{k} + {moff}]",
                    "shr {x4}, 52",
                    "add {r}, {x4}",
                    // With rdx = u << 12, MULX by m[j] gives hi(m[j] u) in its
                    // high word and lo(m[j] u) << 12 in its low word.
                    // s = column i + 1 = r + lo(m1 u) + hi(m0 u);
                    // r = column i + 2 so far = x3 + hi(m1 u) + lo(m2 u).
                    "mulx {x4}, {s}, [{k} + 8]",
                    "mulx {x2}, {x1}, [{k}]",
                    "shr {s}, 12",
                    "add {s}, {r}",
                    "add {s}, {x2}",
                    "add {x3}, {x4}",
                    "mulx {x2}, {x1}, [{k} + 16]",
                    "shr {x1}, 12",
                    "add {x3}, {x1}",
                    "mov {r}, {x3}",
                    // The vector side: low halves, shift, high halves.
                    $( concat!("vpmadd52luq zmm", $lb, ", zmm14, [{a} + 64*", $lbc, "]"), )+
                    $( concat!("vpmadd52luq zmm", $lu, ", zmm15, [{k} + 64*", $luc, "]"), )+
                    $( concat!("valignq zmm", $sd, ", zmm", $sn, ", zmm", $sd, ", 1"), )+
                    $( concat!("vpmadd52huq zmm", $hb, ", zmm14, [{a} + 64*", $hbc, "]"), )+
                    $( concat!("vpmadd52huq zmm", $hu, ", zmm15, [{k} + 64*", $huc, "]"), )+
                    "lea {b}, [{b} + 8]",
                    "dec {rows}",
                    "jnz 2b",
                    $( concat!("vpaddq zmm", $fd, ", zmm", $fd, ", zmm", $fs), )+
                    $( concat!("vmovdqu64 [{k} + {loff} + 64*", $stc, "], zmm", $st), )+
                    "vzeroupper",
                    a = in(reg) a,
                    k = in(reg) k,
                    b = inout(reg) b => _,
                    rows = inout(reg) words => _,
                    loff = const 8 * LANES,
                    moff = const 8 * MASK_AT,
                    koff = const 64 * $regs,
                    ash = const 64 * $regs + 8,
                    s = out(reg) s,
                    r = out(reg) _,
                    u = out(reg) _,
                    x1 = out(reg) _,
                    x2 = out(reg) _,
                    x3 = out(reg) _,
                    x4 = out(reg) _,
                    out("rdx") _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                    options(nostack),
                );
            }
            s
        }
    };
}

// 1024 bits: four accumulator sets of three registers, so that each set's
// chain per row is one multiply-add and one shift.
kernel!(amm3, 3,
    zero: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
    extract: [0, 3, 6, 9],
    luq_b: [(0, 0), (1, 1), (2, 2)],
    luq_u: [(3, 0), (4, 1), (5, 2)],
    shift: [(0, 1), (1, 2), (2, 13), (3, 4), (4, 5), (5, 13),
            (6, 7), (7, 8), (8, 13), (9, 10), (10, 11), (11, 13)],
    huq_b: [(6, 0), (7, 1), (8, 2)],
    huq_u: [(9, 0), (10, 1), (11, 2)],
    sum: [(0, 3), (6, 9), (0, 6), (1, 4), (7, 10), (1, 7), (2, 5), (8, 11), (2, 8)],
    store: [(0, 0), (1, 1), (2, 2)]);

/// The kernel at 1536 bits, 4 registers a value, as [`kernel!`]'s with
/// the multiply-adds' operands in registers: `a` and the modulus are loaded
/// once per product into `zmm16`-`zmm23`, and every multiply-add reads
/// them from there. Two accumulator sets, low and high halves.
///
/// On Zen 5 a 512-bit multiply-add with a memory operand issues at one a
/// cycle, against two from registers; at this width, with 16 of them a
/// row, that and not the chain through `u` was the limit
/// (docs/CONSTANT_TIME.md, "The dual IFMA exponentiation").
///
/// Not inlined, and not generic: where the build does not enable
/// AVX-512F, `zmm16` and up are written undeclared, which Rust's `asm!`
/// cannot name there, and that is sound only in a function compiled without
/// the feature and never inlined (`ic_core::vregs` gives the argument;
/// `ic-core/tests/avx512_clobbers.rs` lists the site). Leaves `a` and the
/// modulus in those registers: [`pow_fixed`] clears them at its end, and
/// [`pow_public`] runs under `ic_core::vregs::Wipe`.
///
/// # Safety
///
/// As [`amm3`]'s, at 4 registers: the CPU must have AVX-512F, IFMA and
/// BMI2; `a` readable for 32 words; `k` laid out as [`Ctx::k`]
/// describes, readable for 33 words and at `MASK_AT`, writable for the
/// three words after those and for 32 words from `LANES`; `b` readable
/// for `words` words; and `3 <= words <= 32`.
#[inline(never)]
unsafe fn amm4(a: *const u64, b: *const u64, k: *mut u64, words: usize) -> u64 {
    let s: u64;
    // SAFETY: memory operands are `[a + 64c]` and `[k + 64c]` for `c < 4`
    // (words `0..32`), read once before the loop; `[a + 8j]` for
    // `j < 3`; `[k + 256 + 8j]` for `j < 4` (`k0`, read, and the shifted
    // words, written and then read); `[b]`, advanced one word per row for
    // `words` rows; `[k + 8 * LANES + 64c]` for `c < 4`; and
    // `[k + 8 * MASK_AT]`. Nothing is pushed. Every general register written
    // is an operand or declared clobbered; `xmm0`-`xmm15` are declared
    // clobbered, which in LLVM's model covers the `zmm0`-`zmm15` they alias,
    // and `xmm16`-`xmm23` where the build can name them (see above).
    // `vzeroupper` leaves the upper halves of `zmm0`-`zmm15` clean for
    // whatever SSE code runs next.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                // a[0..3] << 12, for the scalar side's MULX; a and the modulus into
                // zmm16-19 and zmm20-23, once, for the multiply-adds to read.
                "mov {x1}, [{a}]",
                "shl {x1}, 12",
                "mov [{k} + {ash}], {x1}",
                "mov {x1}, [{a} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 16], {x1}",
                "vmovdqu64 zmm16, [{a}]",
                "vmovdqu64 zmm17, [{a} + 64]",
                "vmovdqu64 zmm18, [{a} + 128]",
                "vmovdqu64 zmm19, [{a} + 192]",
                "vmovdqu64 zmm20, [{k}]",
                "vmovdqu64 zmm21, [{k} + 64]",
                "vmovdqu64 zmm22, [{k} + 128]",
                "vmovdqu64 zmm23, [{k} + 192]",
                // Low set zmm0-3, high set zmm5-8.
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm8, zmm8, zmm8",
                "vpxorq zmm13, zmm13, zmm13",
                "xor {s:e}, {s:e}",
                "xor {r:e}, {r:e}",
                "2:",
                // x3 = the vector's part of column i + 2: lane 2 of each set, before
                // this row touches them.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm12, zmm0, 1",
                "vmovq {x4}, xmm12",
                "add {x3}, {x4}",
                "vextracti32x4 xmm12, zmm5, 1",
                "vmovq {x4}, xmm12",
                "add {x3}, {x4}",
                "mov rdx, [{b}]",
                "vpbroadcastq zmm14, rdx",
                // s = x0 = column i + lo(a0 b); r = column i + 1 so far,
                // plus hi(a0 b) + lo(a1 b); x3 += hi(a1 b) + lo(a2 b).
                "mulx {x2}, {x1}, [{k} + {ash}]",
                "shr {x1}, 12",
                "add {s}, {x1}",
                "add {r}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                // rdx = u << 12; the vector side gets u. r += the carry out of column i.
                "mov rdx, {s}",
                "imul rdx, [{k} + {koff}]",
                "mov {u}, rdx",
                "shr {u}, 12",
                "vpbroadcastq zmm15, {u}",
                "mov {x4}, {s}",
                "add {x4}, [{k} + {moff}]",
                "shr {x4}, 52",
                "add {r}, {x4}",
                // s = column i + 1 = r + lo(m1 u) + hi(m0 u);
                // r = column i + 2 so far = x3 + hi(m1 u) + lo(m2 u).
                "mulx {x4}, {s}, [{k} + 8]",
                "mulx {x2}, {x1}, [{k}]",
                "shr {s}, 12",
                "add {s}, {r}",
                "add {s}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r}, {x3}",
                // The vector side: low halves, shift, high halves.
                "vpmadd52luq zmm0, zmm14, zmm16",
                "vpmadd52luq zmm1, zmm14, zmm17",
                "vpmadd52luq zmm2, zmm14, zmm18",
                "vpmadd52luq zmm3, zmm14, zmm19",
                "vpmadd52luq zmm0, zmm15, zmm20",
                "vpmadd52luq zmm1, zmm15, zmm21",
                "vpmadd52luq zmm2, zmm15, zmm22",
                "vpmadd52luq zmm3, zmm15, zmm23",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm3, zmm2, 1",
                "valignq zmm3, zmm13, zmm3, 1",
                "valignq zmm5, zmm6, zmm5, 1",
                "valignq zmm6, zmm7, zmm6, 1",
                "valignq zmm7, zmm8, zmm7, 1",
                "valignq zmm8, zmm13, zmm8, 1",
                "vpmadd52huq zmm5, zmm14, zmm16",
                "vpmadd52huq zmm6, zmm14, zmm17",
                "vpmadd52huq zmm7, zmm14, zmm18",
                "vpmadd52huq zmm8, zmm14, zmm19",
                "vpmadd52huq zmm5, zmm15, zmm20",
                "vpmadd52huq zmm6, zmm15, zmm21",
                "vpmadd52huq zmm7, zmm15, zmm22",
                "vpmadd52huq zmm8, zmm15, zmm23",
                "lea {b}, [{b} + 8]",
                "dec {rows}",
                "jnz 2b",
                "vpaddq zmm0, zmm0, zmm5",
                "vpaddq zmm1, zmm1, zmm6",
                "vpaddq zmm2, zmm2, zmm7",
                "vpaddq zmm3, zmm3, zmm8",
                "vmovdqu64 [{k} + {loff}], zmm0",
                "vmovdqu64 [{k} + {loff} + 64], zmm1",
                "vmovdqu64 [{k} + {loff} + 128], zmm2",
                "vmovdqu64 [{k} + {loff} + 192], zmm3",
                "vzeroupper",
                a = in(reg) a,
                k = in(reg) k,
                b = inout(reg) b => _,
                rows = inout(reg) words => _,
                loff = const 8 * LANES,
                moff = const 8 * MASK_AT,
                koff = const 64 * 4,
                ash = const 64 * 4 + 8,
                s = out(reg) s,
                r = out(reg) _,
                u = out(reg) _,
                x1 = out(reg) _,
                x2 = out(reg) _,
                x3 = out(reg) _,
                x4 = out(reg) _,
                out("rdx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register written declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
        )
    }
    s
}

/// The kernel at 2048 bits, 5 registers a value, as [`kernel!`]'s with
/// the multiply-adds' operands in registers: `a` and the modulus are loaded
/// once per product into `zmm16`-`zmm25`, and every multiply-add reads
/// them from there. Two accumulator sets, low and high halves.
///
/// On Zen 5 a 512-bit multiply-add with a memory operand issues at one a
/// cycle, against two from registers; at this width, with 20 of them a
/// row, that and not the chain through `u` was the limit
/// (docs/CONSTANT_TIME.md, "The dual IFMA exponentiation").
///
/// Not inlined, and not generic: where the build does not enable
/// AVX-512F, `zmm16` and up are written undeclared, which Rust's `asm!`
/// cannot name there, and that is sound only in a function compiled without
/// the feature and never inlined (`ic_core::vregs` gives the argument;
/// `ic-core/tests/avx512_clobbers.rs` lists the site). Leaves `a` and the
/// modulus in those registers: [`pow_fixed`] clears them at its end, and
/// [`pow_public`] runs under `ic_core::vregs::Wipe`.
///
/// # Safety
///
/// As [`amm3`]'s, at 5 registers: the CPU must have AVX-512F, IFMA and
/// BMI2; `a` readable for 40 words; `k` laid out as [`Ctx::k`]
/// describes, readable for 41 words and at `MASK_AT`, writable for the
/// three words after those and for 40 words from `LANES`; `b` readable
/// for `words` words; and `3 <= words <= 40`.
#[inline(never)]
unsafe fn amm5(a: *const u64, b: *const u64, k: *mut u64, words: usize) -> u64 {
    let s: u64;
    // SAFETY: memory operands are `[a + 64c]` and `[k + 64c]` for `c < 5`
    // (words `0..40`), read once before the loop; `[a + 8j]` for
    // `j < 3`; `[k + 320 + 8j]` for `j < 4` (`k0`, read, and the shifted
    // words, written and then read); `[b]`, advanced one word per row for
    // `words` rows; `[k + 8 * LANES + 64c]` for `c < 5`; and
    // `[k + 8 * MASK_AT]`. Nothing is pushed. Every general register written
    // is an operand or declared clobbered; `xmm0`-`xmm15` are declared
    // clobbered, which in LLVM's model covers the `zmm0`-`zmm15` they alias,
    // and `xmm16`-`xmm25` where the build can name them (see above).
    // `vzeroupper` leaves the upper halves of `zmm0`-`zmm15` clean for
    // whatever SSE code runs next.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                // a[0..3] << 12, for the scalar side's MULX; a and the modulus into
                // zmm16-20 and zmm21-25, once, for the multiply-adds to read.
                "mov {x1}, [{a}]",
                "shl {x1}, 12",
                "mov [{k} + {ash}], {x1}",
                "mov {x1}, [{a} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 16], {x1}",
                "vmovdqu64 zmm16, [{a}]",
                "vmovdqu64 zmm17, [{a} + 64]",
                "vmovdqu64 zmm18, [{a} + 128]",
                "vmovdqu64 zmm19, [{a} + 192]",
                "vmovdqu64 zmm20, [{a} + 256]",
                "vmovdqu64 zmm21, [{k}]",
                "vmovdqu64 zmm22, [{k} + 64]",
                "vmovdqu64 zmm23, [{k} + 128]",
                "vmovdqu64 zmm24, [{k} + 192]",
                "vmovdqu64 zmm25, [{k} + 256]",
                // Low set zmm0-4, high set zmm5-9.
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm8, zmm8, zmm8",
                "vpxorq zmm9, zmm9, zmm9",
                "vpxorq zmm13, zmm13, zmm13",
                "xor {s:e}, {s:e}",
                "xor {r:e}, {r:e}",
                "2:",
                // x3 = the vector's part of column i + 2: lane 2 of each set, before
                // this row touches them.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm12, zmm0, 1",
                "vmovq {x4}, xmm12",
                "add {x3}, {x4}",
                "vextracti32x4 xmm12, zmm5, 1",
                "vmovq {x4}, xmm12",
                "add {x3}, {x4}",
                "mov rdx, [{b}]",
                "vpbroadcastq zmm14, rdx",
                // s = x0 = column i + lo(a0 b); r = column i + 1 so far,
                // plus hi(a0 b) + lo(a1 b); x3 += hi(a1 b) + lo(a2 b).
                "mulx {x2}, {x1}, [{k} + {ash}]",
                "shr {x1}, 12",
                "add {s}, {x1}",
                "add {r}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                // rdx = u << 12; the vector side gets u. r += the carry out of column i.
                "mov rdx, {s}",
                "imul rdx, [{k} + {koff}]",
                "mov {u}, rdx",
                "shr {u}, 12",
                "vpbroadcastq zmm15, {u}",
                "mov {x4}, {s}",
                "add {x4}, [{k} + {moff}]",
                "shr {x4}, 52",
                "add {r}, {x4}",
                // s = column i + 1 = r + lo(m1 u) + hi(m0 u);
                // r = column i + 2 so far = x3 + hi(m1 u) + lo(m2 u).
                "mulx {x4}, {s}, [{k} + 8]",
                "mulx {x2}, {x1}, [{k}]",
                "shr {s}, 12",
                "add {s}, {r}",
                "add {s}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r}, {x3}",
                // The vector side: low halves, shift, high halves.
                "vpmadd52luq zmm0, zmm14, zmm16",
                "vpmadd52luq zmm1, zmm14, zmm17",
                "vpmadd52luq zmm2, zmm14, zmm18",
                "vpmadd52luq zmm3, zmm14, zmm19",
                "vpmadd52luq zmm4, zmm14, zmm20",
                "vpmadd52luq zmm0, zmm15, zmm21",
                "vpmadd52luq zmm1, zmm15, zmm22",
                "vpmadd52luq zmm2, zmm15, zmm23",
                "vpmadd52luq zmm3, zmm15, zmm24",
                "vpmadd52luq zmm4, zmm15, zmm25",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm3, zmm2, 1",
                "valignq zmm3, zmm4, zmm3, 1",
                "valignq zmm4, zmm13, zmm4, 1",
                "valignq zmm5, zmm6, zmm5, 1",
                "valignq zmm6, zmm7, zmm6, 1",
                "valignq zmm7, zmm8, zmm7, 1",
                "valignq zmm8, zmm9, zmm8, 1",
                "valignq zmm9, zmm13, zmm9, 1",
                "vpmadd52huq zmm5, zmm14, zmm16",
                "vpmadd52huq zmm6, zmm14, zmm17",
                "vpmadd52huq zmm7, zmm14, zmm18",
                "vpmadd52huq zmm8, zmm14, zmm19",
                "vpmadd52huq zmm9, zmm14, zmm20",
                "vpmadd52huq zmm5, zmm15, zmm21",
                "vpmadd52huq zmm6, zmm15, zmm22",
                "vpmadd52huq zmm7, zmm15, zmm23",
                "vpmadd52huq zmm8, zmm15, zmm24",
                "vpmadd52huq zmm9, zmm15, zmm25",
                "lea {b}, [{b} + 8]",
                "dec {rows}",
                "jnz 2b",
                "vpaddq zmm0, zmm0, zmm5",
                "vpaddq zmm1, zmm1, zmm6",
                "vpaddq zmm2, zmm2, zmm7",
                "vpaddq zmm3, zmm3, zmm8",
                "vpaddq zmm4, zmm4, zmm9",
                "vmovdqu64 [{k} + {loff}], zmm0",
                "vmovdqu64 [{k} + {loff} + 64], zmm1",
                "vmovdqu64 [{k} + {loff} + 128], zmm2",
                "vmovdqu64 [{k} + {loff} + 192], zmm3",
                "vmovdqu64 [{k} + {loff} + 256], zmm4",
                "vzeroupper",
                a = in(reg) a,
                k = in(reg) k,
                b = inout(reg) b => _,
                rows = inout(reg) words => _,
                loff = const 8 * LANES,
                moff = const 8 * MASK_AT,
                koff = const 64 * 5,
                ash = const 64 * 5 + 8,
                s = out(reg) s,
                r = out(reg) _,
                u = out(reg) _,
                x1 = out(reg) _,
                x2 = out(reg) _,
                x3 = out(reg) _,
                x4 = out(reg) _,
                out("rdx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register written declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _,
        )
    }
    s
}

/// Public read-only shuffle/mask constants for [`amm3x2`]'s symmetric
/// squaring and branch-free vector carry normalisation.
#[repr(C, align(64))]
struct SqrConsts {
    /// Sliding mask for strictly upper-triangular cross-products (`j > i`):
    /// reading 8 `u64`s at byte offset `56 - 8*i` yields `0` in lanes `0..=i`
    /// and `!0` in lanes `(i + 1)..8`.
    mask: [u64; 16],
    /// `vpermi2q` indices interleaving `[lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3]`
    /// for diagonal square products `a[i]^2`.
    idx_lo: [u64; 8],
    /// `vpermi2q` indices interleaving `[lo4, hi4, lo5, hi5, lo6, hi6, lo7, hi7]`.
    idx_hi: [u64; 8],
    /// Keeps the low 4 limbs (`16..20`) of `T_lo` and clears lanes `4..8`.
    low4: [u64; 8],
    /// `[MASK; 8]` for radix-`2^52` carry normalisation.
    mask52: [u64; 8],
    /// `[1; 8]` for masked carry-in addition in carry normalisation.
    ones: [u64; 8],
}

static SQR_CONSTS: SqrConsts = SqrConsts {
    mask: [0, 0, 0, 0, 0, 0, 0, 0, !0, !0, !0, !0, !0, !0, !0, !0],
    idx_lo: [0, 8, 1, 9, 2, 10, 3, 11],
    idx_hi: [4, 12, 5, 13, 6, 14, 7, 15],
    low4: [!0, !0, !0, !0, 0, 0, 0, 0],
    mask52: [MASK; 8],
    ones: [1; 8],
};

/// The dual 1024-bit window kernel: executes one full four-bit window for both
/// CRT halves in a single call -- four consecutive symmetric squarings
/// `acc = acc^2 / R' mod m`, followed immediately by multiplication
/// `acc = acc * sel / R' mod m`, leaving normalised 52-bit limbs in both
/// `w[0].acc` and `w[1].acc`.
///
/// Each squaring computes the 40-limb symmetric product in parallel across
/// four accumulator chains (`j > i`, doubled, plus diagonal `a[i]^2`), then
/// runs 20 Montgomery reduction rows in 10 two-row steps using `m` and
/// `m << 1 lane` (`valignq ..., 2`, cutting cross-lane vector shifts and
/// scalar multiplies per row roughly in half relative to generic AMM), and
/// normalises the 20 output limbs entirely in vector registers with exact
/// generate/propagate carry lookahead (`vpcmpuq` + `kmovw` + `lea/xor` +
/// masked `vpaddq`), avoiding store-to-load forwarding stalls between steps.
///
/// The second half's operands lie at constant offsets from the first's:
/// `w[1].acc` at `a + size_of::<Work<24>>()`, `w[0].sel` immediately after
/// `w[0].acc` at `a + 192`, `w[1].sel` at `a + size_of::<Work<24>>() + 192`,
/// and `ctx[1]` at `k + size_of::<Ctx<24>>()`.
///
/// Leaves operands and intermediate values in `zmm16`-`zmm31` and `k1`, which
/// [`pow2_fixed`] clears via [`clear_vregs_dual`] at its end.
///
/// # Safety
///
/// The CPU must have AVX-512F, IFMA and BMI2. `a` must point to `w[0].acc`
/// inside a live `[Work<24>; 2]` (so `a + 192` is `w[0].sel`, `a + AW` is
/// `w[1].acc`, and `a + AW + 192` is `w[1].sel`, each 24 `u64`s with lanes
/// `20..24` zero and limbs `< 2^52`), and `k` must point to `ctx[0].k` inside
/// a live `[Ctx<24>; 2]` prepared by [`Ctx::init`].
///
/// Not inlined, and not generic: where the build does not enable AVX-512F,
/// `zmm16`-`zmm31` and `k1` are written without being declared, which Rust's
/// `asm!` cannot name there, and that is sound only in a function compiled
/// without the feature and never inlined (`ic_core::vregs` gives the argument;
/// `ic-core/tests/avx512_clobbers.rs` lists the site).
#[inline(never)]
unsafe fn amm3x2(a: *mut u64, k: *mut u64) {
    const {
        assert!(
            core::mem::offset_of!(Work<24>, sel) == core::mem::offset_of!(Work<24>, acc) + 24 * 8
        );
    }
    // SAFETY: memory operands, for each half at its offset (`aw`, `kw` for
    // the second half; zero for the first): `[a + 64c]` for `c < 3` (words
    // `0..24`), `[a + {sel_off} + 8i]` for `i < 20` (inside `Work<24>::sel`,
    // asserted above); `[k + 64c]` for `c < 3`, `[k + 192 + 8j]` for `j < 4`
    // (`k0` and `a[0..3] << 12`), and `[k + 8 * MASK_AT]`; and read-only
    // public constants in `SQR_CONSTS`. Nothing is pushed. Every general
    // register written is an operand or declared clobbered; `xmm0`-`xmm15`
    // are declared clobbered, and `xmm16`-`xmm31` plus `k1` where the build
    // enables AVX-512F (see above). `vzeroupper` cleans upper lanes before
    // returning to SSE code.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                // Load both moduli (zmm19-21, zmm25-27) and both accumulators
                // (zmm16-18, zmm22-24) once for the whole window.
                "vmovdqu64 zmm19, [{k}]",
                "vmovdqu64 zmm20, [{k} + 64]",
                "vmovdqu64 zmm21, [{k} + 128]",
                "vmovdqu64 zmm25, [{k} + {kw}]",
                "vmovdqu64 zmm26, [{k} + {kw} + 64]",
                "vmovdqu64 zmm27, [{k} + {kw} + 128]",
                "vpxorq zmm13, zmm13, zmm13",
                "vmovdqu64 zmm16, [{a}]",
                "vmovdqu64 zmm17, [{a} + 64]",
                "vmovdqu64 zmm18, [{a} + 128]",
                "vmovdqu64 zmm22, [{a} + {aw}]",
                "vmovdqu64 zmm23, [{a} + {aw} + 64]",
                "vmovdqu64 zmm24, [{a} + {aw} + 128]",

                // Four fused symmetric squarings.
                "mov {steps:e}, 4",
                "3:",
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm8, zmm8, zmm8",
                "vpxorq zmm9, zmm9, zmm9",
                "vpxorq zmm10, zmm10, zmm10",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vpxorq zmm30, zmm30, zmm30",
                // Strictly upper-triangular cross-products for i in 0..8 and i+8 in 8..16.
                "xor {x1:e}, {x1:e}",
                "mov {x2:e}, 56",
                "6:",
                "vmovdqu64 zmm11, zmmword ptr [{sc} + {x2}]",
                "vpbroadcastq zmm12, qword ptr [{a} + {x1}]",
                "vpandq zmm14, zmm16, zmm11",
                "vpmadd52luq zmm1, zmm12, zmm14",
                "vpmadd52luq zmm2, zmm12, zmm17",
                "vpmadd52luq zmm3, zmm12, zmm18",
                "vpbroadcastq zmm15, qword ptr [{a} + 64 + {x1}]",
                "vpandq zmm31, zmm17, zmm11",
                "vpmadd52luq zmm5, zmm15, zmm31",
                "vpmadd52luq zmm6, zmm15, zmm18",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm3, zmm2, 1",
                "valignq zmm3, zmm13, zmm3, 1",
                "valignq zmm4, zmm5, zmm4, 1",
                "valignq zmm5, zmm6, zmm5, 1",
                "valignq zmm6, zmm13, zmm6, 1",
                "vpmadd52huq zmm1, zmm12, zmm14",
                "vpmadd52huq zmm2, zmm12, zmm17",
                "vpmadd52huq zmm3, zmm12, zmm18",
                "vpmadd52huq zmm5, zmm15, zmm31",
                "vpmadd52huq zmm6, zmm15, zmm18",
                "vpbroadcastq zmm12, qword ptr [{a} + {aw} + {x1}]",
                "vpandq zmm14, zmm22, zmm11",
                "vpmadd52luq zmm8, zmm12, zmm14",
                "vpmadd52luq zmm9, zmm12, zmm23",
                "vpmadd52luq zmm10, zmm12, zmm24",
                "vpbroadcastq zmm15, qword ptr [{a} + {aw} + 64 + {x1}]",
                "vpandq zmm31, zmm23, zmm11",
                "vpmadd52luq zmm29, zmm15, zmm31",
                "vpmadd52luq zmm30, zmm15, zmm24",
                "valignq zmm7, zmm8, zmm7, 1",
                "valignq zmm8, zmm9, zmm8, 1",
                "valignq zmm9, zmm10, zmm9, 1",
                "valignq zmm10, zmm13, zmm10, 1",
                "valignq zmm28, zmm29, zmm28, 1",
                "valignq zmm29, zmm30, zmm29, 1",
                "valignq zmm30, zmm13, zmm30, 1",
                "vpmadd52huq zmm8, zmm12, zmm14",
                "vpmadd52huq zmm9, zmm12, zmm23",
                "vpmadd52huq zmm10, zmm12, zmm24",
                "vpmadd52huq zmm29, zmm15, zmm31",
                "vpmadd52huq zmm30, zmm15, zmm24",
                "sub {x2}, 8",
                "add {x1}, 8",
                "cmp {x1}, 64",
                "jne 6b",

                // Fold chains and add remaining top 3 rows (i = 16, 17, 18).
                "vpaddq zmm2, zmm2, zmm4",
                "vpaddq zmm3, zmm3, zmm5",
                "vpaddq zmm9, zmm9, zmm28",
                "vpaddq zmm10, zmm10, zmm29",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vmovdqu64 zmm11, zmmword ptr [{sc} + 56]",
                "vpbroadcastq zmm12, qword ptr [{a} + 128]",
                "vpbroadcastq zmm15, qword ptr [{a} + {aw} + 128]",
                "vpandq zmm14, zmm18, zmm11",
                "vpandq zmm31, zmm24, zmm11",
                "vpmadd52luq zmm4, zmm12, zmm14",
                "vpmadd52huq zmm5, zmm12, zmm14",
                "vpmadd52luq zmm28, zmm15, zmm31",
                "vpmadd52huq zmm29, zmm15, zmm31",
                "vmovdqu64 zmm11, zmmword ptr [{sc} + 48]",
                "vpbroadcastq zmm12, qword ptr [{a} + 136]",
                "vpbroadcastq zmm15, qword ptr [{a} + {aw} + 136]",
                "vpandq zmm14, zmm18, zmm11",
                "vpandq zmm31, zmm24, zmm11",
                "valignq zmm14, zmm14, zmm13, 7",
                "valignq zmm31, zmm31, zmm13, 7",
                "vpmadd52luq zmm4, zmm12, zmm14",
                "vpmadd52huq zmm5, zmm12, zmm14",
                "vpmadd52luq zmm28, zmm15, zmm31",
                "vpmadd52huq zmm29, zmm15, zmm31",
                "vmovdqu64 zmm11, zmmword ptr [{sc} + 40]",
                "vpbroadcastq zmm12, qword ptr [{a} + 144]",
                "vpbroadcastq zmm15, qword ptr [{a} + {aw} + 144]",
                "vpandq zmm14, zmm18, zmm11",
                "vpandq zmm31, zmm24, zmm11",
                "valignq zmm14, zmm14, zmm13, 6",
                "valignq zmm31, zmm31, zmm13, 6",
                "vpmadd52luq zmm4, zmm12, zmm14",
                "vpmadd52huq zmm5, zmm12, zmm14",
                "vpmadd52luq zmm28, zmm15, zmm31",
                "vpmadd52huq zmm29, zmm15, zmm31",
                "valignq zmm5, zmm5, zmm13, 7",
                "valignq zmm29, zmm29, zmm13, 7",
                "vpaddq zmm6, zmm6, zmm4",
                "vpaddq zmm6, zmm6, zmm5",
                "vpaddq zmm30, zmm30, zmm28",
                "vpaddq zmm30, zmm30, zmm29",

                // Double off-diagonal sums and add diagonal squares a[i]^2.
                "vpaddq zmm0, zmm0, zmm0",
                "vpaddq zmm1, zmm1, zmm1",
                "vpaddq zmm2, zmm2, zmm2",
                "vpaddq zmm3, zmm3, zmm3",
                "vpaddq zmm6, zmm6, zmm6",
                "vpaddq zmm7, zmm7, zmm7",
                "vpaddq zmm8, zmm8, zmm8",
                "vpaddq zmm9, zmm9, zmm9",
                "vpaddq zmm10, zmm10, zmm10",
                "vpaddq zmm30, zmm30, zmm30",
                "vmovdqa64 zmm11, zmmword ptr [{sc} + 128]",
                "vmovdqa64 zmm12, zmmword ptr [{sc} + 192]",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vpmadd52luq zmm4, zmm16, zmm16",
                "vpmadd52huq zmm5, zmm16, zmm16",
                "vpmadd52luq zmm28, zmm22, zmm22",
                "vpmadd52huq zmm29, zmm22, zmm22",
                "vmovdqa64 zmm14, zmm11",
                "vpermi2q zmm14, zmm4, zmm5",
                "vmovdqa64 zmm15, zmm12",
                "vpermi2q zmm15, zmm4, zmm5",
                "vpaddq zmm0, zmm0, zmm14",
                "vpaddq zmm1, zmm1, zmm15",
                "vmovdqa64 zmm14, zmm11",
                "vpermi2q zmm14, zmm28, zmm29",
                "vmovdqa64 zmm15, zmm12",
                "vpermi2q zmm15, zmm28, zmm29",
                "vpaddq zmm7, zmm7, zmm14",
                "vpaddq zmm8, zmm8, zmm15",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vpmadd52luq zmm4, zmm17, zmm17",
                "vpmadd52huq zmm5, zmm17, zmm17",
                "vpmadd52luq zmm28, zmm23, zmm23",
                "vpmadd52huq zmm29, zmm23, zmm23",
                "vmovdqa64 zmm14, zmm11",
                "vpermi2q zmm14, zmm4, zmm5",
                "vmovdqa64 zmm15, zmm12",
                "vpermi2q zmm15, zmm4, zmm5",
                "vpaddq zmm2, zmm2, zmm14",
                "vpaddq zmm3, zmm3, zmm15",
                "vmovdqa64 zmm14, zmm11",
                "vpermi2q zmm14, zmm28, zmm29",
                "vmovdqa64 zmm15, zmm12",
                "vpermi2q zmm15, zmm28, zmm29",
                "vpaddq zmm9, zmm9, zmm14",
                "vpaddq zmm10, zmm10, zmm15",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm28, zmm28, zmm28",
                "vpxorq zmm29, zmm29, zmm29",
                "vpmadd52luq zmm4, zmm18, zmm18",
                "vpmadd52huq zmm5, zmm18, zmm18",
                "vpmadd52luq zmm28, zmm24, zmm24",
                "vpmadd52huq zmm29, zmm24, zmm24",
                "vmovdqa64 zmm14, zmm11",
                "vpermi2q zmm14, zmm4, zmm5",
                "vmovdqa64 zmm15, zmm11",
                "vpermi2q zmm15, zmm28, zmm29",
                "vpaddq zmm6, zmm6, zmm14",
                "vpaddq zmm30, zmm30, zmm15",

                // Split 40-limb T into T_hi (zmm16-18 / zmm22-24) and T_lo (zmm0-2 / zmm7-9).
                "valignq zmm16, zmm3, zmm2, 4",
                "valignq zmm17, zmm6, zmm3, 4",
                "valignq zmm18, zmm13, zmm6, 4",
                "valignq zmm22, zmm10, zmm9, 4",
                "valignq zmm23, zmm30, zmm10, 4",
                "valignq zmm24, zmm13, zmm30, 4",
                "vmovdqa64 zmm11, zmmword ptr [{sc} + 256]",
                "vpandq zmm2, zmm2, zmm11",
                "vpandq zmm9, zmm9, zmm11",

                // m << 1 lane in zmm3-5 (half 0) and zmm28-30 (half 1) for 2-row reduction.
                "valignq zmm5, zmm21, zmm20, 7",
                "valignq zmm4, zmm20, zmm19, 7",
                "valignq zmm3, zmm19, zmm13, 7",
                "valignq zmm30, zmm27, zmm26, 7",
                "valignq zmm29, zmm26, zmm25, 7",
                "valignq zmm28, zmm25, zmm13, 7",

                "vmovq {s0}, xmm0",
                "vpextrq {r0}, xmm0, 1",
                "vmovq {s1}, xmm7",
                "vpextrq {r1}, xmm7, 1",
                // 10 iterations x 2 rows = 20 rows of Montgomery reduction.
                "mov {rows:e}, 10",
                "2:",
                // Half 0, row 2i: no valignq (hi halves go directly through m << 1).
                "vextracti32x4 xmm12, zmm0, 1",
                "vmovq {x3}, xmm12",
                "mov rdx, {s0}",
                "imul rdx, [{k} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm15, {x1}",
                "mov {x2}, {s0}",
                "add {x2}, [{k} + {moff}]",
                "shr {x2}, 52",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k}]",
                "add {r0}, {x2}",
                "mulx {x2}, {s0}, [{k} + 8]",
                "shr {s0}, 12",
                "add {s0}, {r0}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r0}, {x3}",
                "vpmadd52luq zmm0, zmm15, zmm19",
                "vpmadd52luq zmm1, zmm15, zmm20",
                "vpmadd52luq zmm2, zmm15, zmm21",
                "vpmadd52huq zmm0, zmm15, zmm3",
                "vpmadd52huq zmm1, zmm15, zmm4",
                "vpmadd52huq zmm2, zmm15, zmm5",

                // Half 1, row 2i.
                "vextracti32x4 xmm12, zmm7, 1",
                "vmovq {x3}, xmm12",
                "mov rdx, {s1}",
                "imul rdx, [{k} + {kw} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm14, {x1}",
                "mov {x2}, {s1}",
                "add {x2}, [{k} + {kw} + {moff}]",
                "shr {x2}, 52",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw}]",
                "add {r1}, {x2}",
                "mulx {x2}, {s1}, [{k} + {kw} + 8]",
                "shr {s1}, 12",
                "add {s1}, {r1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r1}, {x3}",
                "vpmadd52luq zmm7, zmm14, zmm25",
                "vpmadd52luq zmm8, zmm14, zmm26",
                "vpmadd52luq zmm9, zmm14, zmm27",
                "vpmadd52huq zmm7, zmm14, zmm28",
                "vpmadd52huq zmm8, zmm14, zmm29",
                "vpmadd52huq zmm9, zmm14, zmm30",

                // Half 0, row 2i + 1: lo halves through m << 1, shift by 2, hi halves through m.
                "vextracti32x4 xmm12, zmm0, 1",
                "vpextrq {x3}, xmm12, 1",
                "mov rdx, {s0}",
                "imul rdx, [{k} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm15, {x1}",
                "mov {x2}, {s0}",
                "add {x2}, [{k} + {moff}]",
                "shr {x2}, 52",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k}]",
                "add {r0}, {x2}",
                "mulx {x2}, {s0}, [{k} + 8]",
                "shr {s0}, 12",
                "add {s0}, {r0}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r0}, {x3}",
                "vpmadd52luq zmm0, zmm15, zmm3",
                "vpmadd52luq zmm1, zmm15, zmm4",
                "vpmadd52luq zmm2, zmm15, zmm5",
                "valignq zmm0, zmm1, zmm0, 2",
                "valignq zmm1, zmm2, zmm1, 2",
                "valignq zmm2, zmm13, zmm2, 2",
                "vpmadd52huq zmm0, zmm15, zmm19",
                "vpmadd52huq zmm1, zmm15, zmm20",
                "vpmadd52huq zmm2, zmm15, zmm21",

                // Half 1, row 2i + 1.
                "vextracti32x4 xmm12, zmm7, 1",
                "vpextrq {x3}, xmm12, 1",
                "mov rdx, {s1}",
                "imul rdx, [{k} + {kw} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm14, {x1}",
                "mov {x2}, {s1}",
                "add {x2}, [{k} + {kw} + {moff}]",
                "shr {x2}, 52",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw}]",
                "add {r1}, {x2}",
                "mulx {x2}, {s1}, [{k} + {kw} + 8]",
                "shr {s1}, 12",
                "add {s1}, {r1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r1}, {x3}",
                "vpmadd52luq zmm7, zmm14, zmm28",
                "vpmadd52luq zmm8, zmm14, zmm29",
                "vpmadd52luq zmm9, zmm14, zmm30",
                "valignq zmm7, zmm8, zmm7, 2",
                "valignq zmm8, zmm9, zmm8, 2",
                "valignq zmm9, zmm13, zmm9, 2",
                "vpmadd52huq zmm7, zmm14, zmm25",
                "vpmadd52huq zmm8, zmm14, zmm26",
                "vpmadd52huq zmm9, zmm14, zmm27",
                "dec {rows}",
                "jnz 2b",

                // Fold reduced T_lo (with exact scalar column 0) into T_hi.
                "mov {x1:e}, 1",
                "kmovw k1, {x1:e}",
                "vpbroadcastq zmm0 {{k1}}, {s0}",
                "vpbroadcastq zmm7 {{k1}}, {s1}",
                "vpaddq zmm16, zmm16, zmm0",
                "vpaddq zmm17, zmm17, zmm1",
                "vpaddq zmm18, zmm18, zmm2",
                "vpaddq zmm22, zmm22, zmm7",
                "vpaddq zmm23, zmm23, zmm8",
                "vpaddq zmm24, zmm24, zmm9",

                // Exact vector carry normalisation: pass 1 splits limbs to
                // <= MASK + 128, then exact generate/propagate carry lookahead
                // `((P + 2*G) ^ P)` resolves arbitrary-length carry chains.
                "vmovdqa64 zmm14, zmmword ptr [{sc} + 320]",
                "vmovdqa64 zmm15, zmmword ptr [{sc} + 384]",
                // Normalise half 0 (zmm16-18).
                "vpsrlq zmm3, zmm16, 52",
                "vpsrlq zmm4, zmm17, 52",
                "vpsrlq zmm5, zmm18, 52",
                "vpandq zmm16, zmm16, zmm14",
                "vpandq zmm17, zmm17, zmm14",
                "vpandq zmm18, zmm18, zmm14",
                "valignq zmm5, zmm5, zmm4, 7",
                "valignq zmm4, zmm4, zmm3, 7",
                "valignq zmm3, zmm3, zmm13, 7",
                "vpaddq zmm16, zmm16, zmm3",
                "vpaddq zmm17, zmm17, zmm4",
                "vpaddq zmm18, zmm18, zmm5",
                "vpcmpuq k1, zmm18, zmm14, 6", "kmovw {x1:e}, k1", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm17, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm16, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}",
                "vpcmpuq k1, zmm18, zmm14, 0", "kmovw {x2:e}, k1", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm17, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm16, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}",
                "lea {x1:e}, [{x2} + 2*{x1}]",
                "xor {x1:e}, {x2:e}",
                "kmovw k1, {x1:e}", "vpaddq zmm16 {{k1}}, zmm16, zmm15", "vpandq zmm16, zmm16, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm17 {{k1}}, zmm17, zmm15", "vpandq zmm17, zmm17, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm18 {{k1}}, zmm18, zmm15", "vpandq zmm18, zmm18, zmm14",
                // Normalise half 1 (zmm22-24).
                "vpsrlq zmm3, zmm22, 52",
                "vpsrlq zmm4, zmm23, 52",
                "vpsrlq zmm5, zmm24, 52",
                "vpandq zmm22, zmm22, zmm14",
                "vpandq zmm23, zmm23, zmm14",
                "vpandq zmm24, zmm24, zmm14",
                "valignq zmm5, zmm5, zmm4, 7",
                "valignq zmm4, zmm4, zmm3, 7",
                "valignq zmm3, zmm3, zmm13, 7",
                "vpaddq zmm22, zmm22, zmm3",
                "vpaddq zmm23, zmm23, zmm4",
                "vpaddq zmm24, zmm24, zmm5",
                "vpcmpuq k1, zmm24, zmm14, 6", "kmovw {x1:e}, k1", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm23, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm22, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}",
                "vpcmpuq k1, zmm24, zmm14, 0", "kmovw {x2:e}, k1", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm23, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm22, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}",
                "lea {x1:e}, [{x2} + 2*{x1}]",
                "xor {x1:e}, {x2:e}",
                "kmovw k1, {x1:e}", "vpaddq zmm22 {{k1}}, zmm22, zmm15", "vpandq zmm22, zmm22, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm23 {{k1}}, zmm23, zmm15", "vpandq zmm23, zmm23, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm24 {{k1}}, zmm24, zmm15", "vpandq zmm24, zmm24, zmm14",

                "vmovdqu64 [{a}], zmm16",
                "vmovdqu64 [{a} + 64], zmm17",
                "vmovdqu64 [{a} + 128], zmm18",
                "vmovdqu64 [{a} + {aw}], zmm22",
                "vmovdqu64 [{a} + {aw} + 64], zmm23",
                "vmovdqu64 [{a} + {aw} + 128], zmm24",
                "dec {steps}",
                "jnz 3b",

                // Multiply acc (already live in zmm16-18 / zmm22-24) by sel
                // ([a + sel_off] / [a + aw + sel_off]). Extract a[0..3] from
                // xmm16/xmm22 directly to avoid store-to-load forwarding stalls.
                "vmovq {x1}, xmm16", "shl {x1}, 12", "mov [{k} + {ash}], {x1}",
                "vpextrq {x1}, xmm16, 1", "shl {x1}, 12", "mov [{k} + {ash} + 8], {x1}",
                "vextracti32x4 xmm12, zmm16, 1", "vmovq {x1}, xmm12", "shl {x1}, 12", "mov [{k} + {ash} + 16], {x1}",
                "vmovq {x1}, xmm22", "shl {x1}, 12", "mov [{k} + {kw} + {ash}], {x1}",
                "vpextrq {x1}, xmm22, 1", "shl {x1}, 12", "mov [{k} + {kw} + {ash} + 8], {x1}",
                "vextracti32x4 xmm12, zmm22, 1", "vmovq {x1}, xmm12", "shl {x1}, 12", "mov [{k} + {kw} + {ash} + 16], {x1}",
                "lea {steps}, [{a} + {sel_off}]",
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm8, zmm8, zmm8",
                "vpxorq zmm9, zmm9, zmm9",
                "vpxorq zmm10, zmm10, zmm10",
                "vpxorq zmm11, zmm11, zmm11",
                "xor {s0:e}, {s0:e}",
                "xor {r0:e}, {r0:e}",
                "xor {s1:e}, {s1:e}",
                "xor {r1:e}, {r1:e}",
                "mov {rows:e}, 20",
                "5:",
                // Half 0 row: a*b in zmm0-2, m*u in zmm3-5.
                "vextracti32x4 xmm12, zmm0, 1",
                "vmovq {x3}, xmm12",
                "vextracti32x4 xmm12, zmm3, 1",
                "vmovq {x1}, xmm12",
                "add {x3}, {x1}",
                "mov rdx, [{steps}]",
                "vpbroadcastq zmm14, rdx",
                "mulx {x2}, {x1}, [{k} + {ash}]",
                "shr {x1}, 12",
                "add {s0}, {x1}",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r0}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s0}",
                "imul rdx, [{k} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm15, {x1}",
                "mov {x2}, {s0}",
                "add {x2}, [{k} + {moff}]",
                "shr {x2}, 52",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k}]",
                "add {r0}, {x2}",
                "mulx {x2}, {s0}, [{k} + 8]",
                "shr {s0}, 12",
                "add {s0}, {r0}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r0}, {x3}",
                "vpmadd52luq zmm0, zmm14, zmm16",
                "vpmadd52luq zmm1, zmm14, zmm17",
                "vpmadd52luq zmm2, zmm14, zmm18",
                "vpmadd52luq zmm3, zmm15, zmm19",
                "vpmadd52luq zmm4, zmm15, zmm20",
                "vpmadd52luq zmm5, zmm15, zmm21",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm13, zmm2, 1",
                "valignq zmm3, zmm4, zmm3, 1",
                "valignq zmm4, zmm5, zmm4, 1",
                "valignq zmm5, zmm13, zmm5, 1",
                "vpmadd52huq zmm0, zmm14, zmm16",
                "vpmadd52huq zmm1, zmm14, zmm17",
                "vpmadd52huq zmm2, zmm14, zmm18",
                "vpmadd52huq zmm3, zmm15, zmm19",
                "vpmadd52huq zmm4, zmm15, zmm20",
                "vpmadd52huq zmm5, zmm15, zmm21",
                // Half 1 row: a*b in zmm6-8, m*u in zmm9-11.
                "vextracti32x4 xmm12, zmm6, 1",
                "vmovq {x3}, xmm12",
                "vextracti32x4 xmm12, zmm9, 1",
                "vmovq {x1}, xmm12",
                "add {x3}, {x1}",
                "mov rdx, [{steps} + {aw}]",
                "vpbroadcastq zmm14, rdx",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash}]",
                "shr {x1}, 12",
                "add {s1}, {x1}",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r1}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s1}",
                "imul rdx, [{k} + {kw} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm15, {x1}",
                "mov {x2}, {s1}",
                "add {x2}, [{k} + {kw} + {moff}]",
                "shr {x2}, 52",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw}]",
                "add {r1}, {x2}",
                "mulx {x2}, {s1}, [{k} + {kw} + 8]",
                "shr {s1}, 12",
                "add {s1}, {r1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r1}, {x3}",
                "vpmadd52luq zmm6, zmm14, zmm22",
                "vpmadd52luq zmm7, zmm14, zmm23",
                "vpmadd52luq zmm8, zmm14, zmm24",
                "vpmadd52luq zmm9, zmm15, zmm25",
                "vpmadd52luq zmm10, zmm15, zmm26",
                "vpmadd52luq zmm11, zmm15, zmm27",
                "valignq zmm6, zmm7, zmm6, 1",
                "valignq zmm7, zmm8, zmm7, 1",
                "valignq zmm8, zmm13, zmm8, 1",
                "valignq zmm9, zmm10, zmm9, 1",
                "valignq zmm10, zmm11, zmm10, 1",
                "valignq zmm11, zmm13, zmm11, 1",
                "vpmadd52huq zmm6, zmm14, zmm22",
                "vpmadd52huq zmm7, zmm14, zmm23",
                "vpmadd52huq zmm8, zmm14, zmm24",
                "vpmadd52huq zmm9, zmm15, zmm25",
                "vpmadd52huq zmm10, zmm15, zmm26",
                "vpmadd52huq zmm11, zmm15, zmm27",
                "lea {steps}, [{steps} + 8]",
                "dec {rows}",
                "jnz 5b",

                // Fold, install exact scalar column 0, and normalise in registers.
                "vpaddq zmm0, zmm0, zmm3",
                "vpaddq zmm1, zmm1, zmm4",
                "vpaddq zmm2, zmm2, zmm5",
                "vpaddq zmm6, zmm6, zmm9",
                "vpaddq zmm7, zmm7, zmm10",
                "vpaddq zmm8, zmm8, zmm11",
                "mov {x1:e}, 1",
                "kmovw k1, {x1:e}",
                "vpbroadcastq zmm0 {{k1}}, {s0}",
                "vpbroadcastq zmm6 {{k1}}, {s1}",
                "vmovdqa64 zmm14, zmmword ptr [{sc} + 320]",
                "vmovdqa64 zmm15, zmmword ptr [{sc} + 384]",
                // Normalise half 0 (zmm0-2).
                "vpsrlq zmm3, zmm0, 52",
                "vpsrlq zmm4, zmm1, 52",
                "vpsrlq zmm5, zmm2, 52",
                "vpandq zmm0, zmm0, zmm14",
                "vpandq zmm1, zmm1, zmm14",
                "vpandq zmm2, zmm2, zmm14",
                "valignq zmm5, zmm5, zmm4, 7",
                "valignq zmm4, zmm4, zmm3, 7",
                "valignq zmm3, zmm3, zmm13, 7",
                "vpaddq zmm0, zmm0, zmm3",
                "vpaddq zmm1, zmm1, zmm4",
                "vpaddq zmm2, zmm2, zmm5",
                "vpcmpuq k1, zmm2, zmm14, 6", "kmovw {x1:e}, k1", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm1, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm0, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}",
                "vpcmpuq k1, zmm2, zmm14, 0", "kmovw {x2:e}, k1", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm1, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm0, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}",
                "lea {x1:e}, [{x2} + 2*{x1}]",
                "xor {x1:e}, {x2:e}",
                "kmovw k1, {x1:e}", "vpaddq zmm0 {{k1}}, zmm0, zmm15", "vpandq zmm0, zmm0, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm1 {{k1}}, zmm1, zmm15", "vpandq zmm1, zmm1, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm2 {{k1}}, zmm2, zmm15", "vpandq zmm2, zmm2, zmm14",
                // Normalise half 1 (zmm6-8).
                "vpsrlq zmm3, zmm6, 52",
                "vpsrlq zmm4, zmm7, 52",
                "vpsrlq zmm5, zmm8, 52",
                "vpandq zmm6, zmm6, zmm14",
                "vpandq zmm7, zmm7, zmm14",
                "vpandq zmm8, zmm8, zmm14",
                "valignq zmm5, zmm5, zmm4, 7",
                "valignq zmm4, zmm4, zmm3, 7",
                "valignq zmm3, zmm3, zmm13, 7",
                "vpaddq zmm6, zmm6, zmm3",
                "vpaddq zmm7, zmm7, zmm4",
                "vpaddq zmm8, zmm8, zmm5",
                "vpcmpuq k1, zmm8, zmm14, 6", "kmovw {x1:e}, k1", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm7, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}", "shl {x1:e}, 8",
                "vpcmpuq k1, zmm6, zmm14, 6", "kmovw {x3:e}, k1", "or {x1:e}, {x3:e}",
                "vpcmpuq k1, zmm8, zmm14, 0", "kmovw {x2:e}, k1", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm7, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}", "shl {x2:e}, 8",
                "vpcmpuq k1, zmm6, zmm14, 0", "kmovw {x3:e}, k1", "or {x2:e}, {x3:e}",
                "lea {x1:e}, [{x2} + 2*{x1}]",
                "xor {x1:e}, {x2:e}",
                "kmovw k1, {x1:e}", "vpaddq zmm6 {{k1}}, zmm6, zmm15", "vpandq zmm6, zmm6, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm7 {{k1}}, zmm7, zmm15", "vpandq zmm7, zmm7, zmm14",
                "shr {x1:e}, 8", "kmovw k1, {x1:e}", "vpaddq zmm8 {{k1}}, zmm8, zmm15", "vpandq zmm8, zmm8, zmm14",

                "vmovdqu64 [{a}], zmm0",
                "vmovdqu64 [{a} + 64], zmm1",
                "vmovdqu64 [{a} + 128], zmm2",
                "vmovdqu64 [{a} + {aw}], zmm6",
                "vmovdqu64 [{a} + {aw} + 64], zmm7",
                "vmovdqu64 [{a} + {aw} + 128], zmm8",
                "vzeroupper",
                a = in(reg) a,
                k = in(reg) k,
                sc = in(reg) &raw const SQR_CONSTS,
                steps = out(reg) _,
                rows = out(reg) _,
                aw = const core::mem::size_of::<Work<24>>(),
                kw = const core::mem::size_of::<Ctx<24>>(),
                sel_off = const 24 * 8,
                moff = const 8 * MASK_AT,
                koff = const 64 * 3,
                ash = const 64 * 3 + 8,
                s0 = out(reg) _,
                r0 = out(reg) _,
                s1 = out(reg) _,
                r1 = out(reg) _,
                x1 = out(reg) _,
                x2 = out(reg) _,
                x3 = out(reg) _,
                out("rdx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register written declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
            out("k1") _,
        )
    }
}

/// The dual kernel at 1536 bits: [`amm4`]'s product for two independent
/// operand sets in one loop, row `i` of the first and then row `i` of the
/// second, as [`amm3x2`] runs [`amm3`]'s. The second set's operands are the
/// first's at constant offsets: `a` and `b` advanced by
/// `size_of::<Work<32>>()` bytes, `k` by `size_of::<Ctx<32>>()`.
///
/// Both halves' `a` and modulus are held in registers for the whole product,
/// 16 of them, which leaves room for one accumulator set a half rather than
/// [`amm4`]'s two: the low and high halves of each row's products go into
/// the same registers. Each half's chain a row is then four multiply-adds and
/// a shift where [`amm4`]'s is two and a shift, and the two halves' chains
/// run side by side. Measured on Zen 5 against two calls of [`amm4`], under
/// load: about 1.15 times as fast a pair of rows (docs/CONSTANT_TIME.md, "The
/// dual IFMA exponentiation at 1536 and 2048 bits"). With two sets a half the
/// operands do not fit, and with either half's `a` read from memory instead
/// the pair was no faster.
///
/// Accumulators `zmm0`-`zmm3` and `zmm4`-`zmm7`; `b[i]` and `u` broadcast
/// into `zmm8` and `zmm9` for the first half, `zmm10` and `zmm11` for the
/// second; zero in `zmm13`; `a` and the modulus in `zmm16`-`zmm19` and
/// `zmm20`-`zmm23` for the first half, `zmm24`-`zmm27` and `zmm28`-`zmm31`
/// for the second.
///
/// Writes each half's output columns from `LANES` in its context, the first
/// from the scalar side, as [`Ctx::product`] leaves them for [`Ctx::take`].
/// Leaves both halves' `a` and modulus in `zmm16`-`zmm31`, which
/// [`pow2_fixed`] clears at its end ([`clear_vregs_dual`]).
///
/// # Safety
///
/// The CPU must have AVX-512F, IFMA and BMI2. For each half `h` in 0 and 1,
/// with `a_h = a + h * size_of::<Work<32>>()` and so on: `a_h` readable for
/// 32 words, `b_h` for `words` words, `k_h` laid out as [`Ctx::k`] describes
/// and readable for 33 words and at `MASK_AT`, writable for the three words
/// after those and for 32 words from `LANES`; and `3 <= words <= 32`.
///
/// Not inlined, and not generic, for the reason [`amm3x2`] gives
/// (`ic-core/tests/avx512_clobbers.rs` lists the site).
#[inline(never)]
unsafe fn amm4x2(a: *const u64, b: *const u64, k: *mut u64, words: usize) {
    // SAFETY: memory operands, for each half at its offset (`aw`, `kw` for
    // the second half; zero for the first): `[a + 64c]` for `c < 4` (words
    // `0..32`) and `[a + 8j]` for `j < 3`; `[k + 64c]` for `c < 4`;
    // `[k + 256 + 8j]` for `j < 4` (`k0`, read, and the shifted words,
    // written and then read); `[b]`, advanced one word per row for `words`
    // rows; `[k + 8 * LANES + 64c]` for `c < 4`, and its first word again for
    // the scalar column; and `[k + 8 * MASK_AT]`. Each is inside the half's
    // `Work` or `Ctx`, as the caller guarantees. Nothing is pushed. Every
    // general register written is an operand or declared clobbered;
    // `xmm0`-`xmm15` are declared clobbered, which in LLVM's model covers the
    // `zmm0`-`zmm15` they alias, and `xmm16`-`xmm31` where the build can
    // name them (see [`amm3x2`]). `vzeroupper` leaves the upper halves of
    // `zmm0`-`zmm15` clean for whatever SSE code runs next.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                // Each half's a[0..3] << 12 for its scalar side, and a and m into
                // registers for its vector side.
                "mov {x1}, [{a}]",
                "shl {x1}, 12",
                "mov [{k} + {ash}], {x1}",
                "mov {x1}, [{a} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 16], {x1}",
                "vmovdqu64 zmm16, [{a}]",
                "vmovdqu64 zmm20, [{k}]",
                "vmovdqu64 zmm17, [{a} + 64]",
                "vmovdqu64 zmm21, [{k} + 64]",
                "vmovdqu64 zmm18, [{a} + 128]",
                "vmovdqu64 zmm22, [{k} + 128]",
                "vmovdqu64 zmm19, [{a} + 192]",
                "vmovdqu64 zmm23, [{k} + 192]",
                "mov {x1}, [{a} + {aw}]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash}], {x1}",
                "mov {x1}, [{a} + {aw} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + {aw} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash} + 16], {x1}",
                "vmovdqu64 zmm24, [{a} + {aw}]",
                "vmovdqu64 zmm28, [{k} + {kw}]",
                "vmovdqu64 zmm25, [{a} + {aw} + 64]",
                "vmovdqu64 zmm29, [{k} + {kw} + 64]",
                "vmovdqu64 zmm26, [{a} + {aw} + 128]",
                "vmovdqu64 zmm30, [{k} + {kw} + 128]",
                "vmovdqu64 zmm27, [{a} + {aw} + 192]",
                "vmovdqu64 zmm31, [{k} + {kw} + 192]",
                // One accumulator set a half, and the zero for the top shift.
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm13, zmm13, zmm13",
                "xor {s0:e}, {s0:e}",
                "xor {r0:e}, {r0:e}",
                "xor {s1:e}, {s1:e}",
                "xor {r1:e}, {r1:e}",
                "2:",
                // The first half's row: amm4's scalar side, then the low halves, the
                // shift and the high halves into the one set.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm8, zmm0, 1",
                "vmovq {x4}, xmm8",
                "add {x3}, {x4}",
                "mov rdx, [{b}]",
                "vpbroadcastq zmm8, rdx",
                "mulx {x2}, {x1}, [{k} + {ash}]",
                "shr {x1}, 12",
                "add {s0}, {x1}",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r0}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s0}",
                "imul rdx, [{k} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm9, {x1}",
                "mov {x4}, {s0}",
                "add {x4}, [{k} + {moff}]",
                "shr {x4}, 52",
                "add {r0}, {x4}",
                "mulx {x4}, {s0}, [{k} + 8]",
                "mulx {x2}, {x1}, [{k}]",
                "shr {s0}, 12",
                "add {s0}, {r0}",
                "add {s0}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r0}, {x3}",
                "vpmadd52luq zmm0, zmm8, zmm16",
                "vpmadd52luq zmm1, zmm8, zmm17",
                "vpmadd52luq zmm2, zmm8, zmm18",
                "vpmadd52luq zmm3, zmm8, zmm19",
                "vpmadd52luq zmm0, zmm9, zmm20",
                "vpmadd52luq zmm1, zmm9, zmm21",
                "vpmadd52luq zmm2, zmm9, zmm22",
                "vpmadd52luq zmm3, zmm9, zmm23",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm3, zmm2, 1",
                "valignq zmm3, zmm13, zmm3, 1",
                "vpmadd52huq zmm0, zmm8, zmm16",
                "vpmadd52huq zmm1, zmm8, zmm17",
                "vpmadd52huq zmm2, zmm8, zmm18",
                "vpmadd52huq zmm3, zmm8, zmm19",
                "vpmadd52huq zmm0, zmm9, zmm20",
                "vpmadd52huq zmm1, zmm9, zmm21",
                "vpmadd52huq zmm2, zmm9, zmm22",
                "vpmadd52huq zmm3, zmm9, zmm23",
                // The second half's row, the same at its offsets.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm10, zmm4, 1",
                "vmovq {x4}, xmm10",
                "add {x3}, {x4}",
                "mov rdx, [{b} + {aw}]",
                "vpbroadcastq zmm10, rdx",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash}]",
                "shr {x1}, 12",
                "add {s1}, {x1}",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r1}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s1}",
                "imul rdx, [{k} + {kw} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm11, {x1}",
                "mov {x4}, {s1}",
                "add {x4}, [{k} + {kw} + {moff}]",
                "shr {x4}, 52",
                "add {r1}, {x4}",
                "mulx {x4}, {s1}, [{k} + {kw} + 8]",
                "mulx {x2}, {x1}, [{k} + {kw}]",
                "shr {s1}, 12",
                "add {s1}, {r1}",
                "add {s1}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + {kw} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r1}, {x3}",
                "vpmadd52luq zmm4, zmm10, zmm24",
                "vpmadd52luq zmm5, zmm10, zmm25",
                "vpmadd52luq zmm6, zmm10, zmm26",
                "vpmadd52luq zmm7, zmm10, zmm27",
                "vpmadd52luq zmm4, zmm11, zmm28",
                "vpmadd52luq zmm5, zmm11, zmm29",
                "vpmadd52luq zmm6, zmm11, zmm30",
                "vpmadd52luq zmm7, zmm11, zmm31",
                "valignq zmm4, zmm5, zmm4, 1",
                "valignq zmm5, zmm6, zmm5, 1",
                "valignq zmm6, zmm7, zmm6, 1",
                "valignq zmm7, zmm13, zmm7, 1",
                "vpmadd52huq zmm4, zmm10, zmm24",
                "vpmadd52huq zmm5, zmm10, zmm25",
                "vpmadd52huq zmm6, zmm10, zmm26",
                "vpmadd52huq zmm7, zmm10, zmm27",
                "vpmadd52huq zmm4, zmm11, zmm28",
                "vpmadd52huq zmm5, zmm11, zmm29",
                "vpmadd52huq zmm6, zmm11, zmm30",
                "vpmadd52huq zmm7, zmm11, zmm31",
                "lea {b}, [{b} + 8]",
                "dec {rows}",
                "jnz 2b",
                // Each half's columns, then its scalar column 0 over the first.
                "vmovdqu64 [{k} + {loff}], zmm0",
                "vmovdqu64 [{k} + {loff} + 64], zmm1",
                "vmovdqu64 [{k} + {loff} + 128], zmm2",
                "vmovdqu64 [{k} + {loff} + 192], zmm3",
                "vmovdqu64 [{k} + {kw} + {loff}], zmm4",
                "vmovdqu64 [{k} + {kw} + {loff} + 64], zmm5",
                "vmovdqu64 [{k} + {kw} + {loff} + 128], zmm6",
                "vmovdqu64 [{k} + {kw} + {loff} + 192], zmm7",
                "mov [{k} + {loff}], {s0}",
                "mov [{k} + {kw} + {loff}], {s1}",
                "vzeroupper",
                a = in(reg) a,
                k = in(reg) k,
                b = inout(reg) b => _,
                rows = inout(reg) words => _,
                aw = const core::mem::size_of::<Work<32>>(),
                kw = const core::mem::size_of::<Ctx<32>>(),
                loff = const 8 * LANES,
                moff = const 8 * MASK_AT,
                koff = const 64 * 4,
                ash = const 64 * 4 + 8,
                s0 = out(reg) _,
                r0 = out(reg) _,
                s1 = out(reg) _,
                r1 = out(reg) _,
                x1 = out(reg) _,
                x2 = out(reg) _,
                x3 = out(reg) _,
                x4 = out(reg) _,
                out("rdx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register written declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
        )
    }
}

/// The dual kernel at 2048 bits: [`amm5`]'s product for two independent
/// operand sets in one loop, row `i` of the first and then row `i` of the
/// second, as [`amm3x2`] runs [`amm3`]'s. The second set's operands are the
/// first's at constant offsets: `a` and `b` advanced by
/// `size_of::<Work<40>>()` bytes, `k` by `size_of::<Ctx<40>>()`.
///
/// Both halves' `a` and modulus are held in registers for the whole product,
/// 20 of them, which leaves room for one accumulator set a half rather than
/// [`amm5`]'s two: the low and high halves of each row's products go into
/// the same registers. Each half's chain a row is then four multiply-adds and
/// a shift where [`amm5`]'s is two and a shift, and the two halves' chains
/// run side by side. Measured on Zen 5 against two calls of [`amm5`], under
/// load: about 1.15 times as fast a pair of rows (docs/CONSTANT_TIME.md, "The
/// dual IFMA exponentiation at 1536 and 2048 bits"). With two sets a half the
/// operands do not fit, and with either half's `a` read from memory instead
/// the pair was no faster.
///
/// Accumulators `zmm0`-`zmm4` and `zmm5`-`zmm9`; `b[i]` and `u` broadcast
/// into `zmm10` and `zmm11`, each half in turn; `a` and the modulus in
/// `zmm12`-`zmm16` and `zmm17`-`zmm21` for the first half, `zmm22`-`zmm26`
/// and `zmm27`-`zmm31` for the second. That is all 32, so the top
/// register's lane shift takes its zero from a mask, `k1 = 0x7f` with
/// zeroing, rather than from a zero register.
///
/// Writes each half's output columns from `LANES` in its context, the first
/// from the scalar side, as [`Ctx::product`] leaves them for [`Ctx::take`].
/// Leaves both halves' `a` and modulus in `zmm12`-`zmm31`, and `0x7f` in `k1`, which
/// [`pow2_fixed`] clears at its end ([`clear_vregs_dual`]).
///
/// # Safety
///
/// The CPU must have AVX-512F, IFMA and BMI2. For each half `h` in 0 and 1,
/// with `a_h = a + h * size_of::<Work<40>>()` and so on: `a_h` readable for
/// 40 words, `b_h` for `words` words, `k_h` laid out as [`Ctx::k`] describes
/// and readable for 41 words and at `MASK_AT`, writable for the three words
/// after those and for 40 words from `LANES`; and `3 <= words <= 40`.
///
/// Not inlined, and not generic, for the reason [`amm3x2`] gives
/// (`ic-core/tests/avx512_clobbers.rs` lists the site).
#[inline(never)]
unsafe fn amm5x2(a: *const u64, b: *const u64, k: *mut u64, words: usize) {
    // SAFETY: memory operands, for each half at its offset (`aw`, `kw` for
    // the second half; zero for the first): `[a + 64c]` for `c < 5` (words
    // `0..40`) and `[a + 8j]` for `j < 3`; `[k + 64c]` for `c < 5`;
    // `[k + 320 + 8j]` for `j < 4` (`k0`, read, and the shifted words,
    // written and then read); `[b]`, advanced one word per row for `words`
    // rows; `[k + 8 * LANES + 64c]` for `c < 5`, and its first word again for
    // the scalar column; and `[k + 8 * MASK_AT]`. Each is inside the half's
    // `Work` or `Ctx`, as the caller guarantees. Nothing is pushed. Every
    // general register written is an operand or declared clobbered;
    // `xmm0`-`xmm15` are declared clobbered, which in LLVM's model covers the
    // `zmm0`-`zmm15` they alias, and `xmm16`-`xmm31` and `k1` where the build can
    // name them (see [`amm3x2`]). `vzeroupper` leaves the upper halves of
    // `zmm0`-`zmm15` clean for whatever SSE code runs next.
    macro_rules! run {
        ($($more:tt)*) => {
            asm!(
                // Each half's a[0..3] << 12 for its scalar side, and a and m into
                // registers for its vector side.
                "mov {x1}, [{a}]",
                "shl {x1}, 12",
                "mov [{k} + {ash}], {x1}",
                "mov {x1}, [{a} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {ash} + 16], {x1}",
                "vmovdqu64 zmm12, [{a}]",
                "vmovdqu64 zmm17, [{k}]",
                "vmovdqu64 zmm13, [{a} + 64]",
                "vmovdqu64 zmm18, [{k} + 64]",
                "vmovdqu64 zmm14, [{a} + 128]",
                "vmovdqu64 zmm19, [{k} + 128]",
                "vmovdqu64 zmm15, [{a} + 192]",
                "vmovdqu64 zmm20, [{k} + 192]",
                "vmovdqu64 zmm16, [{a} + 256]",
                "vmovdqu64 zmm21, [{k} + 256]",
                "mov {x1}, [{a} + {aw}]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash}], {x1}",
                "mov {x1}, [{a} + {aw} + 8]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash} + 8], {x1}",
                "mov {x1}, [{a} + {aw} + 16]",
                "shl {x1}, 12",
                "mov [{k} + {kw} + {ash} + 16], {x1}",
                "vmovdqu64 zmm22, [{a} + {aw}]",
                "vmovdqu64 zmm27, [{k} + {kw}]",
                "vmovdqu64 zmm23, [{a} + {aw} + 64]",
                "vmovdqu64 zmm28, [{k} + {kw} + 64]",
                "vmovdqu64 zmm24, [{a} + {aw} + 128]",
                "vmovdqu64 zmm29, [{k} + {kw} + 128]",
                "vmovdqu64 zmm25, [{a} + {aw} + 192]",
                "vmovdqu64 zmm30, [{k} + {kw} + 192]",
                "vmovdqu64 zmm26, [{a} + {aw} + 256]",
                "vmovdqu64 zmm31, [{k} + {kw} + 256]",
                // One accumulator set a half; the top shift zeroes its last lane through k1.
                "vpxorq zmm0, zmm0, zmm0",
                "vpxorq zmm1, zmm1, zmm1",
                "vpxorq zmm2, zmm2, zmm2",
                "vpxorq zmm3, zmm3, zmm3",
                "vpxorq zmm4, zmm4, zmm4",
                "vpxorq zmm5, zmm5, zmm5",
                "vpxorq zmm6, zmm6, zmm6",
                "vpxorq zmm7, zmm7, zmm7",
                "vpxorq zmm8, zmm8, zmm8",
                "vpxorq zmm9, zmm9, zmm9",
                "mov {x1:e}, 0x7f",
                "kmovw k1, {x1:e}",
                "xor {s0:e}, {s0:e}",
                "xor {r0:e}, {r0:e}",
                "xor {s1:e}, {s1:e}",
                "xor {r1:e}, {r1:e}",
                "2:",
                // The first half's row: amm5's scalar side, then the low halves, the
                // shift and the high halves into the one set.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm10, zmm0, 1",
                "vmovq {x4}, xmm10",
                "add {x3}, {x4}",
                "mov rdx, [{b}]",
                "vpbroadcastq zmm10, rdx",
                "mulx {x2}, {x1}, [{k} + {ash}]",
                "shr {x1}, 12",
                "add {s0}, {x1}",
                "add {r0}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r0}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s0}",
                "imul rdx, [{k} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm11, {x1}",
                "mov {x4}, {s0}",
                "add {x4}, [{k} + {moff}]",
                "shr {x4}, 52",
                "add {r0}, {x4}",
                "mulx {x4}, {s0}, [{k} + 8]",
                "mulx {x2}, {x1}, [{k}]",
                "shr {s0}, 12",
                "add {s0}, {r0}",
                "add {s0}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r0}, {x3}",
                "vpmadd52luq zmm0, zmm10, zmm12",
                "vpmadd52luq zmm1, zmm10, zmm13",
                "vpmadd52luq zmm2, zmm10, zmm14",
                "vpmadd52luq zmm3, zmm10, zmm15",
                "vpmadd52luq zmm4, zmm10, zmm16",
                "vpmadd52luq zmm0, zmm11, zmm17",
                "vpmadd52luq zmm1, zmm11, zmm18",
                "vpmadd52luq zmm2, zmm11, zmm19",
                "vpmadd52luq zmm3, zmm11, zmm20",
                "vpmadd52luq zmm4, zmm11, zmm21",
                "valignq zmm0, zmm1, zmm0, 1",
                "valignq zmm1, zmm2, zmm1, 1",
                "valignq zmm2, zmm3, zmm2, 1",
                "valignq zmm3, zmm4, zmm3, 1",
                "valignq zmm4{{k1}}{{z}}, zmm4, zmm4, 1",
                "vpmadd52huq zmm0, zmm10, zmm12",
                "vpmadd52huq zmm1, zmm10, zmm13",
                "vpmadd52huq zmm2, zmm10, zmm14",
                "vpmadd52huq zmm3, zmm10, zmm15",
                "vpmadd52huq zmm4, zmm10, zmm16",
                "vpmadd52huq zmm0, zmm11, zmm17",
                "vpmadd52huq zmm1, zmm11, zmm18",
                "vpmadd52huq zmm2, zmm11, zmm19",
                "vpmadd52huq zmm3, zmm11, zmm20",
                "vpmadd52huq zmm4, zmm11, zmm21",
                // The second half's row, the same at its offsets.
                "xor {x3:e}, {x3:e}",
                "vextracti32x4 xmm10, zmm5, 1",
                "vmovq {x4}, xmm10",
                "add {x3}, {x4}",
                "mov rdx, [{b} + {aw}]",
                "vpbroadcastq zmm10, rdx",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash}]",
                "shr {x1}, 12",
                "add {s1}, {x1}",
                "add {r1}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 8]",
                "shr {x1}, 12",
                "add {r1}, {x1}",
                "add {x3}, {x2}",
                "mulx {x2}, {x1}, [{k} + {kw} + {ash} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov rdx, {s1}",
                "imul rdx, [{k} + {kw} + {koff}]",
                "mov {x1}, rdx",
                "shr {x1}, 12",
                "vpbroadcastq zmm11, {x1}",
                "mov {x4}, {s1}",
                "add {x4}, [{k} + {kw} + {moff}]",
                "shr {x4}, 52",
                "add {r1}, {x4}",
                "mulx {x4}, {s1}, [{k} + {kw} + 8]",
                "mulx {x2}, {x1}, [{k} + {kw}]",
                "shr {s1}, 12",
                "add {s1}, {r1}",
                "add {s1}, {x2}",
                "add {x3}, {x4}",
                "mulx {x2}, {x1}, [{k} + {kw} + 16]",
                "shr {x1}, 12",
                "add {x3}, {x1}",
                "mov {r1}, {x3}",
                "vpmadd52luq zmm5, zmm10, zmm22",
                "vpmadd52luq zmm6, zmm10, zmm23",
                "vpmadd52luq zmm7, zmm10, zmm24",
                "vpmadd52luq zmm8, zmm10, zmm25",
                "vpmadd52luq zmm9, zmm10, zmm26",
                "vpmadd52luq zmm5, zmm11, zmm27",
                "vpmadd52luq zmm6, zmm11, zmm28",
                "vpmadd52luq zmm7, zmm11, zmm29",
                "vpmadd52luq zmm8, zmm11, zmm30",
                "vpmadd52luq zmm9, zmm11, zmm31",
                "valignq zmm5, zmm6, zmm5, 1",
                "valignq zmm6, zmm7, zmm6, 1",
                "valignq zmm7, zmm8, zmm7, 1",
                "valignq zmm8, zmm9, zmm8, 1",
                "valignq zmm9{{k1}}{{z}}, zmm9, zmm9, 1",
                "vpmadd52huq zmm5, zmm10, zmm22",
                "vpmadd52huq zmm6, zmm10, zmm23",
                "vpmadd52huq zmm7, zmm10, zmm24",
                "vpmadd52huq zmm8, zmm10, zmm25",
                "vpmadd52huq zmm9, zmm10, zmm26",
                "vpmadd52huq zmm5, zmm11, zmm27",
                "vpmadd52huq zmm6, zmm11, zmm28",
                "vpmadd52huq zmm7, zmm11, zmm29",
                "vpmadd52huq zmm8, zmm11, zmm30",
                "vpmadd52huq zmm9, zmm11, zmm31",
                "lea {b}, [{b} + 8]",
                "dec {rows}",
                "jnz 2b",
                // Each half's columns, then its scalar column 0 over the first.
                "vmovdqu64 [{k} + {loff}], zmm0",
                "vmovdqu64 [{k} + {loff} + 64], zmm1",
                "vmovdqu64 [{k} + {loff} + 128], zmm2",
                "vmovdqu64 [{k} + {loff} + 192], zmm3",
                "vmovdqu64 [{k} + {loff} + 256], zmm4",
                "vmovdqu64 [{k} + {kw} + {loff}], zmm5",
                "vmovdqu64 [{k} + {kw} + {loff} + 64], zmm6",
                "vmovdqu64 [{k} + {kw} + {loff} + 128], zmm7",
                "vmovdqu64 [{k} + {kw} + {loff} + 192], zmm8",
                "vmovdqu64 [{k} + {kw} + {loff} + 256], zmm9",
                "mov [{k} + {loff}], {s0}",
                "mov [{k} + {kw} + {loff}], {s1}",
                "vzeroupper",
                a = in(reg) a,
                k = in(reg) k,
                b = inout(reg) b => _,
                rows = inout(reg) words => _,
                aw = const core::mem::size_of::<Work<40>>(),
                kw = const core::mem::size_of::<Ctx<40>>(),
                loff = const 8 * LANES,
                moff = const 8 * MASK_AT,
                koff = const 64 * 5,
                ash = const 64 * 5 + 8,
                s0 = out(reg) _,
                r0 = out(reg) _,
                s1 = out(reg) _,
                r1 = out(reg) _,
                x1 = out(reg) _,
                x2 = out(reg) _,
                x3 = out(reg) _,
                x4 = out(reg) _,
                out("rdx") _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                $($more)*
                options(nostack),
            )
        };
    }
    #[cfg(not(target_feature = "avx512f"))]
    // SAFETY: as above.
    unsafe {
        run!()
    }
    #[cfg(target_feature = "avx512f")]
    // SAFETY: as above, with every register written declared.
    unsafe {
        run!(
            out("xmm16") _, out("xmm17") _, out("xmm18") _, out("xmm19") _,
            out("xmm20") _, out("xmm21") _, out("xmm22") _, out("xmm23") _,
            out("xmm24") _, out("xmm25") _, out("xmm26") _, out("xmm27") _,
            out("xmm28") _, out("xmm29") _, out("xmm30") _, out("xmm31") _,
            out("k1") _,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent schoolbook radix-2^52 almost-Montgomery product for 1024-bit
    /// moduli (`W = 20`), used as an oracle for [`amm3x2`].
    fn ref_amm20(a: &[u64; 24], b: &[u64; 24], m: &[u64; 24], k0: u64) -> [u64; 24] {
        let mut t = [0u128; 24];
        for &bi in &b[..20] {
            let bi = u128::from(bi);
            for (j, &aj) in a[..20].iter().enumerate() {
                let p = u128::from(aj) * bi;
                t[j] += p & u128::from(MASK);
                t[j + 1] += p >> 52;
            }
            let u = ((t[0] as u64).wrapping_mul(k0)) & MASK;
            let uu = u128::from(u);
            for (j, &mj) in m[..20].iter().enumerate() {
                let p = u128::from(mj) * uu;
                t[j] += p & u128::from(MASK);
                t[j + 1] += p >> 52;
            }
            assert_eq!(t[0] & u128::from(MASK), 0);
            let c = t[0] >> 52;
            for j in 0..23 {
                t[j] = t[j + 1];
            }
            t[23] = 0;
            t[0] += c;
        }
        let mut out = [0u64; 24];
        let mut carry = 0u128;
        for j in 0..24 {
            let v = t[j] + carry;
            out[j] = (v as u64) & MASK;
            carry = v >> 52;
        }
        assert_eq!(carry, 0);
        out
    }

    fn mod_inv_neg_52(m0: u64) -> u64 {
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
        }
        inv.wrapping_neg() & MASK
    }

    fn check_select<const N: usize>() {
        let mut table = [[0u64; N]; 16];
        for (e, row) in table.iter_mut().enumerate() {
            for (j, slot) in row.iter_mut().enumerate() {
                *slot = ((e as u64 + 1) << 40) ^ ((j as u64 + 1) * 0x0001_0003_0005_0007) & MASK;
            }
        }
        for digit in 0..16u64 {
            let mut out = [0xDEAD_BEEF_CAFE_BABEu64; N];
            // SAFETY: caller checked `available()`, which guarantees AVX-512F.
            unsafe { select(&table, digit, &mut out) };
            assert_eq!(out, table[digit as usize], "N={N} digit={digit}");
        }
    }

    #[test]
    fn select_avx512_matches_every_digit_at_all_widths() {
        if !available() {
            return;
        }
        let _wipe = ic_core::vregs::Wipe::new();
        check_select::<24>();
        check_select::<32>();
        check_select::<40>();
    }

    #[test]
    fn amm3x2_matches_schoolbook_amm_including_worst_case_carries() {
        if !available() {
            return;
        }
        let _wipe = ic_core::vregs::Wipe::new();
        let _mcdt = ic_core::mcdt::Guard::enter();

        let make_pair = |seed: u64, all_mask: bool| {
            let mut m = [[0u64; 24]; 2];
            let mut k0 = [0u64; 2];
            let mut ctx = [
                Ctx::<24> {
                    k: [const { MaybeUninit::uninit() }; CTX_WORDS],
                },
                Ctx::<24> {
                    k: [const { MaybeUninit::uninit() }; CTX_WORDS],
                },
            ];
            let mut w = [
                Work::<24> {
                    table: [[0u64; 24]; 16],
                    acc: [0u64; 24],
                    sel: [0u64; 24],
                    unit: [0u64; 24],
                    wide: [0u64; 24],
                    spare: [0u64; 24],
                    exp: [0u64; MAX_LIMBS],
                },
                Work::<24> {
                    table: [[0u64; 24]; 16],
                    acc: [0u64; 24],
                    sel: [0u64; 24],
                    unit: [0u64; 24],
                    wide: [0u64; 24],
                    spare: [0u64; 24],
                    exp: [0u64; MAX_LIMBS],
                },
            ];
            for h in 0..2 {
                if all_mask {
                    for i in 0..19 {
                        m[h][i] = MASK;
                        w[h].acc[i] = MASK;
                        w[h].sel[i] = MASK;
                    }
                    m[h][19] = (1 << 36) - 1;
                    w[h].acc[19] = (1 << 36) - 1;
                    w[h].sel[19] = (1 << 36) - 1;
                    if h == 1 {
                        // Force a distinct all-ones-minus-2 modulus and carry-heavy operands.
                        m[h][0] = MASK - 2;
                        w[h].acc[0] = MASK - 1;
                    }
                } else {
                    for i in 0..20 {
                        let s = seed.wrapping_add((h as u64) * 97 + (i as u64) * 31);
                        m[h][i] = (0x000a_bcde_f123_4567u64 ^ s.wrapping_mul(0x9e37_79b9)) & MASK;
                        w[h].acc[i] =
                            (0x0001_2345_6789_abcdu64 ^ s.wrapping_mul(0x517c_c1b7)) & MASK;
                        w[h].sel[i] =
                            (0x0009_8765_4321_fedcu64 ^ s.wrapping_mul(0x85eb_ca6b)) & MASK;
                    }
                    m[h][19] = (m[h][19] & ((1 << 36) - 1)) | (1 << 35);
                    m[h][0] |= 1;
                    w[h].acc[19] &= (1 << 36) - 1;
                    w[h].sel[19] &= (1 << 36) - 1;
                }
                k0[h] = mod_inv_neg_52(m[h][0]);
                for i in 0..24 {
                    ctx[h].k[i].write(m[h][i]);
                }
                ctx[h].k[24].write(k0[h] << 12);
                ctx[h].k[MASK_AT].write(MASK);
            }
            (m, k0, ctx, w)
        };

        // 1. 40 chained windows on general operands.
        let (m, k0, mut ctx, mut w) = make_pair(1, false);
        let mut expected = [w[0].acc, w[1].acc];
        for step in 0..40u64 {
            for h in 0..2 {
                w[h].sel[0] = (w[h].sel[0].wrapping_add(step * 17 + 1)) & MASK;
                for _ in 0..4 {
                    expected[h] = ref_amm20(&expected[h], &expected[h], &m[h], k0[h]);
                }
                expected[h] = ref_amm20(&expected[h], &w[h].sel, &m[h], k0[h]);
            }
            window2_24(&mut ctx, &mut w);
            assert_eq!(w[0].acc, expected[0], "half 0 mismatch at step {step}");
            assert_eq!(w[1].acc, expected[1], "half 1 mismatch at step {step}");
        }

        // 2. Worst-case all-MASK limbs (exercises full carry propagation in vec_norm3).
        let (m, k0, mut ctx, mut w) = make_pair(0, true);
        let mut expected = [w[0].acc, w[1].acc];
        for step in 0..20 {
            for h in 0..2 {
                for _ in 0..4 {
                    expected[h] = ref_amm20(&expected[h], &expected[h], &m[h], k0[h]);
                }
                expected[h] = ref_amm20(&expected[h], &w[h].sel, &m[h], k0[h]);
            }
            window2_24(&mut ctx, &mut w);
            assert_eq!(w[0].acc, expected[0], "all-MASK half 0 mismatch at {step}");
            assert_eq!(w[1].acc, expected[1], "all-MASK half 1 mismatch at {step}");
        }

        // 3. Constructed 17-limb carry-cascade case in `vec_norm3`:
        // m = 2^1024 - 1 (all 19 low limbs == MASK) and a = 2^494 + 2^520 gives
        // u19 = 1 + 2^27, leaving lanes 1..18 of the unnormalised sum at MASK
        // while lane 0 carries +1 into lane 1 (`G[1]=1, P[2..18]=1`), forcing
        // the carry-lookahead `(P + 2*G) ^ P` to propagate across zmm0->zmm1->zmm2.
        let (mut m, mut k0, mut ctx, mut w) = make_pair(0, true);
        for h in 0..2 {
            m[h] = [MASK; 24];
            m[h][19] = (1 << 36) - 1;
            for slot in &mut m[h][20..] {
                *slot = 0;
            }
            k0[h] = mod_inv_neg_52(m[h][0]);
            for i in 0..24 {
                ctx[h].k[i].write(m[h][i]);
            }
            ctx[h].k[24].write(k0[h] << 12);
            ctx[h].k[MASK_AT].write(MASK);
            w[h].acc = [0u64; 24];
            w[h].acc[9] = 1 << 26;
            w[h].acc[10] = 1;
            w[h].sel = [0u64; 24];
            w[h].sel[0] = 1;
            w[h].sel[19] = 1;
        }
        let mut expected = [w[0].acc, w[1].acc];
        for h in 0..2 {
            for _ in 0..4 {
                expected[h] = ref_amm20(&expected[h], &expected[h], &m[h], k0[h]);
            }
            expected[h] = ref_amm20(&expected[h], &w[h].sel, &m[h], k0[h]);
        }
        window2_24(&mut ctx, &mut w);
        assert_eq!(w[0].acc, expected[0], "carry-cascade half 0 mismatch");
        assert_eq!(w[1].acc, expected[1], "carry-cascade half 1 mismatch");

        // 3b. Same 18-limb carry cascade in the final multiply stage's `vec_norm3`:
        // With m = 2^1024 - 1, R' mod m = 2^16 is the Montgomery identity, so
        // acc = 2^16 stays 2^16 through all 4 squarings; multiplying by
        // sel = 2^972 + 2^1024 (< 2^1025) produces acc * sel = 2^988 + 2^1040,
        // giving u19 = 1 and T_hi[0] = 1 right before the final `vec_norm3`.
        for wh in &mut w {
            wh.acc = [0u64; 24];
            wh.acc[0] = 1 << 16;
            wh.sel = [0u64; 24];
            // 972 = 18 * 52 + 36; 1024 = 19 * 52 + 36.
            wh.sel[18] = 1 << 36;
            wh.sel[19] = 1 << 36;
        }
        let mut expected = [w[0].acc, w[1].acc];
        for h in 0..2 {
            for _ in 0..4 {
                expected[h] = ref_amm20(&expected[h], &expected[h], &m[h], k0[h]);
            }
            expected[h] = ref_amm20(&expected[h], &w[h].sel, &m[h], k0[h]);
        }
        window2_24(&mut ctx, &mut w);
        assert_eq!(w[0].acc, expected[0], "mul carry-cascade half 0 mismatch");
        assert_eq!(w[1].acc, expected[1], "mul carry-cascade half 1 mismatch");

        // 4. Zero and unit operands.
        let (m, k0, mut ctx, mut w) = make_pair(7, false);
        w[0].acc = [0u64; 24];
        w[0].sel = [0u64; 24];
        w[1].acc = [0u64; 24];
        w[1].acc[0] = 1;
        w[1].sel = [0u64; 24];
        w[1].sel[0] = 1;
        let mut expected = [w[0].acc, w[1].acc];
        for h in 0..2 {
            for _ in 0..4 {
                expected[h] = ref_amm20(&expected[h], &expected[h], &m[h], k0[h]);
            }
            expected[h] = ref_amm20(&expected[h], &w[h].sel, &m[h], k0[h]);
        }
        window2_24(&mut ctx, &mut w);
        assert_eq!(w[0].acc, expected[0], "zero operand mismatch");
        assert_eq!(w[1].acc, expected[1], "unit operand mismatch");

        // SAFETY: AVX-512F, as checked by `available()`.
        unsafe { clear_vregs_dual() };
    }

    #[test]
    fn pow2_1024_edge_cases_match_single_pow() {
        if !available() {
            return;
        }
        let mut n0 = Uint::ZERO;
        let mut n1 = Uint::ZERO;
        for i in 0..16 {
            n0.0[i] = 0x1234_5678_9abc_def0u64.wrapping_mul((i as u64) + 1) | 1;
            n1.0[i] = 0xfedc_ba98_7654_3210u64.wrapping_mul((i as u64) + 3) | 1;
        }
        n0.0[15] |= 1 << 63;
        n1.0[15] |= 1 << 63;
        let m0 = Modulus::new(n0).unwrap();
        let m1 = Modulus::new(n1).unwrap();

        let mut max_base0 = n0;
        max_base0.0[0] -= 1;
        let mut max_base1 = n1;
        max_base1.0[0] -= 1;

        let mut all_ones = Uint::ZERO;
        for w in &mut all_ones.0[..17] {
            *w = u64::MAX;
        }
        let mut exp_one = Uint::ZERO;
        exp_one.0[0] = 1;
        let mut exp_15 = Uint::ZERO;
        exp_15.0[0] = 15;

        let cases: [(&Uint, &Uint, &Uint, &Uint, usize); 5] = [
            (&Uint::ZERO, &exp_one, &Uint::ZERO, &exp_one, 1),
            (&exp_one, &max_base1, &exp_15, &all_ones, 4),
            (&max_base0, &max_base1, &all_ones, &exp_15, 5),
            (&max_base0, &exp_15, &all_ones, &all_ones, 1024),
            (&max_base0, &max_base1, &all_ones, &all_ones, 1088),
        ];
        for (idx, &(b0, b1, e0, e1, bits)) in cases.iter().enumerate() {
            let mut got0 = Uint::ZERO;
            let mut got1 = Uint::ZERO;
            assert!(pow2_into(
                [&m0, &m1],
                [b0, b1],
                [e0, e1],
                bits,
                [&mut got0, &mut got1]
            ));
            let mut want0 = Uint::ZERO;
            let mut want1 = Uint::ZERO;
            assert!(pow_into(&m0, b0, e0, bits, &mut want0));
            assert!(pow_into(&m1, b1, e1, bits, &mut want1));
            assert_eq!(got0, want0, "case {idx} half 0");
            assert_eq!(got1, want1, "case {idx} half 1");
        }
    }
}
