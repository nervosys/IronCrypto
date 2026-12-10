//! P-256 and P-384 scalar multiplication on AVX-512 IFMA.
//!
//! # Why
//!
//! On the MULX/ADX path a field multiplication is one carry chain through
//! the integer multiplier, and a point doubling's multiplications mostly
//! wait on one another. `VPMADD52LUQ`/`VPMADD52HUQ` multiply four 52-bit
//! lanes at once, and the point formulas have independent multiplications to
//! fill them: a doubling's are four rounds of at most four, an addition's
//! five rounds of at most four. So here a round of a formula is one vector
//! multiplication, four field elements to a `ymm` register, and a whole
//! formula is one `asm!` block, generated with its schedule and register
//! allocation by `scripts/gen_nist_ifma.py` (`super::ifma_kernels`), whose
//! notes say how the limbs are bounded and how the emitted code is checked.
//!
//! Where a computation is many independent additions -- `k * G` over the
//! generator's table -- the lanes hold four accumulators instead, a
//! coordinate to a vector, and every lane runs the same formula
//! ([`table_mul`]).
//!
//! # Representation
//!
//! P-256 is five limbs of 52 bits, Montgomery with R = 2^260; P-384 is eight
//! limbs of 48 bits, plain, reduced by p's own shape. A lane vector is
//! [`Lanes`]: limb `k` of the four lanes in one register's worth of words. A
//! Jacobian point is `(X, Y, Z)` in lanes 0 to 2. Points cross from the
//! `Fp` form (`super::point::Point`) through the `from_fp` kernel and back
//! through `to_fp`, which multiply by a constant that moves between the two
//! forms; the result is reduced below p here, by masked subtraction.
//!
//! # What runs here
//!
//! The three scalar multiplications that dominate ECDH and ECDSA signing,
//! each the same algorithm as its `Fp` counterpart, with the same argument
//! for which additions may be incomplete:
//!
//! - [`mul_scalar`] for [`Point::mul_scalar`]: ECDH from key bytes. Five-bit
//!   signed windows over sixteen Jacobian multiples, built here.
//! - [`comb_mul`] for `gentable::Comb::mul`: ECDH with a prepared key. Its
//!   affine windows stay in the `Fp` form and are read with the existing
//!   masked scan; the mixed addition converts the entry in its first round.
//! - [`table_mul`] for `gentable::mul`: `k * G` in signing, four digits at a
//!   time.
//!
//! The additions that must be complete -- where an accumulator could equal
//! the entry added -- are made in the `Fp` form by `Point::add`, after
//! converting back: one per multiplication on P-256 and P-384 (one per tooth
//! for the comb).
//!
//! # Constant time
//!
//! The kernels are fixed instruction sequences. Everything a digit decides
//! is a mask: the window entry by a masked scan over every entry, its sign,
//! whether it is zero and whether the accumulator is still the identity by
//! masks the kernels apply with `VPBLENDVB`. The loops run over public
//! counts. The accumulator's being the identity is tracked from the digits
//! rather than tested on `Z`: in [`mul_scalar`], before digit `i` it is
//! `32 S` times the point, `S` the integer the digits above spell, which is
//! zero exactly when every digit above is (`|d| <= 16 < 32`); and below the
//! complete position no addition cancels to the identity, by the argument on
//! [`Point::mul_scalar`]. The others are argued where they are.
//!
//! Kernels read the output of the one before where it was written: the
//! buffers alternate ([`Pair`]) rather than being copied, because a copy is
//! a store at a width the next kernel's loads do not forward from. The
//! working state is wiped before return.

use ic_core::ct::Choice;
use ic_core::Zeroize;

use super::arith::{select_ct, Encoded, Field, ScanMasks, Secret};
use super::gentable::{
    comb_span, digit_count, signed_digits_into, AffineWindow, ENTRIES, MAX_DIGITS_W, TEETH, WIDTH,
};
use super::ifma_kernels as k;
use super::point::{AffinePoint, Curve, Point};

/// Proof that this CPU runs the kernels: AVX2, AVX-512F, -DQ, -VL and IFMA,
/// with the OS saving their state. Only [`Ifma::get`] makes one.
#[derive(Clone, Copy)]
pub(crate) struct Ifma(());

impl Ifma {
    /// The token, where `crate::avx512` says yes; never under
    /// `--cfg ic_no_avx512`.
    #[inline]
    pub(crate) fn get() -> Option<Ifma> {
        if crate::avx512::ifma() {
            Some(Ifma(()))
        } else {
            None
        }
    }
}

/// Four field elements, limb `k` of each lane at `self.0[k]`. `pub` only so
/// that `ct_probes` can name it.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct Lanes<const L: usize>([[u64; 4]; L]);

/// Spill space for a kernel.
#[repr(C, align(32))]
pub(crate) struct Spill<const N: usize>([u64; N]);

/// What a lane vector needs to be for the code below.
pub(crate) trait Vector: Copy {
    /// All limbs zero.
    fn zero() -> Self;
    /// Lane `lane` set to `limbs`.
    fn set(&mut self, lane: usize, limbs: &[u64]);
    /// Lane `lane`'s limbs into `out`.
    fn get(&self, lane: usize, out: &mut [u64]);
    /// Every word.
    fn words_mut(&mut self) -> &mut [u64];
    /// The first word, for a kernel.
    fn ptr(&self) -> *const u64;
    /// The first word, for a kernel.
    fn mut_ptr(&mut self) -> *mut u64;
    /// The OR over `w` of each entry masked by its mask, into `out`: a table
    /// scan, every entry read.
    /// # Safety
    ///
    /// The CPU must have AVX2.
    unsafe fn scan(w: &[Self; ENTRIES], masks: &[u64; ENTRIES], out: &mut Self);
}

impl<const L: usize> Vector for Lanes<L> {
    fn zero() -> Self {
        Lanes([[0; 4]; L])
    }
    fn set(&mut self, lane: usize, limbs: &[u64]) {
        for (row, x) in self.0.iter_mut().zip(limbs) {
            row[lane] = *x;
        }
    }
    fn get(&self, lane: usize, out: &mut [u64]) {
        for (row, x) in self.0.iter().zip(out.iter_mut()) {
            *x = row[lane];
        }
    }
    fn words_mut(&mut self) -> &mut [u64] {
        self.0.as_flattened_mut()
    }
    fn ptr(&self) -> *const u64 {
        self.0.as_ptr().cast()
    }
    fn mut_ptr(&mut self) -> *mut u64 {
        self.0.as_mut_ptr().cast()
    }
    /// # Safety
    ///
    /// As [`Vector::scan`]: the CPU must support AVX2.
    unsafe fn scan(w: &[Self; ENTRIES], masks: &[u64; ENTRIES], out: &mut Self) {
        // SAFETY: the caller guarantees AVX2.
        #[cfg(target_feature = "sse2")]
        unsafe {
            scan_avx2(w, masks, out)
        }
        // A target without SSE2 registers cannot enable AVX2 (rustc 1.100,
        // `x86_softfloat_sse`); `Ifma::get` never grants a token there, so
        // this is never reached, and is the same masked OR a word at a time.
        #[cfg(not(target_feature = "sse2"))]
        for (entry, &m) in w.iter().zip(masks) {
            for (o, row) in out.0.iter_mut().zip(entry.0.iter()) {
                for (a, &x) in o.iter_mut().zip(row) {
                    *a |= x & m;
                }
            }
        }
    }
}

/// [`Vector::scan`] in AVX2: per entry, one broadcast of its mask and an AND
/// and an OR per limb register. Masks and data only: no branch, and every
/// address is the table's, entry by entry.
///
/// # Safety
///
/// The CPU must have AVX2. Its only caller is `Lanes::scan`, which receives an `Ifma`
/// token, and `Ifma::get` grants one only where AVX2 was detected. Each row is 32-byte
/// aligned, being four words of an `align(32)` `Lanes`.
#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2<const L: usize>(
    w: &[Lanes<L>; ENTRIES],
    masks: &[u64; ENTRIES],
    out: &mut Lanes<L>,
) {
    use core::arch::x86_64::*;
    let mut acc = [_mm256_setzero_si256(); L];
    for (entry, &m) in w.iter().zip(masks) {
        let mv = _mm256_set1_epi64x(m as i64);
        for (a, row) in acc.iter_mut().zip(entry.0.iter()) {
            // SAFETY: `row` is four words of a 32-byte-aligned `Lanes`.
            let x = unsafe { _mm256_load_si256(row.as_ptr().cast()) };
            // An add, not an OR: the masks are one-hot or all zero, so at
            // most one term is non-zero and the two agree. `vpaddq` is an
            // integer instruction that Intel's Data Operand Independent
            // Timing list covers; with an OR and an AND alone LLVM chose
            // `vandps` and `vorps`, which it does not.
            *a = _mm256_add_epi64(*a, _mm256_and_si256(x, mv));
        }
    }
    for (row, a) in out.0.iter_mut().zip(acc) {
        // SAFETY: as above, written.
        unsafe { _mm256_store_si256(row.as_mut_ptr().cast(), a) };
    }
}

/// What a kernel's spill space needs to be.
pub(crate) trait Scratch {
    /// Zeroed.
    fn zero() -> Self;
    /// The first word, for a kernel.
    fn mut_ptr(&mut self) -> *mut u64;
    /// Every word.
    fn words_mut(&mut self) -> &mut [u64];
}

impl<const N: usize> Scratch for Spill<N> {
    fn zero() -> Self {
        Spill([0; N])
    }
    fn mut_ptr(&mut self) -> *mut u64 {
        self.0.as_mut_ptr()
    }
    fn words_mut(&mut self) -> &mut [u64] {
        &mut self.0
    }
}

/// A generated kernel: inputs through `a` and `b`, masks through `m`, the
/// result through `o`, spills through `t`.
pub(crate) type Kernel = unsafe fn(*const u64, *const u64, *const u64, *mut u64, *mut u64);

/// A curve with kernels: the generated ones, and the conversions between
/// their limbs and the `Fp` form.
///
/// # Safety
///
/// Implementations promise that each kernel is the curve's own from
/// `super::ifma_kernels`, and that `V` and `S` are as wide as those kernels
/// read and write: `V` four lanes of `LIMBS` limbs, `S` the curve's spill
/// words. The calls below rely on it.
pub(crate) unsafe trait LaneCurve: Curve {
    /// A lane vector.
    type V: Vector;
    /// A kernel's spill space.
    type S: Scratch;
    /// Limbs per element.
    const LIMBS: usize;
    /// One doubling, `(X, Y, Z)` in lanes 0 to 2.
    const DOUBLE: Kernel;
    /// One addition of two such points, under three masks.
    const ADD: Kernel;
    /// One mixed addition of an affine point in the `Fp` form.
    const MADD: Kernel;
    /// Four mixed additions, a coordinate to a vector, masks a lane to a
    /// vector. Only the generator table, which needs `std`, uses it.
    #[cfg(feature = "std")]
    const MADD4: Kernel;
    /// A Jacobian point in the `Fp` form into lanes.
    const FROM_FP: Kernel;
    /// Lanes back to the `Fp` form, not yet below p.
    const TO_FP: Kernel;
    /// The same for four points, a coordinate to a vector.
    #[cfg(feature = "std")]
    const TO_FP4: Kernel;
    /// `x`'s `Fp` form, as limbs, into `out`.
    fn to_limbs(x: &Self::Field, out: &mut [u64]);
    /// The `Fp` element `limbs` stand for in the `Fp` form, reduced below p.
    fn from_limbs(limbs: &[u64]) -> Self::Field;
    /// Optional curve-specific fast path for [`mul_scalar_unguarded`].
    #[inline(always)]
    fn mul_scalar_override(
        _t: Ifma,
        _p: &Point<Self>,
        _scalar: &Self::Scalar,
    ) -> Option<Point<Self>> {
        None
    }
    /// Optional curve-specific fast path for [`joint_vartime`].
    #[cfg(feature = "std")]
    #[inline(always)]
    fn joint_vartime_override(
        _t: Ifma,
        _g: &[AffinePoint<Self>],
        _p: &Point<Self>,
        _g_events: &[(u16, i16)],
        _q_events: &[(u16, i16)],
    ) -> Option<Option<Point<Self>>> {
        None
    }
}

/// Masks for the kernels that take three words: negate the operand, the
/// operand is the identity (keep the accumulator), the accumulator is the
/// identity.
type Masks = [u64; 3];

const NONE: Masks = [0; 3];

/// `N` lane vectors twice over: a kernel reads one set and writes the other,
/// which the next one reads. Which set is current is a count of kernels
/// run, so public; it is used as an index, not tested.
struct Pair<V: Vector, const N: usize> {
    v: [[V; N]; 2],
    cur: usize,
}

impl<V: Vector, const N: usize> Pair<V, N> {
    fn new() -> Self {
        Pair {
            v: [[V::zero(); N]; 2],
            cur: 0,
        }
    }

    fn cur(&self) -> &[V; N] {
        &self.v[self.cur & 1]
    }

    /// The current set's first word and the other's, for a kernel from one
    /// into the other; the other becomes current.
    fn step(&mut self) -> (*const u64, *mut u64) {
        let i = self.cur & 1;
        let base = self.v.as_mut_ptr();
        self.cur ^= 1;
        // `[V; N]` is `N` lane vectors end to end, so its address is its
        // first vector's first word. `i` and `i ^ 1` are 0 and 1.
        (
            base.wrapping_add(i).cast_const().cast(),
            base.wrapping_add(i ^ 1).cast(),
        )
    }

    /// Like [`step`], for a fused `count`-iteration kernel that reads `a`,
    /// writes `o`, and swaps `a` and `o` after each iteration (`count >= 1`).
    fn step_n(&mut self, count: usize) -> (*mut u64, *mut u64) {
        let i = self.cur & 1;
        let base = self.v.as_mut_ptr();
        self.cur ^= count & 1;
        (base.wrapping_add(i).cast(), base.wrapping_add(i ^ 1).cast())
    }

    /// One loop over the vectors of both sets as one slice, rather than a
    /// flattened iterator: nothing here is secret but the words, yet `flatten`
    /// compiled to a loop over pointers that tests the inner iterator's
    /// state (`testq; je`, `cmpq; jne`, `jmp` back), branches on addresses
    /// that `scripts/check-ct.py` cannot tell from branches on values, in
    /// a body it reads whole (`ct_p256_ifma_mul_scalar`). The same stores.
    /// Two other forms passed the audit and measured slower in a fat-LTO
    /// build: nested loops (P-384's ECDSA signing on IFMA, about 15%) and
    /// one loop per set (P-256's ECDH on IFMA, about 40%); this one
    /// measured at parity (docs/CONSTANT_TIME.md, "The NIST curves' whole
    /// multiplications, probed").
    fn wipe(&mut self) {
        for v in self.v.as_flattened_mut() {
            v.words_mut().zeroize();
        }
    }
}

/// Run a kernel. `b` may be null where the kernel reads no `b`.
///
/// # Safety
///
/// `f` must be one of `C`'s kernels; `a` and `b` must point to as many
/// whole lane vectors as it reads through them, `o` to as many as it
/// writes, `m` to as many words as it reads, and `o` must not overlap the
/// others.
#[inline(always)]
unsafe fn run<C: LaneCurve>(
    _: Ifma,
    f: Kernel,
    a: *const u64,
    b: *const u64,
    m: &[u64],
    o: *mut u64,
    s: &mut C::S,
) {
    // SAFETY: the caller's contract, with the token for the CPU and `s` the
    // curve's spill space.
    unsafe { f(a, b, m.as_ptr(), o, s.mut_ptr()) }
}

/// Held for a whole multiplication ([`mul_scalar`], [`comb_mul`],
/// [`table_mul`]): [`clear_vectors`] when it is dropped, after every kernel
/// the multiplication ran. Declared first, so it is dropped last, on every
/// way out.
///
/// Once per multiplication rather than after each kernel: after each, P-384
/// ECDH measured about 2.5 percent slower (some 450 kernel calls, each
/// paying for a `vzeroall`), and a value a kernel leaves is overwritten by
/// the next kernel's or cleared here, with nothing but this module's code
/// running in between. The test build counts the drops (`cleared_probe`).
struct Cleared(Ifma);

impl Drop for Cleared {
    fn drop(&mut self) {
        clear_vectors(self.0);
        #[cfg(test)]
        cleared_probe::record();
    }
}

/// Test-only count of [`Cleared`] drops on this thread.
#[cfg(test)]
pub(crate) mod cleared_probe {
    use core::cell::Cell;

    std::thread_local! {
        static DROPS: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn record() {
        DROPS.with(|c| c.set(c.get() + 1));
    }

    /// The drops so far, after zeroing the count.
    pub(crate) fn take() -> usize {
        DROPS.with(|c| c.replace(0))
    }
}

/// `vzeroall`: zero `ymm0`..`ymm15` (and the `zmm` registers they are the
/// low halves of), where the kernels left their working values.
///
/// The kernels are generated (`ifma_kernels`) and end with `vzeroupper`,
/// which leaves the low 128 bits of each register as the kernel left them:
/// limbs of secret-derived coordinates. [`Cleared`] runs this at the end of
/// each multiplication. Nothing is live in vector registers across it (it
/// declares all sixteen clobbered), so the compiler loses nothing it relied
/// on. Hardening, not a fix: nothing reads a dead register, but a later
/// disclosure (a context switch's saved state in a core dump, a speculative
/// read) should find zeros. `scripts/check-ct.py` checks, on the probes,
/// that it zeroes every register the kernels name. Done here rather than in
/// the generated kernels, which `scripts/gen_nist_ifma.py` writes.
#[inline(always)]
fn clear_vectors(_: Ifma) {
    // SAFETY: the token says the CPU has AVX, which `vzeroall` needs.
    unsafe { clear_vectors_unchecked() }
}

/// [`clear_vectors`] without the token.
///
/// # Safety
///
/// The CPU must support AVX (`vzeroall`). It touches no memory and no flags,
/// and every register it writes is declared clobbered.
#[inline(always)]
unsafe fn clear_vectors_unchecked() {
    // SAFETY: the caller guarantees AVX; see the function's contract.
    unsafe {
        core::arch::asm!(
            "vzeroall",
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// A point into lanes.
fn load<C: LaneCurve>(t: Ifma, p: &Point<C>, s: &mut C::S) -> C::V {
    let mut j = C::V::zero();
    let mut limbs = [0u64; 8];
    for (lane, x) in [p.x(), p.y(), p.z()].iter().enumerate() {
        C::to_limbs(x, &mut limbs);
        j.set(lane, &limbs[..C::LIMBS]);
    }
    let mut o = C::V::zero();
    // SAFETY: one lane vector in, one out.
    unsafe {
        run::<C>(
            t,
            C::FROM_FP,
            j.ptr(),
            core::ptr::null(),
            &NONE,
            o.mut_ptr(),
            s,
        )
    };
    j.words_mut().zeroize();
    o
}

/// Lanes back to a point.
fn store<C: LaneCurve>(t: Ifma, v: &C::V, s: &mut C::S) -> Point<C> {
    let mut o = C::V::zero();
    // SAFETY: one lane vector in, one out.
    unsafe {
        run::<C>(
            t,
            C::TO_FP,
            v.ptr(),
            core::ptr::null(),
            &NONE,
            o.mut_ptr(),
            s,
        )
    };
    let mut limbs = [0u64; 8];
    let mut c = [C::Field::ZERO; 3];
    for (lane, x) in c.iter_mut().enumerate() {
        o.get(lane, &mut limbs[..C::LIMBS]);
        *x = C::from_limbs(&limbs[..C::LIMBS]);
    }
    o.words_mut().zeroize();
    limbs.zeroize();
    Point::from_coordinates(c[0], c[1], c[2])
}

/// `|digit|` times the window's base, by a masked scan over every entry, and
/// the digit's masks: negative, zero. A zero digit reads all zeros.
///
/// # Safety
///
/// The CPU must have AVX2.
unsafe fn select<V: Vector>(w: &[V; ENTRIES], digit: i8, out: &mut V) -> (u64, u64) {
    let negative = u64::from((digit as u8) >> 7);
    let magnitude = ((digit as i16 ^ (digit as i16 >> 7)) - (digit as i16 >> 7)) as u32;
    {
        // Wiped where they are as the block ends (`ScanMasks`).
        let mut masks = ScanMasks::<ENTRIES>::zeroed();
        masks.set(magnitude, 1);
        // SAFETY: the caller guarantees AVX2.
        unsafe { V::scan(w, masks.get(), out) };
    }
    (negative.wrapping_neg(), zero_mask(digit))
}

/// All ones when `digit` is zero.
fn zero_mask(digit: i8) -> u64 {
    (u64::from(digit as u8).wrapping_sub(1) >> 63).wrapping_neg()
}

/// `WIDTH` doublings of the current accumulator.
fn doublings<C: LaneCurve>(t: Ifma, acc: &mut Pair<C::V, 1>, s: &mut C::S) {
    for _ in 0..WIDTH {
        let (a, o) = acc.step();
        // SAFETY: one lane vector of one set in, one of the other out.
        unsafe { run::<C>(t, C::DOUBLE, a, core::ptr::null(), &NONE, o, s) };
    }
}

/// `scalar * p`, as [`Point::mul_scalar`]: the same digits, window and
/// additions, with the same argument for the incomplete ones, in lanes.
pub(crate) fn mul_scalar<C: LaneCurve>(t: Ifma, p: &Point<C>, scalar: &C::Scalar) -> Point<C> {
    let _cleared = Cleared(t);
    // Intel's MCDT mitigation: the kernels' `vpmadd52luq`, `vpmadd52huq`
    // and `vpmullq` are on its list. Dropped before `_cleared`.
    let _mcdt = ic_core::mcdt::Guard::enter();
    mul_scalar_unguarded(t, p, scalar)
}

/// [`mul_scalar`] inside its guards: what the `ct_p256_ifma_mul_scalar`
/// and `ct_p384_ifma_mul_scalar` probes read, with the vector clear but not
/// the MCDT guard, whose two branches are on the CPU's `MCDT_NO` and on
/// MXCSR as the caller left it, neither of them an input of this. The
/// same code: `mul_scalar` is the guards and this, inlined, its locals
/// dropped before the guards as they were.
#[inline(always)]
fn mul_scalar_unguarded<C: LaneCurve>(t: Ifma, p: &Point<C>, scalar: &C::Scalar) -> Point<C> {
    if let Some(r) = C::mul_scalar_override(t, p, scalar) {
        return r;
    }
    // The scalar, as bytes and as digits, wiped as this returns (`Secret`).
    let bytes = Secret::new(Encoded(scalar.to_bytes()));
    let mut digits = Secret::new([0i8; MAX_DIGITS_W]);
    signed_digits_into(bytes.as_ref(), WIDTH, &mut digits);
    let n = digit_count(bytes.as_ref().len(), WIDTH);
    let mut s = C::S::zero();
    let base = load(t, p, &mut s);

    // 1..=16 times the base, as `gentable::Window::new`: entry `2j - 1` is
    // entry `j - 1` doubled, entry `2j` that plus the base -- never equal
    // inputs, since the base has prime order above 16.
    let mut w = [C::V::zero(); ENTRIES];
    w[0] = base;
    for j in 1..ENTRIES / 2 {
        let (done, rest) = w.split_at_mut(2 * j - 1);
        // SAFETY: lane vectors of the window, distinct.
        unsafe {
            run::<C>(
                t,
                C::DOUBLE,
                done[j - 1].ptr(),
                core::ptr::null(),
                &NONE,
                rest[0].mut_ptr(),
                &mut s,
            );
            run::<C>(
                t,
                C::ADD,
                rest[0].ptr(),
                base.ptr(),
                &NONE,
                rest[1].mut_ptr(),
                &mut s,
            );
        }
    }
    let (done, rest) = w.split_at_mut(ENTRIES - 1);
    // SAFETY: as above.
    unsafe {
        run::<C>(
            t,
            C::DOUBLE,
            done[ENTRIES / 2 - 1].ptr(),
            core::ptr::null(),
            &NONE,
            rest[0].mut_ptr(),
            &mut s,
        );
    }

    let mut acc = Pair::<C::V, 1>::new();
    // The top digit: the accumulator is the identity, so the addition
    // returns the entry (mask 2).
    let mut e = C::V::zero();
    // SAFETY: `t` proves AVX2.
    let (neg, zero) = unsafe { select(&w, digits[n - 1], &mut e) };
    let (a, o) = acc.step();
    // SAFETY: one lane vector of each set, the entry another.
    unsafe { run::<C>(t, C::ADD, a, e.ptr(), &[neg, zero, u64::MAX], o, &mut s) };
    // All ones while every digit added so far was zero.
    let mut acc_inf = zero;
    for i in (1..n - 1).rev() {
        // The scan first: it does not depend on the accumulator, so the core
        // can run it beside the doublings.
        // SAFETY: `t` proves AVX2.
        let (neg, zero) = unsafe { select(&w, digits[i], &mut e) };
        doublings::<C>(t, &mut acc, &mut s);
        let (a, o) = acc.step();
        // SAFETY: as above.
        unsafe { run::<C>(t, C::ADD, a, e.ptr(), &[neg, zero, acc_inf], o, &mut s) };
        acc_inf &= zero;
    }
    doublings::<C>(t, &mut acc, &mut s);

    // The last addition is the complete one, in the `Fp` form. The last
    // entry in a guarded slot, wiped as this returns (`Secret`): it is the
    // last digit's multiple of the base.
    let mut sum = store(t, &acc.cur()[0], &mut s);
    Point::cmov(
        &mut sum,
        &Point::identity(),
        Choice::from_u8((acc_inf & 1) as u8),
    );
    // SAFETY: `t` proves AVX2.
    let (neg, _) = unsafe { select(&w, digits[0], &mut e) };
    let mut entry = Secret::new(store(t, &e, &mut s));
    // The sign behind a register barrier before it is widened, and the mask
    // after, as `Field::cmov` builds one from a `Choice`.
    let sign = ic_core::ct::value_barrier((neg & 1) as u8);
    entry.negate_y_masked(ic_core::ct::value_barrier(u64::from(sign).wrapping_neg()));
    let mut out = sum.add(&entry);
    // A base at infinity: every multiple of it is.
    Point::cmov(&mut out, &Point::identity(), p.is_identity());

    e.words_mut().zeroize();
    for v in w.iter_mut() {
        v.words_mut().zeroize();
    }
    acc.wipe();
    s.words_mut().zeroize();
    out
}

/// An affine point in the `Fp` form into lanes 0 and 1, as `MADD` reads it.
fn operand<C: LaneCurve>(x: &C::Field, y: &C::Field, q: &mut C::V) {
    let mut limbs = [0u64; 8];
    C::to_limbs(x, &mut limbs);
    q.set(0, &limbs[..C::LIMBS]);
    C::to_limbs(y, &mut limbs);
    q.set(1, &limbs[..C::LIMBS]);
    limbs.zeroize();
}

/// `scalar * Q` over a prepared key's windows, as `gentable::Comb::mul`:
/// the same digits and order, five doublings per step and one mixed
/// addition per digit in lanes, until the steps whose additions must be
/// complete, which are made in the `Fp` form -- on P-256 and P-384 the last
/// step's four. The accumulator starts as the identity; as in `mul_scalar`
/// that is tracked from the digits, and `Comb::mul`'s argument is that no
/// incomplete addition meets equal or opposite points.
pub(crate) fn comb_mul<C: LaneCurve>(
    t: Ifma,
    windows: &[AffineWindow<C, ENTRIES>; TEETH],
    scalar: &C::Scalar,
) -> Point<C> {
    let _cleared = Cleared(t);
    // Intel's MCDT mitigation: the kernels' `vpmadd52luq`, `vpmadd52huq`
    // and `vpmullq` are on its list. Dropped before `_cleared`.
    let _mcdt = ic_core::mcdt::Guard::enter();
    // The scalar, as bytes and as digits, wiped as this returns (`Secret`).
    let bytes = Secret::new(Encoded(scalar.to_bytes()));
    let mut digits = Secret::new([0i8; MAX_DIGITS_W]);
    signed_digits_into(bytes.as_ref(), WIDTH, &mut digits);
    let n = digit_count(C::SCALAR_BYTES, WIDTH);
    let m = comb_span::<C>();
    // Steps `j` at or below this one add completely: `5 (n - j)` reaches the
    // order's width. Public, from the curve.
    let last = (0..m)
        .rev()
        .find(|&j| WIDTH * (n - j) >= C::ORDER_BITS)
        .unwrap_or(0);
    let mut s = C::S::zero();
    let mut acc = Pair::<C::V, 1>::new();
    let mut q = C::V::zero();
    // Each digit's entry, which the scan writes into.
    let mut entry = AffinePoint {
        x: C::Field::ZERO,
        y: C::Field::ZERO,
    };
    let mut acc_inf = u64::MAX;
    for j in (last + 1..m).rev() {
        if j + 1 < m {
            doublings::<C>(t, &mut acc, &mut s);
        }
        for (c, window) in windows.iter().enumerate() {
            let i = c * m + j;
            if i >= n {
                // Past the top digit: a public position.
                continue;
            }
            window.select_into(digits[i], &mut entry);
            operand::<C>(&entry.x, &entry.y, &mut q);
            let zero = zero_mask(digits[i]);
            let (a, o) = acc.step();
            // SAFETY: one lane vector of each set, the operand another.
            unsafe { run::<C>(t, C::MADD, a, q.ptr(), &[0, zero, acc_inf], o, &mut s) };
            acc_inf &= zero;
        }
    }
    // The doublings before the first complete step, in lanes; then the
    // rest in the `Fp` form.
    if last + 1 < m {
        doublings::<C>(t, &mut acc, &mut s);
    }
    let mut p = store(t, &acc.cur()[0], &mut s);
    Point::cmov(
        &mut p,
        &Point::identity(),
        Choice::from_u8((acc_inf & 1) as u8),
    );
    for j in (0..=last).rev() {
        if j < last {
            for _ in 0..WIDTH {
                p = p.double();
            }
        }
        for (c, window) in windows.iter().enumerate() {
            let i = c * m + j;
            if i < n {
                p = window.add_to(&p, digits[i], true, &mut entry);
            }
        }
    }
    q.words_mut().zeroize();
    entry.x.wipe();
    entry.y.wipe();
    acc.wipe();
    s.words_mut().zeroize();
    p
}

/// `scalar * G` over the generator's table, as `gentable::mul`, in four
/// accumulators at once: digit `i` goes to accumulator `i % 4`, and one
/// `MADD4` adds four digits' entries to the four, one per lane, every lane
/// the same formula. The windows whose additions must be complete are added
/// in the `Fp` form at the end.
///
/// # Why four accumulators may still use the incomplete addition
///
/// `gentable::mul`'s argument holds lane by lane: before digit `i` is added,
/// accumulator `i % 4` is `L * G` with `L` a sum of `d_j 2^(w j)` over some
/// of the digits below `i`, so `|L| < 2^(w i) / 1.8` still, and the entry is
/// `d_i 2^(w i) G`. Below the complete windows the two differ as integers,
/// and by less than `n`, so they are different points, and `L + d_i 2^(w i)`
/// is not zero either, so no addition cancels to the identity unseen. The
/// four sums are over disjoint sets of digits: two of them are equal, or
/// opposite, only if a signed-digit sum over distinct positions, below `n` in
/// magnitude, is zero -- only if both are the identity, which the addition
/// handles. So they are combined with `Point::add_unequal`.
#[cfg(feature = "std")]
pub(crate) fn table_mul<C: LaneCurve, const E: usize>(
    t: Ifma,
    windows: &super::gentable::Windows<C, E>,
    scalar: &C::Scalar,
) -> Point<C> {
    let _cleared = Cleared(t);
    // Intel's MCDT mitigation: the kernels' `vpmadd52luq`, `vpmadd52huq`
    // and `vpmullq` are on its list. Dropped before `_cleared`.
    let _mcdt = ic_core::mcdt::Guard::enter();
    let window = |i| super::gentable::window(windows, i);
    let width = super::gentable::width::<E>();
    // The scalar, as bytes and as digits, wiped as this returns (`Secret`).
    let bytes = Secret::new(Encoded(scalar.to_bytes()));
    let mut digits = Secret::new([0i8; MAX_DIGITS_W]);
    signed_digits_into(bytes.as_ref(), width, &mut digits);
    let n = digit_count(bytes.as_ref().len(), width);
    // The first window whose addition must be complete. Public, from the
    // curve and the width.
    let first_complete = (0..n)
        .find(|&i| width * (i + 1) >= C::ORDER_BITS)
        .unwrap_or(n);
    let mut s = C::S::zero();
    let mut acc = Pair::<C::V, 3>::new();
    let mut q = [C::V::zero(); 2];
    let mut acc_inf = [u64::MAX; 4];
    let mut limbs = [0u64; 8];
    // Each digit's entry, which the scan writes into.
    let mut entry = AffinePoint {
        x: C::Field::ZERO,
        y: C::Field::ZERO,
    };
    for start in (0..first_complete).step_by(4) {
        // Masks a lane to a vector: negate (never: the table's scan already
        // negates), keep the accumulator, the accumulator is the identity.
        let mut masks = [[0u64; 4]; 3];
        for (lane, inf) in acc_inf.iter_mut().enumerate() {
            let i = start + lane;
            let keep = if i < first_complete {
                window(i).select_into(digits[i], &mut entry);
                C::to_limbs(&entry.x, &mut limbs);
                q[0].set(lane, &limbs[..C::LIMBS]);
                C::to_limbs(&entry.y, &mut limbs);
                q[1].set(lane, &limbs[..C::LIMBS]);
                zero_mask(digits[i])
            } else {
                // Past the last incomplete window: a public position.
                u64::MAX
            };
            masks[1][lane] = keep;
            masks[2][lane] = *inf;
            *inf &= keep;
        }
        let (a, o) = acc.step();
        // SAFETY: three lane vectors of each set, two of operands, and the
        // twelve words of masks the kernel reads.
        unsafe {
            run::<C>(
                t,
                C::MADD4,
                a,
                q.as_ptr().cast(),
                masks.as_flattened(),
                o,
                &mut s,
            )
        };
    }
    // The four accumulators to the `Fp` form, and summed.
    let mut f = [C::V::zero(); 3];
    // SAFETY: three lane vectors in, three out.
    unsafe {
        run::<C>(
            t,
            C::TO_FP4,
            acc.cur().as_ptr().cast(),
            core::ptr::null(),
            &NONE,
            f.as_mut_ptr().cast(),
            &mut s,
        )
    };
    let mut parts = [Point::<C>::identity(); 4];
    for (lane, (p, inf)) in parts.iter_mut().zip(acc_inf).enumerate() {
        let mut c = [C::Field::ZERO; 3];
        for (x, v) in c.iter_mut().zip(f.iter()) {
            v.get(lane, &mut limbs[..C::LIMBS]);
            *x = C::from_limbs(&limbs[..C::LIMBS]);
        }
        *p = Point::from_coordinates(c[0], c[1], c[2]);
        Point::cmov(p, &Point::identity(), Choice::from_u8((inf & 1) as u8));
    }
    let mut sum = parts[0]
        .add_unequal(&parts[1])
        .add_unequal(&parts[2].add_unequal(&parts[3]));
    for (i, digit) in digits.iter().enumerate().take(n).skip(first_complete) {
        sum = window(i).add_to(&sum, *digit, true, &mut entry);
    }
    for v in q.iter_mut().chain(f.iter_mut()) {
        v.words_mut().zeroize();
    }
    acc.wipe();
    limbs.zeroize();
    entry.x.wipe();
    entry.y.wipe();
    s.words_mut().zeroize();
    sum
}

/// `a*G + b*p` for ECDSA verification, on the kernels: **variable time,
/// public inputs only**. Takes compact non-zero `(bit_pos, signed_digit)`
/// wNAF event lists (`g_events` and `q_events`, in strictly ascending
/// `bit_pos` order). The digits, the generator's table and `p` are a
/// signature's, a digest's and a public key's, all of which an attacker
/// already has; the loop jumps directly between non-zero events with tight
/// counted doubling runs, reads the tables by index, and uses uninitialized
/// spill space (every kernel writes each spill word before reading it) with
/// no secret zeroization. Nothing secret may come here: its only caller is
/// `Curve::mul_double_vartime_lanes`, whose only caller is
/// `nist::verify::mul_double_vartime`.
///
/// The chain is `nist::verify::joint_vartime`'s -- one doubling per
/// position, one addition per non-zero digit, the first one lifting its
/// entry -- with `g_events` against the generator's affine odd multiples in
/// the `Fp` form (`MADD`), and `q_events` against `p, 3p, .., 15p`. Those are
/// built here, in lanes and left Jacobian: one `DOUBLE` and seven `ADD`s,
/// with no inversion to make them affine, and added with `ADD`, which costs
/// about what `MADD` does. The `Fp`-form route spends about a tenth of a
/// P-256 verification on making them affine.
///
/// # Why `None`
///
/// `ADD` and `MADD` are the incomplete `add-2007-bl` and `madd-2007-bl`,
/// and cannot say, as the `Fp`-form chain's additions do through `H` and
/// `R`, that they met an accumulator equal to the entry or to its negation.
/// Here that is detected afterwards instead, from `Z`. The additions' `Z3`
/// is `2 Z1 Z2 H` and `2 Z1 H`, the doubling's `2 Y Z`, so a zero `Z` stays
/// zero to the end. `H` is zero exactly when the accumulator and the entry
/// share an `x` -- the equal and the opposite cases -- and an accumulator
/// at infinity has `Z1` zero already; a doubling's `Y` is never zero on a
/// prime-order curve but at infinity, and no entry is at infinity (`p` is
/// not, and `n` is prime and above 15). So any exceptional case leaves
/// `Z = 0` at the end, and a non-zero `Z` means every operation met only
/// distinct, finite, non-opposite operands, for which the formulas are
/// exact. A zero `Z` -- one of those cases, or a true identity -- returns
/// `None`, and the caller runs the exact chain. A key and signature can be
/// chosen to reach one; honest ones do with negligible probability.
///
/// `p` must not be the identity, which `mul_double_vartime` answers first;
/// were it, every entry would have `Z = 0` and the answer would be `None`.
#[cfg(feature = "std")]
pub(crate) fn joint_vartime<C: LaneCurve>(
    t: Ifma,
    g: &[super::point::AffinePoint<C>],
    p: &Point<C>,
    g_events: &[(u16, i16)],
    q_events: &[(u16, i16)],
) -> Option<Point<C>> {
    if let Some(r) = C::joint_vartime_override(t, g, p, g_events, q_events) {
        return r;
    }
    use super::verify::Q_ODD;
    use core::mem::MaybeUninit;

    let mut gi = g_events.len();
    let mut qi = q_events.len();
    if gi == 0 && qi == 0 {
        return Some(Point::identity());
    }

    // Spill space left uninitialized: `gen_nist_ifma.py`'s register allocator
    // writes every spill slot before reading it, and nothing here is secret.
    let mut s = MaybeUninit::<C::S>::uninit();
    let sp: *mut u64 = s.as_mut_ptr().cast();

    // Load `p` into lanes without secret zeroization.
    let mut j = C::V::zero();
    let mut limbs = [0u64; 8];
    for (lane, x) in [p.x(), p.y(), p.z()].iter().enumerate() {
        C::to_limbs(x, &mut limbs);
        j.set(lane, &limbs[..C::LIMBS]);
    }

    // p, 3p, .., 15p: entry k is entry k - 1 plus 2p. Each entry is written
    // in full by its kernel before being read.
    let mut q = [const { MaybeUninit::<C::V>::uninit() }; Q_ODD];
    // SAFETY: `t` proves AVX-512 IFMA; `j` is one initialized lane vector,
    // `q[0]` is one writable lane vector, and `sp` is `C::S` spill space.
    unsafe {
        (C::FROM_FP)(
            j.ptr(),
            core::ptr::null(),
            NONE.as_ptr(),
            q[0].as_mut_ptr().cast(),
            sp,
        )
    };
    let mut twice = MaybeUninit::<C::V>::uninit();
    // SAFETY: `q[0]` was just written by `FROM_FP`; `twice` is distinct.
    unsafe {
        (C::DOUBLE)(
            q[0].as_ptr().cast(),
            core::ptr::null(),
            NONE.as_ptr(),
            twice.as_mut_ptr().cast(),
            sp,
        )
    };
    for k in 1..Q_ODD {
        let (done, rest) = q.split_at_mut(k);
        // SAFETY: `done[k - 1]` and `twice` were written above; `rest[0]` is
        // distinct and writable.
        unsafe {
            (C::ADD)(
                done[k - 1].as_ptr().cast(),
                twice.as_ptr().cast(),
                NONE.as_ptr(),
                rest[0].as_mut_ptr().cast(),
                sp,
            )
        };
    }

    // Ping-pong accumulator: `acc[0]` starts zeroed so the very first kernel
    // (which ignores `a` via mask 2 but still reads all lanes) sees valid
    // zero limbs; `acc[1]` is written before being read.
    let mut acc = [MaybeUninit::new(C::V::zero()), MaybeUninit::uninit()];
    let mut cur = 0usize;
    let mut e = C::V::zero();
    let mut started = false;
    let mut cur_pos = 0u16;

    while gi > 0 || qi > 0 {
        let gp = if gi > 0 {
            i32::from(g_events[gi - 1].0)
        } else {
            -1
        };
        let qp = if qi > 0 {
            i32::from(q_events[qi - 1].0)
        } else {
            -1
        };
        let next_pos = gp.max(qp) as u16;
        if started {
            for _ in 0..(cur_pos - next_pos) {
                let next = cur ^ 1;
                // SAFETY: `acc[cur]` holds the live accumulator; `acc[next]`
                // is distinct and writable.
                unsafe {
                    (C::DOUBLE)(
                        acc[cur].as_ptr().cast(),
                        core::ptr::null(),
                        NONE.as_ptr(),
                        acc[next].as_mut_ptr().cast(),
                        sp,
                    )
                };
                cur = next;
            }
        }
        cur_pos = next_pos;

        if gp == i32::from(next_pos) {
            gi -= 1;
            let digit = g_events[gi].1;
            let entry = &g[(digit.unsigned_abs() >> 1) as usize];
            C::to_limbs(&entry.x, &mut limbs);
            e.set(0, &limbs[..C::LIMBS]);
            C::to_limbs(&entry.y, &mut limbs);
            e.set(1, &limbs[..C::LIMBS]);
            let neg = (i64::from(digit) >> 63) as u64;
            let first = if started { 0 } else { u64::MAX };
            let m = [neg, 0, first];
            let next = cur ^ 1;
            // SAFETY: `acc[cur]` and `e` are initialized lane vectors;
            // `acc[next]` is distinct and writable; `m` has three words.
            unsafe {
                (C::MADD)(
                    acc[cur].as_ptr().cast(),
                    e.ptr(),
                    m.as_ptr(),
                    acc[next].as_mut_ptr().cast(),
                    sp,
                )
            };
            cur = next;
            started = true;
        }
        if qp == i32::from(next_pos) {
            qi -= 1;
            let digit = q_events[qi].1;
            let idx = (digit.unsigned_abs() >> 1) as usize;
            let neg = (i64::from(digit) >> 63) as u64;
            let first = if started { 0 } else { u64::MAX };
            let m = [neg, 0, first];
            let next = cur ^ 1;
            // SAFETY: `acc[cur]` and `q[idx]` are initialized lane vectors;
            // `acc[next]` is distinct and writable; `m` has three words.
            unsafe {
                (C::ADD)(
                    acc[cur].as_ptr().cast(),
                    q[idx].as_ptr().cast(),
                    m.as_ptr(),
                    acc[next].as_mut_ptr().cast(),
                    sp,
                )
            };
            cur = next;
            started = true;
        }
    }

    for _ in 0..cur_pos {
        let next = cur ^ 1;
        // SAFETY: `acc[cur]` holds the live accumulator; `acc[next]` is
        // distinct and writable.
        unsafe {
            (C::DOUBLE)(
                acc[cur].as_ptr().cast(),
                core::ptr::null(),
                NONE.as_ptr(),
                acc[next].as_mut_ptr().cast(),
                sp,
            )
        };
        cur = next;
    }

    // Store back to `Fp` without secret zeroization.
    let _ = t;
    let mut o = MaybeUninit::<C::V>::uninit();
    // SAFETY: `acc[cur]` holds the final accumulator; `o` is distinct and
    // written in full by `TO_FP`.
    unsafe {
        (C::TO_FP)(
            acc[cur].as_ptr().cast(),
            core::ptr::null(),
            NONE.as_ptr(),
            o.as_mut_ptr().cast(),
            sp,
        )
    };
    // SAFETY: `TO_FP` just wrote all limbs of `o`.
    let o = unsafe { o.assume_init_ref() };
    let mut c = [C::Field::ZERO; 3];
    for (lane, x) in c.iter_mut().enumerate() {
        o.get(lane, &mut limbs[..C::LIMBS]);
        *x = C::from_limbs(&limbs[..C::LIMBS]);
    }
    let r = Point::from_coordinates(c[0], c[1], c[2]);
    if bool::from(r.is_identity()) {
        None
    } else {
        Some(r)
    }
}

/// The value five 52-bit limbs spell (P-256's), as five words: a 128-bit
/// accumulator, each limb added at its fixed offset, a word taken off at a
/// time. Limbs below 2^52, the top one any size: none overlaps the next.
#[inline(always)]
fn pack52(l: &[u64; 5]) -> [u64; 5] {
    let mut out = [0u64; 5];
    // Limb k starts at bit 52 k: word 0 at 0 and 52, then 40, 28, 16 into
    // words 1 to 3.
    let mut acc = u128::from(l[0]) + (u128::from(l[1]) << 52);
    out[0] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[2]) << 40);
    out[1] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[3]) << 28);
    out[2] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[4]) << 16);
    out[3] = acc as u64;
    out[4] = (acc >> 64) as u64;
    out
}

/// The value eight 48-bit limbs spell (P-384's), as seven words, the same
/// way. Limbs up to 2^50, so neighbours overlap: the accumulator adds.
#[inline(always)]
fn pack48(l: &[u64; 8]) -> [u64; 7] {
    let mut out = [0u64; 7];
    // Limb k starts at bit 48 k: 0 and 48 in word 0, 32 in word 1, 16 in
    // word 2, 0 and 48 in word 3, 32 in word 4, 16 in word 5.
    let mut acc = u128::from(l[0]) + (u128::from(l[1]) << 48);
    out[0] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[2]) << 32);
    out[1] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[3]) << 16);
    out[2] = acc as u64;
    acc = (acc >> 64) + u128::from(l[4]) + (u128::from(l[5]) << 48);
    out[3] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[6]) << 32);
    out[4] = acc as u64;
    acc = (acc >> 64) + (u128::from(l[7]) << 16);
    out[5] = acc as u64;
    out[6] = (acc >> 64) as u64;
    out
}

/// `v mod p` for `v < (TIMES + 1) p`, by `TIMES` masked subtractions; `p`
/// has `W - 1` words.
#[inline(always)]
fn reduce<const W: usize, const TIMES: usize>(mut v: [u64; W], p: &[u64]) -> [u64; W] {
    for _ in 0..TIMES {
        let mut d = [0u64; W];
        let mut borrow = 0u64;
        for (i, (di, vi)) in d.iter_mut().zip(v.iter()).enumerate() {
            let pi = if i + 1 < W { p[i] } else { 0 };
            let (x, b1) = vi.overflowing_sub(pi);
            let (x, b2) = x.overflowing_sub(borrow);
            *di = x;
            borrow = u64::from(b1 | b2);
        }
        // No borrow: v was at least p; keep the difference.
        v = select_ct(borrow.wrapping_sub(1), d, v);
    }
    v
}

/// Split the words of an `Fp` element's form into `limbs` limbs of `width`
/// bits, the top one taking what is left.
fn to_limbs_impl(w: &[u64], out: &mut [u64], limbs: usize, width: usize) {
    let mask = (1u64 << width) - 1;
    for (k, o) in out.iter_mut().enumerate().take(limbs) {
        let bit = width * k;
        let (word, shift) = (bit / 64, bit % 64);
        let lo = w[word] >> shift;
        // The bits past the word's end come from the next word, where there
        // is one and the limb reaches it. Public positions.
        let hi = match w.get(word + 1) {
            Some(next) if shift + width > 64 => next << (64 - shift),
            _ => 0,
        };
        *o = if k + 1 == limbs {
            lo | hi
        } else {
            (lo | hi) & mask
        };
    }
}

/// The kernel table for a curve.
macro_rules! lane_curve {
    ($curve:ty, $field:path, $p:expr, $words:literal, $limbs:expr, $width:literal, $spill:expr,
     $subtractions:expr, $pack:path,
     $double:path, $add:path, $madd:path, $madd4:path, $from_fp:path, $to_fp:path, $to_fp4:path
     $(, mul_override = $mul_ov:path, jv_override = $jv_ov:path)?) => {
        // SAFETY: the kernels are this curve's, `Lanes<$limbs>` is four lanes
        // of its limb count and `Spill<$spill>` its spill words.
        unsafe impl LaneCurve for $curve {
            type V = Lanes<{ $limbs }>;
            type S = Spill<{ $spill }>;
            const LIMBS: usize = $limbs;
            const DOUBLE: Kernel = $double;
            const ADD: Kernel = $add;
            const MADD: Kernel = $madd;
            #[cfg(feature = "std")]
            const MADD4: Kernel = $madd4;
            const FROM_FP: Kernel = $from_fp;
            const TO_FP: Kernel = $to_fp;
            #[cfg(feature = "std")]
            const TO_FP4: Kernel = $to_fp4;
            fn to_limbs(x: &Self::Field, out: &mut [u64]) {
                to_limbs_impl(&x.0, out, $limbs, $width);
            }
            fn from_limbs(limbs: &[u64]) -> Self::Field {
                let mut l = [0u64; $limbs];
                l.copy_from_slice(&limbs[..$limbs]);
                // A `to_fp` output is below `($subtractions + 1) p`, by the
                // generator's bounds, which its simulation checks.
                let v = reduce::<{ $words + 1 }, { $subtractions }>($pack(&l), &$p);
                l.zeroize();
                let mut out = [0u64; $words];
                out.copy_from_slice(&v[..$words]);
                $field(out)
            }
            $(
                #[inline(always)]
                fn mul_scalar_override(
                    t: Ifma,
                    p: &Point<Self>,
                    scalar: &Self::Scalar,
                ) -> Option<Point<Self>> {
                    Some($mul_ov(t, p, scalar))
                }
                #[cfg(feature = "std")]
                #[inline(always)]
                fn joint_vartime_override(
                    t: Ifma,
                    g: &[AffinePoint<Self>],
                    p: &Point<Self>,
                    g_events: &[(u16, i16)],
                    q_events: &[(u16, i16)],
                ) -> Option<Option<Point<Self>>> {
                    Some($jv_ov(t, g, p, g_events, q_events))
                }
            )?
        }
    };
}

lane_curve!(
    crate::p256::P256,
    crate::p256::Fp,
    crate::nist::p256_field::P,
    4,
    k::P256_LIMBS,
    52,
    k::P256_SPILL_WORDS,
    k::P256_TO_FP_SUBTRACTIONS,
    pack52,
    k::p256_double,
    k::p256_add,
    k::p256_madd,
    k::p256_madd4,
    k::p256_from_fp,
    k::p256_to_fp,
    k::p256_to_fp4,
    mul_override = p256_proj::mul_scalar_unguarded,
    jv_override = p256_proj::joint_vartime
);

lane_curve!(
    crate::p384::P384,
    crate::p384::Fp,
    crate::p384::P,
    6,
    k::P384_LIMBS,
    48,
    k::P384_SPILL_WORDS,
    k::P384_TO_FP_SUBTRACTIONS,
    pack48,
    k::p384_double,
    k::p384_add,
    k::p384_madd,
    k::p384_madd4,
    k::p384_from_fp,
    k::p384_to_fp,
    k::p384_to_fp4
);

/// P-256 homogeneous projective (`x = X/Z, y = Y/Z`) four-lane AVX-512 IFMA
/// kernels and scalar multiplications.
///
/// Compared with the generated Jacobian kernels in `super::ifma_kernels`:
/// - Doubling (`dbl-2007-bl`, `a = -3`) uses three multiplication rounds
///   instead of four and fuses runs of `count` consecutive doublings in a
///   single `asm!` loop (`xchg` ping-pong, one `vzeroupper`).
/// - Addition (`add-1998-cmo-2`) uses four multiplication rounds instead of
///   five.
/// - Mixed addition (`madd-1998-cmo`, `Z2 = 1`) uses four rounds with
///   15-product symmetric squaring on `r2` and pre-negated `(X2, +Y2, -Y2)`
///   entries from a static `.bss` table (`G_PROJ_TABLE`).
/// - All four kernels are DAG-scheduled and bounded via `scripts/gen_nist_ifma.py`
///   interval arithmetic, stay strictly within `ymm0..ymm15` with zero opmask
///   registers, declare all sixteen clobbered, use integer-domain DOIT
///   instructions only, and end with `vzeroupper`.
mod p256_proj {
    use core::arch::asm;

    use ic_core::ct::Choice;
    use ic_core::Zeroize;

    use super::{k, Ifma, LaneCurve, Lanes, Pair, Scratch, Spill, Vector, NONE};
    use crate::nist::arith::{Encoded, Field, ScanMasks, Secret};
    use crate::nist::gentable::{digit_count, signed_digits_into, ENTRIES, MAX_DIGITS_W, WIDTH};
    use crate::nist::point::Point;
    #[cfg(feature = "std")]
    use crate::p256::Fp;
    use crate::p256::{Fn as P256Fn, P256};

    /// `R = 2^260 mod p` in five 52-bit limbs (homogeneous `Z = 1` in Montgomery form).
    #[cfg(feature = "std")]
    const R_MONT_LIMBS: [u64; 5] = [
        0x10,
        0xf_0000_0000_0000,
        0xf_ffff_ffff_ffff,
        0xf_feff_ffff_ffff,
        0xf_ffff,
    ];

    /// Constants for the DAG-scheduled P-256 homogeneous projective IFMA kernels,
    /// 32-byte aligned for vector operands.
    #[repr(C, align(32))]
    struct ProjConstTable<const K: usize>([u64; K]);

    static PROJ_CONSTS: ProjConstTable<63> = ProjConstTable([
        0x0000000000000003,
        0x0000000000000002,
        0x0000000000000001,
        0x0000000000000000,
        0xfffffffffffffffd,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000001,
        0xffffffffffffffff,
        0x0000000000000001,
        0x0000000000000001,
        0xfffffffffffffffc,
        0x0000000000000006,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000000,
        0xfffffffffffffffe,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000001,
        0xffffffffffffffff,
        0x0000000000000001,
        0x0000000000000000,
        0xffffffffffffffff,
        0x0000000000000001,
        0x0000000000000000,
        0x0000000000000000,
        0xfffffffffffffffe,
        0x0000000000000003,
        0x0000000000000000,
        0x0000000000000000,
        0xfffffffffffffffe,
        0x0000000000000001,
        0x0000000000000001,
        0x0000000000000003,
        0xffffffffffffffff,
        0x0000000000000000,
        0x0000000000000000,
        0x0000000000000001,
        0x0000000000000001,
        0x0000000000000000,
        0x0000000000000000,
        0xffffffffffffffff,
        0x0000001000000000,
        0x00000000000000ff,
        0x0000100000000000,
        0x0000ffffffff0000,
        0x000ffffffffffff8,
        0x00007fffffffffff,
        0x0007fffffff80000,
        0x0000ffffffffffff,
        0x000fffffffffffff,
        0x0000008000000000,
        0x000ffffffffffffc,
        0x00003fffffffffff,
        0x0003fffffffc0000,
        0x0000004000000000,
        0x00000fffffffffff,
        0x000ffffffffffffe,
        0x00001fffffffffff,
        0x0000002000000000,
        0x0001fffffffe0000,
    ]);

    /// Fused `count`-iteration P-256 homogeneous projective doubling
    /// (`dbl-2007-bl`, `a = -3`, 3 rounds, 684 instructions, 225 multiply-adds).
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`Ifma::get`); `count >= 1`; `a` and `o` must point to
    /// distinct 32-byte-aligned 20-word `Lanes<5>` buffers (`a` initialized
    /// within the P-256 IFMA limb contract); `t` must point to a disjoint
    /// 32-byte-aligned spill buffer of at least 172 words.
    #[inline(never)]
    pub(super) unsafe fn p256_proj_double_n(a: *mut u64, o: *mut u64, count: usize, t: *mut u64) {
        // SAFETY: caller proves AVX-512 IFMA (`Ifma::get`), `count >= 1`,
        // `a` and `o` point to distinct 32-byte-aligned 20-word `Lanes<5>`
        // buffers (`a` initialized within contract), and `t` points to
        // disjoint 32-byte-aligned spill space of at least 172 words.
        // Only `ymm0..ymm15` are written, all sixteen are declared clobbered,
        // and the block ends with `vzeroupper`.
        unsafe {
            asm!(
                ".p2align 6",
                "2:",
                "vpermq ymm0, ymmword ptr [{a}], 24",
                "vpermq ymm1, ymmword ptr [{a} + 32], 104",
                "vpermq ymm2, ymmword ptr [{a} + 64], 104",
                "vpermq ymm3, ymmword ptr [{a} + 96], 104",
                "vpermq ymm4, ymmword ptr [{a}], 104",
                "vpermq ymm5, ymmword ptr [{a} + 32], 24",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm0, ymm1",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm0, ymm1",
                "vpermq ymm8, ymmword ptr [{a} + 64], 24",
                "vpermq ymm9, ymmword ptr [{a} + 128], 104",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm0, ymm2",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm0, ymm3",
                "vpermq ymm12, ymmword ptr [{a} + 96], 24",
                "vpermq ymm13, ymmword ptr [{a} + 128], 24",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm0, ymm4",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm0, ymm4",
                "vmovdqu ymmword ptr [{t}], ymm13",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm0, ymm2",
                "vmovdqu ymmword ptr [{t} + 32], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm0, ymm3",
                "vpmadd52luq ymm6, ymm5, ymm4",
                "vpmadd52huq ymm7, ymm5, ymm4",
                "vpmadd52luq ymm10, ymm5, ymm1",
                "vpmadd52luq ymm11, ymm5, ymm2",
                "vmovdqu ymmword ptr [{t} + 64], ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm14, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 96], ymm7",
                "vpsrlq ymm7, ymm14, 52",
                "vmovdqu ymmword ptr [{t} + 128], ymm3",
                "vpandq ymm3, ymm14, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 160], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm0, ymm9",
                "vpsllq ymm3, ymm3, 44",
                "vpmadd52huq ymm13, ymm5, ymm1",
                "vpmadd52huq ymm12, ymm5, ymm2",
                "vpaddq ymm6, ymm6, ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm0, ymm9",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm14, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm7",
                "vpmadd52luq ymm10, ymm8, ymm4",
                "vmovdqu ymm7, ymmword ptr [{t} + 160]",
                "vpmadd52luq ymm7, ymm8, ymm1",
                "vpaddq ymm3, ymm6, ymm3",
                "vmovdqu ymm6, ymmword ptr [{t} + 128]",
                "vpmadd52luq ymm6, ymm14, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm11, ymm8, ymm2",
                "vpmadd52huq ymm13, ymm8, ymm4",
                "vpmadd52huq ymm12, ymm8, ymm1",
                "vmovdqu ymmword ptr [{t} + 192], ymm1",
                "vpandq ymm1, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 224], ymm5",
                "vpsrlq ymm5, ymm3, 52",
                "vpsllq ymm1, ymm1, 44",
                "vpmadd52huq ymm15, ymm8, ymm2",
                "vmovdqu ymmword ptr [{t} + 256], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm14, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm10, ymm10, ymmword ptr [{t} + 96]",
                "vpaddq ymm1, ymm5, ymm1",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm14, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm7, ymm4, ymmword ptr [{t} + 32]",
                "vpaddq ymm0, ymm10, ymm0",
                "vpmadd52luq ymm6, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm11, ymm4, ymmword ptr [{t}]",
                "vpaddq ymm0, ymm0, ymm1",
                "vpmadd52huq ymm12, ymm4, ymmword ptr [{t} + 32]",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm15, ymm4, ymmword ptr [{t}]",
                "vpmadd52huq ymm2, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpandq ymm4, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm0, 52",
                "vpaddq ymm7, ymm7, ymm13",
                "vpmadd52huq ymm5, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm4, ymm4, 44",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm9, ymmword ptr [{t} + 224]",
                "vpaddq ymm4, ymm10, ymm4",
                "vpmadd52huq ymm6, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymm10, ymmword ptr [{t} + 224]",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm10, ymmword ptr [{t} + 64]",
                "vpmadd52huq ymm1, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 288], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm10, ymm9",
                "vpmadd52luq ymm2, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm10, ymmword ptr [{t} + 64]",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmadd52luq ymm13, ymm8, ymmword ptr [{t} + 64]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm8, ymm9",
                "vpaddq ymm4, ymm5, ymm4",
                "vmovdqu ymm5, ymmword ptr [{t} + 32]",
                "vpmadd52luq ymm14, ymm5, ymmword ptr [{t} + 192]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm15, ymm8, ymmword ptr [{t} + 64]",
                "vpmadd52luq ymm1, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 320], ymm6",
                "vpandq ymm6, ymm4, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 352], ymm1",
                "vpsrlq ymm1, ymm4, 52",
                "vpmadd52luq ymm2, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm8, ymm9",
                "vpsllq ymm6, ymm6, 44",
                "vpaddq ymm1, ymm1, ymm6",
                "vpmadd52luq ymm13, ymm5, ymmword ptr [{t} + 256]",
                "vpmadd52luq ymm7, ymm5, ymmword ptr [{t} + 64]",
                "vpaddq ymm6, ymm11, ymm14",
                "vpmadd52huq ymm3, ymm5, ymmword ptr [{t} + 192]",
                "vpmadd52huq ymm10, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm12",
                "vpmadd52huq ymm15, ymm5, ymmword ptr [{t} + 256]",
                "vmovdqu ymm8, ymmword ptr [{t} + 352]",
                "vpmadd52luq ymm8, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 320]",
                "vpmadd52huq ymm2, ymm4, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm0, ymm5, ymmword ptr [{t} + 64]",
                "vpaddq ymm1, ymm6, ymm1",
                "vmovdqu ymm6, ymmword ptr [{t}]",
                "vpmadd52luq ymm13, ymm6, ymmword ptr [{t} + 192]",
                "vpmadd52luq ymm7, ymm6, ymmword ptr [{t} + 256]",
                "vpaddq ymm3, ymm3, ymmword ptr [{t} + 288]",
                "vpmadd52luq ymm10, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm4, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm12, ymm1, 52",
                "vpmadd52huq ymm15, ymm6, ymmword ptr [{t} + 192]",
                "vpmadd52huq ymm8, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm4, ymm4, 44",
                "vpaddq ymm4, ymm12, ymm4",
                "vpmadd52huq ymm0, ymm6, ymmword ptr [{t} + 256]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm6, ymm9",
                "vpaddq ymm3, ymm13, ymm3",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm5, ymm9",
                "vpaddq ymm2, ymm3, ymm2",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm5, ymm9",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm5, ymm7, ymm15",
                "vpaddq ymm2, ymm2, ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm6, ymm9",
                "vpmadd52luq ymm10, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm8",
                "vpermq ymm7, ymm2, 248",
                "vpermq ymm2, ymm2, 229",
                "vpaddq ymm8, ymm12, ymm13",
                "vpmadd52luq ymm14, ymm6, ymmword ptr [{t} + 64]",
                "vpermq ymm9, ymm5, 248",
                "vpermq ymm5, ymm5, 229",
                "vpmadd52huq ymm3, ymm6, ymmword ptr [{t} + 64]",
                "vpmadd52luq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm1, ymm8, 248",
                "vpermq ymm6, ymm8, 229",
                "vpmullq ymm7, ymm7, ymmword ptr [{c} + 0]",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 32]",
                "vpmullq ymm8, ymm9, ymmword ptr [{c} + 0]",
                "vpmullq ymm5, ymm5, ymmword ptr [{c} + 32]",
                "vpmullq ymm1, ymm1, ymmword ptr [{c} + 0]",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 32]",
                "vpaddq ymm0, ymm14, ymm0",
                "vpaddq ymm3, ymm4, ymm3",
                "vpaddq ymm0, ymm0, ymm10",
                "vpaddq ymm2, ymm7, ymm2",
                "vpaddq ymm3, ymm3, ymm11",
                "vpermq ymm4, ymm0, 248",
                "vpermq ymm0, ymm0, 229",
                "vpaddq ymm5, ymm8, ymm5",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 384]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm6",
                "vpermq ymm6, ymm3, 248",
                "vpermq ymm3, ymm3, 229",
                "vpaddq ymm5, ymm5, qword ptr [{c} + 392]{{1to4}}",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 400]{{1to4}}",
                "vpsraq ymm7, ymm1, 48",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 0]",
                "vpmullq ymm0, ymm0, ymmword ptr [{c} + 32]",
                "vpandq ymm1, ymm1, qword ptr [{c} + 408]{{1to4}}",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 0]",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 32]",
                "vpaddq ymm2, ymm2, ymm7",
                "vpsllq ymm8, ymm7, 44",
                "vpsllq ymm9, ymm7, 36",
                "vpsubq ymm5, ymm5, ymm8",
                "vpsraq ymm8, ymm2, 52",
                "vpandq ymm2, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vpsllq ymm7, ymm7, 16",
                "vpaddq ymm5, ymm5, ymm8",
                "vpaddq ymm0, ymm4, ymm0",
                "vpermq ymm4, ymm2, 100",
                "vpermq ymm8, ymm2, 84",
                "vpaddq ymm1, ymm1, ymm7",
                "vpaddq ymm3, ymm6, ymm3",
                "vpsraq ymm6, ymm5, 52",
                "vpandq ymm5, ymm5, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm2, ymm2, 97",
                "vpaddq ymm0, ymm0, ymm6",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 424]{{1to4}}",
                "vpermq ymm6, ymm5, 84",
                "vpermq ymm7, ymm5, 100",
                "vpsubq ymm3, ymm3, ymm9",
                "vpandq ymm9, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpblendd ymm4, ymm4, ymmword ptr [{a}], 12",
                "vpermq ymm5, ymm5, 97",
                "vpaddq ymm0, ymm3, ymm0",
                "vpermq ymm3, ymm9, 84",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm4, ymm8",
                "vpermq ymm11, ymm9, 100",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm4, ymm8",
                "vpblendd ymm7, ymm7, ymmword ptr [{a} + 32], 12",
                "vpermq ymm9, ymm9, 97",
                "vpandq ymm13, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm4, ymm6",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymm6",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm1, ymm0",
                "vpermq ymm1, ymm13, 84",
                "vmovdqu ymmword ptr [{t} + 384], ymm9",
                "vpermq ymm9, ymm13, 100",
                "vpblendd ymm11, ymm11, ymmword ptr [{a} + 64], 12",
                "vpermq ymm13, ymm13, 97",
                "vmovdqu ymmword ptr [{t} + 416], ymm13",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm4, ymm3",
                "vmovdqu ymmword ptr [{t} + 448], ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm4, ymm3",
                "vmovdqu ymmword ptr [{t} + 480], ymm2",
                "vpermq ymm2, ymm0, 84",
                "vmovdqu ymmword ptr [{t} + 512], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm10, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 544], ymm3",
                "vpsrlq ymm3, ymm10, 52",
                "vmovdqu ymmword ptr [{t} + 576], ymm3",
                "vpandq ymm3, ymm10, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 608], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm10, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 640], ymm2",
                "vpermq ymm2, ymm0, 100",
                "vpermq ymm0, ymm0, 97",
                "vpmadd52luq ymm14, ymm7, ymm8",
                "vpmadd52huq ymm15, ymm7, ymm8",
                "vpsllq ymm3, ymm3, 44",
                "vpblendd ymm9, ymm9, ymmword ptr [{a} + 96], 12",
                "vmovdqu ymmword ptr [{t} + 672], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm4, ymm1",
                "vmovdqu ymmword ptr [{t} + 704], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm4, ymm1",
                "vpmadd52luq ymm13, ymm7, ymm6",
                "vpmadd52huq ymm5, ymm7, ymm6",
                "vpblendd ymm2, ymm2, ymmword ptr [{a} + 128], 12",
                "vpmadd52luq ymm11, ymm10, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 736], ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm10, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm12, ymm14, ymm12",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm10, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm4, ymmword ptr [{t} + 608]",
                "vpaddq ymm12, ymm12, ymmword ptr [{t} + 576]",
                "vpmadd52luq ymm0, ymm7, ymmword ptr [{t} + 544]",
                "vpmadd52huq ymm9, ymm7, ymmword ptr [{t} + 544]",
                "vpaddq ymm3, ymm12, ymm3",
                "vpmadd52luq ymm13, ymm8, ymmword ptr [{t} + 512]",
                "vpmadd52huq ymm5, ymm8, ymmword ptr [{t} + 512]",
                "vpmadd52huq ymm1, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm4, ymmword ptr [{t} + 608]",
                "vpandq ymm4, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 768], ymm5",
                "vpsrlq ymm5, ymm3, 52",
                "vpsllq ymm4, ymm4, 44",
                "vmovdqu ymmword ptr [{t} + 800], ymm7",
                "vmovdqu ymm7, ymmword ptr [{t} + 512]",
                "vpmadd52luq ymm10, ymm7, ymmword ptr [{t} + 544]",
                "vpmadd52huq ymm14, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm5, ymm4",
                "vpmadd52luq ymm0, ymm7, ymm6",
                "vpmadd52huq ymm9, ymm7, ymm6",
                "vpaddq ymm5, ymm13, ymm15",
                "vpmadd52luq ymm11, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm5, ymmword ptr [{t} + 640]",
                "vpmadd52luq ymm1, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm12, ymm7, ymmword ptr [{t} + 544]",
                "vpaddq ymm3, ymm5, ymm4",
                "vpmadd52luq ymm10, ymm2, ymm8",
                "vmovdqu ymm4, ymmword ptr [{t} + 800]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm4, ymmword ptr [{t} + 608]",
                "vpmadd52luq ymm0, ymm8, ymmword ptr [{t} + 704]",
                "vpmadd52huq ymm9, ymm8, ymmword ptr [{t} + 704]",
                "vpandq ymm15, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 832], ymm9",
                "vpsrlq ymm9, ymm3, 52",
                "vpmadd52huq ymm13, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm15, ymm15, 44",
                "vpmadd52huq ymm11, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm9, ymm9, ymm15",
                "vpmadd52huq ymm12, ymm2, ymm8",
                "vpmadd52luq ymm1, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm5, ymm7, ymmword ptr [{t} + 736]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymmword ptr [{t} + 736]",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 768]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymmword ptr [{t} + 608]",
                "vmovdqu ymmword ptr [{t} + 864], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm7, ymmword ptr [{t} + 608]",
                "vpaddq ymm0, ymm0, ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm4, ymmword ptr [{t} + 736]",
                "vpmadd52luq ymm13, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm9",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm7, ymmword ptr [{t} + 608]",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 704]",
                "vmovdqu ymm9, ymmword ptr [{t} + 704]",
                "vpmadd52luq ymm5, ymm9, ymmword ptr [{t} + 544]",
                "vmovdqu ymmword ptr [{t} + 896], ymm11",
                "vpandq ymm11, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 928], ymm3",
                "vpsrlq ymm3, ymm0, 52",
                "vpmadd52huq ymm15, ymm7, ymmword ptr [{t} + 736]",
                "vpmadd52luq ymm12, ymm9, ymmword ptr [{t} + 736]",
                "vpsllq ymm7, ymm11, 44",
                "vpaddq ymm3, ymm3, ymm7",
                "vpmadd52huq ymm14, ymm9, ymm6",
                "vpmadd52luq ymm13, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm1, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm7, ymm10, ymm8",
                "vpmadd52luq ymm5, ymm2, ymm6",
                "vmovdqu ymm8, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm8, ymm9, ymmword ptr [{t} + 736]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 832]",
                "vpmadd52huq ymm15, ymm9, ymmword ptr [{t} + 544]",
                "vpmadd52luq ymm12, ymm2, ymmword ptr [{t} + 544]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 896]",
                "vpaddq ymm10, ymm14, ymmword ptr [{t} + 864]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm2, ymmword ptr [{t} + 608]",
                "vpaddq ymm3, ymm7, ymm3",
                "vpmadd52luq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm9, ymmword ptr [{t} + 608]",
                "vpaddq ymm5, ymm5, ymm10",
                "vpmadd52huq ymm8, ymm2, ymmword ptr [{t} + 544]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm9, ymmword ptr [{t} + 608]",
                "vpandq ymm9, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm3, 52",
                "vpmadd52huq ymm15, ymm2, ymm6",
                "vpaddq ymm1, ymm5, ymm1",
                "vpmadd52huq ymm13, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm5, ymm9, 44",
                "vpaddq ymm5, ymm10, ymm5",
                "vpmadd52huq ymm11, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm2, ymmword ptr [{t} + 608]",
                "vpaddq ymm1, ymm1, ymm5",
                "vpmadd52luq ymm0, ymm2, ymmword ptr [{t} + 736]",
                "vpmadd52luq ymm4, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm7, ymm2, ymmword ptr [{t} + 736]",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm5, ymm1, 208",
                "vpermq ymm1, ymm1, 234",
                "vpaddq ymm9, ymm12, ymm15",
                "vpmadd52luq ymm11, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm3, ymm9, ymm13",
                "vpaddq ymm0, ymm0, ymm8",
                "vpmullq ymm5, ymm5, ymmword ptr [{c} + 64]",
                "vpmullq ymm1, ymm1, ymmword ptr [{c} + 96]",
                "vpermq ymm8, ymm3, 208",
                "vpermq ymm3, ymm3, 234",
                "vpaddq ymm2, ymm14, ymm2",
                "vpaddq ymm6, ymm6, ymm7",
                "vpaddq ymm0, ymm0, ymm4",
                "vpermq ymm4, ymm2, 208",
                "vpermq ymm2, ymm2, 234",
                "vpaddq ymm6, ymm6, ymm11",
                "vpaddq ymm1, ymm5, ymm1",
                "vpmullq ymm5, ymm8, ymmword ptr [{c} + 64]",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 96]",
                "vpermq ymm7, ymm0, 208",
                "vpermq ymm0, ymm0, 234",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 384]{{1to4}}",
                "vpermq ymm8, ymm6, 208",
                "vpermq ymm6, ymm6, 234",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 64]",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 96]",
                "vpaddq ymm3, ymm5, ymm3",
                "vpmullq ymm5, ymm7, ymmword ptr [{c} + 64]",
                "vpmullq ymm0, ymm0, ymmword ptr [{c} + 96]",
                "vpmullq ymm7, ymm8, ymmword ptr [{c} + 64]",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 96]",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 392]{{1to4}}",
                "vpaddq ymm2, ymm4, ymm2",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 400]{{1to4}}",
                "vpaddq ymm0, ymm5, ymm0",
                "vpsraq ymm4, ymm2, 48",
                "vpaddq ymm5, ymm7, ymm6",
                "vpandq ymm2, ymm2, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm4",
                "vpsllq ymm6, ymm4, 44",
                "vpaddq ymm5, ymm5, qword ptr [{c} + 424]{{1to4}}",
                "vpsllq ymm7, ymm4, 36",
                "vpsubq ymm3, ymm3, ymm6",
                "vpsubq ymm5, ymm5, ymm7",
                "vpsllq ymm4, ymm4, 16",
                "vpsraq ymm6, ymm1, 52",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm6",
                "vmovdqu ymm6, ymmword ptr [{t} + 480]",
                "vpblendd ymm6, ymm6, ymm1, 48",
                "vpaddq ymm2, ymm2, ymm4",
                "vpsraq ymm4, ymm3, 52",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm1, ymm6",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm1, ymm6",
                "vpaddq ymm0, ymm0, ymm4",
                "vmovdqu ymm4, ymmword ptr [{t} + 448]",
                "vpblendd ymm4, ymm4, ymm3, 48",
                "vpandq ymm9, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm1, ymm4",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm1, ymm4",
                "vpaddq ymm0, ymm5, ymm0",
                "vmovdqu ymm5, ymmword ptr [{t} + 384]",
                "vpblendd ymm5, ymm5, ymm9, 48",
                "vpandq ymm12, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm1, ymm5",
                "vpsraq ymm0, ymm0, 52",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm1, ymm5",
                "vpsrlq ymm15, ymm7, 52",
                "vmovdqu ymmword ptr [{t} + 960], ymm9",
                "vpandq ymm9, ymm7, qword ptr [{c} + 360]{{1to4}}",
                "vpaddq ymm0, ymm2, ymm0",
                "vmovdqu ymm2, ymmword ptr [{t} + 416]",
                "vpblendd ymm2, ymm2, ymm12, 48",
                "vpsllq ymm9, ymm9, 44",
                "vmovdqu ymmword ptr [{t} + 992], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1024], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm7, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm10, ymm3, ymm6",
                "vpmadd52huq ymm11, ymm3, ymm6",
                "vmovdqu ymmword ptr [{t} + 1056], ymm9",
                "vmovdqu ymm9, ymmword ptr [{t} + 672]",
                "vpblendd ymm9, ymm9, ymm0, 48",
                "vmovdqu ymmword ptr [{t} + 1088], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm1, ymm2",
                "vmovdqu ymmword ptr [{t} + 1120], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm1, ymm2",
                "vpmadd52luq ymm13, ymm3, ymm4",
                "vpmadd52huq ymm14, ymm3, ymm4",
                "vpmadd52luq ymm12, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1152], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm8, ymm10, ymm8",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm1, ymm9",
                "vpaddq ymm8, ymm8, ymm15",
                "vpmadd52luq ymm0, ymm3, ymm5",
                "vpmadd52huq ymm11, ymm3, ymm5",
                "vpaddq ymm8, ymm8, ymmword ptr [{t} + 1024]",
                "vpmadd52luq ymm13, ymm6, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm14, ymm6, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm1, ymm9",
                "vpandq ymm1, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1184], ymm14",
                "vpsrlq ymm14, ymm8, 52",
                "vpsllq ymm1, ymm1, 44",
                "vpmadd52luq ymm7, ymm5, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm10, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm1, ymm14, ymm1",
                "vpmadd52luq ymm0, ymm4, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm11, ymm4, ymmword ptr [{t} + 960]",
                "vpaddq ymm13, ymm13, ymmword ptr [{t} + 1120]",
                "vpmadd52luq ymm12, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm13, ymm13, ymmword ptr [{t} + 1056]",
                "vpmadd52luq ymm2, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm15, ymm5, ymmword ptr [{t} + 960]",
                "vpaddq ymm1, ymm13, ymm1",
                "vpmadd52luq ymm7, ymm6, ymmword ptr [{t} + 1088]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm3, ymm9",
                "vpmadd52luq ymm0, ymm6, ymmword ptr [{t} + 992]",
                "vpmadd52huq ymm11, ymm6, ymmword ptr [{t} + 992]",
                "vpandq ymm13, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1216], ymm11",
                "vpsrlq ymm11, ymm1, 52",
                "vpmadd52huq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm13, ymm13, 44",
                "vpmadd52huq ymm12, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm11, ymm11, ymm13",
                "vpmadd52huq ymm15, ymm6, ymmword ptr [{t} + 1088]",
                "vpmadd52luq ymm2, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymm6, ymmword ptr [{t} + 960]",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 1152]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm3, ymmword ptr [{t} + 1152]",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 1184]",
                "vmovdqu ymmword ptr [{t} + 1248], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm3, ymm9",
                "vmovdqu ymmword ptr [{t} + 1280], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm6, ymm9",
                "vpaddq ymm0, ymm0, ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm3, ymmword ptr [{t} + 1152]",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm11",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm6, ymm9",
                "vpmadd52luq ymm13, ymm4, ymmword ptr [{t} + 992]",
                "vpmadd52luq ymm8, ymm5, ymmword ptr [{t} + 992]",
                "vpandq ymm11, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1312], ymm9",
                "vpsrlq ymm9, ymm0, 52",
                "vpmadd52huq ymm15, ymm6, ymmword ptr [{t} + 1152]",
                "vmovdqu ymm6, ymmword ptr [{t} + 992]",
                "vpmadd52luq ymm12, ymm6, ymmword ptr [{t} + 1152]",
                "vpsllq ymm11, ymm11, 44",
                "vpaddq ymm9, ymm9, ymm11",
                "vpmadd52huq ymm10, ymm6, ymm4",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm3, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm2, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm7, ymm7, ymm13",
                "vpmadd52luq ymm8, ymm4, ymmword ptr [{t} + 1088]",
                "vpmadd52huq ymm1, ymm6, ymmword ptr [{t} + 1152]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 1216]",
                "vpmadd52huq ymm15, ymm6, ymm5",
                "vpmadd52luq ymm12, ymm5, ymmword ptr [{t} + 1088]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 1280]",
                "vpaddq ymm10, ymm10, ymmword ptr [{t} + 1248]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymm13, ymmword ptr [{t} + 1088]",
                "vmovdqu ymmword ptr [{t} + 1344], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm13, ymmword ptr [{t} + 1312]",
                "vpaddq ymm7, ymm7, ymm9",
                "vpmadd52luq ymm3, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm6, ymmword ptr [{t} + 1312]",
                "vpaddq ymm8, ymm8, ymm10",
                "vpmadd52huq ymm1, ymm13, ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm6, ymmword ptr [{t} + 1312]",
                "vpandq ymm6, ymm7, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm9, ymm7, 52",
                "vpmadd52huq ymm15, ymm13, ymm4",
                "vpaddq ymm2, ymm8, ymm2",
                "vpmadd52huq ymm14, ymm7, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm4, ymm6, 44",
                "vpaddq ymm4, ymm9, ymm4",
                "vpmadd52huq ymm11, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm13, ymmword ptr [{t} + 1312]",
                "vpaddq ymm2, ymm2, ymm4",
                "vpmadd52luq ymm0, ymm13, ymmword ptr [{t} + 1152]",
                "vpmadd52luq ymm3, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm5, ymm13, ymmword ptr [{t} + 1152]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm8, ymm2, 232",
                "vpermq ymm2, ymm2, 244",
                "vpaddq ymm9, ymm15, ymmword ptr [{t} + 1344]",
                "vpmadd52luq ymm11, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm7, ymm9, ymm14",
                "vpermq ymm9, ymm7, 232",
                "vpaddq ymm0, ymm0, ymm1",
                "vpmullq ymm1, ymm8, ymmword ptr [{c} + 128]",
                "vpermq ymm7, ymm7, 244",
                "vpaddq ymm4, ymm12, ymm4",
                "vpaddq ymm5, ymm6, ymm5",
                "vpaddq ymm0, ymm0, ymm3",
                "vpermq ymm3, ymm4, 232",
                "vpermq ymm4, ymm4, 244",
                "vpaddq ymm5, ymm5, ymm11",
                "vpmullq ymm6, ymm9, ymmword ptr [{c} + 128]",
                "vpermq ymm8, ymm0, 232",
                "vpaddq ymm1, ymm2, ymm1",
                "vpermq ymm0, ymm0, 244",
                "vpermq ymm2, ymm5, 232",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpermq ymm5, ymm5, 244",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 128]",
                "vpaddq ymm6, ymm7, ymm6",
                "vpmullq ymm7, ymm8, ymmword ptr [{c} + 128]",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 128]",
                "vpaddq ymm6, ymm6, qword ptr [{c} + 440]{{1to4}}",
                "vpaddq ymm3, ymm4, ymm3",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 448]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm7",
                "vpsraq ymm4, ymm3, 48",
                "vpaddq ymm2, ymm5, ymm2",
                "vpandq ymm3, ymm3, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm4",
                "vpsllq ymm5, ymm4, 44",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 456]{{1to4}}",
                "vpsllq ymm7, ymm4, 36",
                "vpsubq ymm5, ymm6, ymm5",
                "vpsraq ymm6, ymm1, 52",
                "vpsubq ymm2, ymm2, ymm7",
                "vpsllq ymm4, ymm4, 16",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o}], ymm1",
                "vpaddq ymm1, ymm5, ymm6",
                "vpaddq ymm3, ymm3, ymm4",
                "vpsraq ymm4, ymm1, 52",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 32], ymm1",
                "vpaddq ymm0, ymm0, ymm4",
                "vpsraq ymm1, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 64], ymm0",
                "vpaddq ymm0, ymm2, ymm1",
                "vpsraq ymm1, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 96], ymm0",
                "vpaddq ymm0, ymm3, ymm1",
                "vmovdqu ymmword ptr [{o} + 128], ymm0",
                "xchg {a}, {o}",
                "dec {cnt}",
                "jnz 2b",
                "vzeroupper",
                a = inout(reg) a => _,
                o = inout(reg) o => _,
                cnt = inout(reg) count => _,
                t = in(reg) t,
                c = in(reg) PROJ_CONSTS.0.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nostack),
            );
        }
    }

    /// Constant-time P-256 homogeneous projective addition (`add-1998-cmo-2`,
    /// 4 rounds, 961 instructions, 300 multiply-adds) under masks
    /// `[neg, zero, acc_inf]`.
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`Ifma::get`); `a`, `b`, and `o` must point to 32-byte-
    /// aligned 20-word `Lanes<5>` buffers (`o` disjoint from `a` and `b`); `m`
    /// must point to 3 mask words (`0` or `u64::MAX`); `t` must point to a
    /// disjoint 32-byte-aligned spill buffer of at least 240 words.
    #[inline(never)]
    pub(super) unsafe fn p256_proj_add_ct(
        a: *const u64,
        b: *const u64,
        m: *const u64,
        o: *mut u64,
        t: *mut u64,
    ) {
        // SAFETY: caller proves AVX-512 IFMA (`Ifma::get`), `a`, `b`, `o`
        // point to 32-byte-aligned 20-word `Lanes<5>` buffers (`o` and `t`
        // disjoint from inputs and each other), `m` holds the kernel's
        // mask words, and `t` has at least 240 words. Only
        // `ymm0..ymm15` are written, all sixteen are declared clobbered,
        // and the block ends with `vzeroupper`.
        unsafe {
            asm!(
                ".p2align 6",
                "vmovdqu ymm0, ymmword ptr [{b} + 128]",
                "vpmullq ymm1, ymm0, ymmword ptr [{c} + 160]",
                "vmovdqu ymm2, ymmword ptr [{b}]",
                "vpmullq ymm3, ymm2, ymmword ptr [{c} + 160]",
                "vpermq ymm4, ymmword ptr [{a}], 38",
                "vpermq ymm5, ymmword ptr [{a} + 32], 38",
                "vmovdqu ymm6, ymmword ptr [{b} + 32]",
                "vpmullq ymm7, ymm6, ymmword ptr [{c} + 160]",
                "vmovdqu ymm8, ymmword ptr [{b} + 64]",
                "vpmullq ymm9, ymm8, ymmword ptr [{c} + 160]",
                "vpermq ymm10, ymmword ptr [{a} + 64], 38",
                "vpermq ymm11, ymmword ptr [{a} + 96], 38",
                "vmovdqu ymm12, ymmword ptr [{b} + 96]",
                "vpmullq ymm13, ymm12, ymmword ptr [{c} + 160]",
                "vpermq ymm14, ymmword ptr [{a} + 128], 38",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 400]{{1to4}}",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 384]{{1to4}}",
                "vpsraq ymm15, ymm1, 48",
                "vpaddq ymm7, ymm7, qword ptr [{c} + 392]{{1to4}}",
                "vpandq ymm1, ymm1, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm15",
                "vmovdqu ymmword ptr [{t}], ymm11",
                "vpsllq ymm11, ymm15, 44",
                "vpaddq ymm13, ymm13, qword ptr [{c} + 424]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 32], ymm14",
                "vpsllq ymm14, ymm15, 36",
                "vpsubq ymm7, ymm7, ymm11",
                "vpsubq ymm11, ymm13, ymm14",
                "vpsllq ymm13, ymm15, 16",
                "vpsraq ymm14, ymm3, 52",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm7, ymm7, ymm14",
                "vpbroadcastq ymm14, qword ptr [{m}]",
                "vpblendvb ymm2, ymm2, ymm3, ymm14",
                "vpaddq ymm1, ymm1, ymm13",
                "vpsraq ymm3, ymm7, 52",
                "vpandq ymm7, ymm7, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm13, ymm2, 137",
                "vpaddq ymm3, ymm9, ymm3",
                "vpblendvb ymm6, ymm6, ymm7, ymm14",
                "vpandq ymm7, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm3, ymm3, 52",
                "vpermq ymm9, ymm6, 137",
                "vpaddq ymm3, ymm11, ymm3",
                "vpblendvb ymm7, ymm8, ymm7, ymm14",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymm13",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymm13",
                "vpandq ymm15, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 64], ymm6",
                "vpermq ymm6, ymm7, 137",
                "vpsraq ymm3, ymm3, 52",
                "vpaddq ymm1, ymm1, ymm3",
                "vpblendvb ymm3, ymm12, ymm15, ymm14",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm4, ymm9",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymm9",
                "vpblendvb ymm0, ymm0, ymm1, ymm14",
                "vpermq ymm1, ymm3, 137",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm4, ymm6",
                "vmovdqu ymmword ptr [{t} + 96], ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm4, ymm6",
                "vmovdqu ymmword ptr [{t} + 128], ymm7",
                "vpermq ymm7, ymm0, 137",
                "vmovdqu ymmword ptr [{t} + 160], ymm0",
                "vpsrlq ymm0, ymm8, 52",
                "vmovdqu ymmword ptr [{t} + 192], ymm2",
                "vpandq ymm2, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpsllq ymm2, ymm2, 44",
                "vmovdqu ymmword ptr [{t} + 224], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 256], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm12, ymm5, ymm13",
                "vpmadd52huq ymm15, ymm5, ymm13",
                "vmovdqu ymmword ptr [{t} + 288], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm4, ymm1",
                "vmovdqu ymmword ptr [{t} + 320], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymm1",
                "vpmadd52luq ymm14, ymm5, ymm9",
                "vpmadd52huq ymm3, ymm5, ymm9",
                "vpmadd52luq ymm10, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 352], ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm11, ymm12, ymm11",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymm7",
                "vpaddq ymm0, ymm11, ymm0",
                "vpmadd52luq ymm2, ymm5, ymm6",
                "vpmadd52huq ymm15, ymm5, ymm6",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 256]",
                "vpmadd52luq ymm14, ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm3, ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm1, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymm7",
                "vpandq ymm4, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 384], ymm3",
                "vpsrlq ymm3, ymm0, 52",
                "vpsllq ymm4, ymm4, 44",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm12, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm4",
                "vpmadd52luq ymm2, ymm9, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm15, ymm9, ymmword ptr [{t} + 224]",
                "vpaddq ymm4, ymm14, ymmword ptr [{t} + 320]",
                "vpmadd52luq ymm10, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm4, ymmword ptr [{t} + 288]",
                "vpmadd52luq ymm1, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm11, ymm6, ymmword ptr [{t} + 224]",
                "vpaddq ymm0, ymm4, ymm3",
                "vpmadd52luq ymm8, ymm13, ymmword ptr [{t} + 32]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm5, ymm7",
                "vpmadd52luq ymm2, ymm13, ymmword ptr [{t}]",
                "vpmadd52huq ymm15, ymm13, ymmword ptr [{t}]",
                "vpandq ymm4, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 416], ymm15",
                "vpsrlq ymm15, ymm0, 52",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm4, ymm4, 44",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm15, ymm4",
                "vpmadd52huq ymm11, ymm13, ymmword ptr [{t} + 32]",
                "vpmadd52luq ymm1, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52luq ymm3, ymm13, ymmword ptr [{t} + 352]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm5, ymmword ptr [{t} + 352]",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 384]",
                "vmovdqu ymmword ptr [{t} + 448], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm5, ymm7",
                "vmovdqu ymmword ptr [{t} + 480], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm13, ymm7",
                "vpaddq ymm2, ymm2, ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 352]",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm13, ymm7",
                "vpmadd52luq ymm15, ymm9, ymmword ptr [{t}]",
                "vpmadd52luq ymm3, ymm6, ymmword ptr [{t}]",
                "vpandq ymm5, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 512], ymm7",
                "vpsrlq ymm7, ymm2, 52",
                "vpmadd52huq ymm11, ymm13, ymmword ptr [{t} + 352]",
                "vmovdqu ymm13, ymmword ptr [{t}]",
                "vpmadd52luq ymm10, ymm13, ymmword ptr [{t} + 352]",
                "vpsllq ymm5, ymm5, 44",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmadd52huq ymm12, ymm13, ymm9",
                "vpmadd52luq ymm14, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm4, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm1, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm7, ymm8, ymm15",
                "vpmadd52luq ymm3, ymm9, ymmword ptr [{t} + 32]",
                "vpmadd52huq ymm0, ymm13, ymmword ptr [{t} + 352]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 416]",
                "vpmadd52huq ymm11, ymm13, ymm6",
                "vpmadd52luq ymm10, ymm6, ymmword ptr [{t} + 32]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 480]",
                "vpaddq ymm8, ymm12, ymmword ptr [{t} + 448]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymm15, ymmword ptr [{t} + 32]",
                "vmovdqu ymmword ptr [{t} + 544], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm15, ymmword ptr [{t} + 512]",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmadd52luq ymm4, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm13, ymmword ptr [{t} + 512]",
                "vpaddq ymm3, ymm3, ymm8",
                "vpmadd52huq ymm0, ymm15, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm13, ymmword ptr [{t} + 512]",
                "vpandq ymm7, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm8, ymm5, 52",
                "vpmadd52huq ymm11, ymm15, ymm9",
                "vpaddq ymm1, ymm3, ymm1",
                "vpmadd52huq ymm14, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm3, ymm7, 44",
                "vpaddq ymm3, ymm8, ymm3",
                "vpmadd52huq ymm12, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm15, ymmword ptr [{t} + 512]",
                "vpaddq ymm1, ymm1, ymm3",
                "vpmadd52luq ymm2, ymm15, ymmword ptr [{t} + 352]",
                "vpmadd52luq ymm4, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm6, ymm15, ymmword ptr [{t} + 352]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm8, ymm1, 237",
                "vpermq ymm1, ymm1, 120",
                "vpaddq ymm9, ymm11, ymmword ptr [{t} + 544]",
                "vpmadd52luq ymm12, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm9, ymm14",
                "vpaddq ymm0, ymm2, ymm0",
                "vpxor xmm2, xmm2, xmm2",
                "vpblendd ymm2, ymm2, ymm8, 15",
                "vpermq ymm8, ymm5, 237",
                "vpermq ymm5, ymm5, 120",
                "vpaddq ymm3, ymm10, ymm3",
                "vpaddq ymm6, ymm7, ymm6",
                "vpaddq ymm0, ymm0, ymm4",
                "vpsubq ymm1, ymm1, ymm2",
                "vpermq ymm2, ymm3, 237",
                "vpermq ymm3, ymm3, 120",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpaddq ymm4, ymm6, ymm12",
                "vpxor xmm6, xmm6, xmm6",
                "vpblendd ymm6, ymm6, ymm8, 15",
                "vpermq ymm7, ymm0, 237",
                "vpermq ymm0, ymm0, 120",
                "vpsubq ymm5, ymm5, ymm6",
                "vpermq ymm6, ymm4, 237",
                "vpermq ymm4, ymm4, 120",
                "vpxor xmm8, xmm8, xmm8",
                "vpblendd ymm2, ymm8, ymm2, 15",
                "vpaddq ymm5, ymm5, qword ptr [{c} + 440]{{1to4}}",
                "vpsubq ymm2, ymm3, ymm2",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm3, ymm3, ymm7, 15",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 448]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpblendd ymm6, ymm7, ymm6, 15",
                "vpsubq ymm0, ymm0, ymm3",
                "vpsraq ymm3, ymm2, 48",
                "vpsubq ymm4, ymm4, ymm6",
                "vpandq ymm2, ymm2, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm3",
                "vpsllq ymm6, ymm3, 44",
                "vpaddq ymm4, ymm4, qword ptr [{c} + 456]{{1to4}}",
                "vpsllq ymm7, ymm3, 36",
                "vpsubq ymm5, ymm5, ymm6",
                "vpsubq ymm4, ymm4, ymm7",
                "vpsllq ymm3, ymm3, 16",
                "vpsraq ymm6, ymm1, 52",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm6",
                "vpblendd ymm6, ymm1, ymmword ptr [{a}], 48",
                "vpblendd ymm7, ymm1, ymmword ptr [{t} + 192], 48",
                "vpaddq ymm2, ymm2, ymm3",
                "vpsraq ymm3, ymm5, 52",
                "vpandq ymm5, ymm5, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm6, ymm7",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, ymm7",
                "vpaddq ymm0, ymm0, ymm3",
                "vpblendd ymm3, ymm5, ymmword ptr [{t} + 64], 48",
                "vpblendd ymm10, ymm5, ymmword ptr [{a} + 32], 48",
                "vpandq ymm11, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm6, ymm3",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm6, ymm3",
                "vpaddq ymm0, ymm4, ymm0",
                "vpblendd ymm4, ymm11, ymmword ptr [{t} + 128], 48",
                "vpblendd ymm14, ymm11, ymmword ptr [{a} + 64], 48",
                "vpandq ymm15, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 576], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm6, ymm4",
                "vmovdqu ymmword ptr [{t} + 608], ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm6, ymm4",
                "vmovdqu ymmword ptr [{t} + 640], ymm1",
                "vpsrlq ymm1, ymm8, 52",
                "vmovdqu ymmword ptr [{t} + 672], ymm14",
                "vpandq ymm14, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm2, ymm0",
                "vpsllq ymm2, ymm14, 44",
                "vpblendd ymm14, ymm15, ymmword ptr [{t} + 96], 48",
                "vmovdqu ymmword ptr [{t} + 704], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 736], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 768], ymm4",
                "vpblendd ymm4, ymm15, ymmword ptr [{a} + 96], 48",
                "vpmadd52luq ymm12, ymm10, ymm7",
                "vpmadd52huq ymm13, ymm10, ymm7",
                "vmovdqu ymmword ptr [{t} + 800], ymm15",
                "vpblendd ymm15, ymm0, ymmword ptr [{t} + 160], 48",
                "vmovdqu ymmword ptr [{t} + 832], ymm4",
                "vpblendd ymm4, ymm0, ymmword ptr [{a} + 128], 48",
                "vmovdqu ymmword ptr [{t} + 864], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm6, ymm14",
                "vmovdqu ymmword ptr [{t} + 896], ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm6, ymm14",
                "vpmadd52luq ymm11, ymm10, ymm3",
                "vpmadd52huq ymm5, ymm10, ymm3",
                "vpmadd52luq ymm2, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 928], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm9, ymm12, ymm9",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm6, ymm15",
                "vpaddq ymm1, ymm9, ymm1",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm4, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 704]",
                "vpmadd52luq ymm11, ymm7, ymmword ptr [{t} + 672]",
                "vpmadd52huq ymm5, ymm7, ymmword ptr [{t} + 672]",
                "vpmadd52huq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, ymm15",
                "vpandq ymm6, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 960], ymm5",
                "vpsrlq ymm5, ymm1, 52",
                "vpsllq ymm6, ymm6, 44",
                "vmovdqu ymmword ptr [{t} + 992], ymm10",
                "vmovdqu ymm10, ymmword ptr [{t} + 672]",
                "vpmadd52luq ymm8, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm12, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm6",
                "vpmadd52luq ymm0, ymm10, ymm3",
                "vpmadd52huq ymm4, ymm10, ymm3",
                "vpaddq ymm6, ymm11, ymm13",
                "vpmadd52luq ymm2, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 736]",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm9, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm6, ymm5",
                "vpmadd52luq ymm8, ymm7, ymmword ptr [{t} + 896]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm15, ymmword ptr [{t} + 992]",
                "vpmadd52luq ymm0, ymm7, ymmword ptr [{t} + 832]",
                "vpmadd52huq ymm4, ymm7, ymmword ptr [{t} + 832]",
                "vpandq ymm6, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm1, 52",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm6, ymm6, 44",
                "vpmadd52huq ymm2, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm6, ymm13, ymm6",
                "vpmadd52huq ymm9, ymm7, ymmword ptr [{t} + 896]",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 928]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm15, ymmword ptr [{t} + 992]",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 960]",
                "vmovdqu ymm13, ymmword ptr [{t} + 992]",
                "vmovdqu ymmword ptr [{t} + 1024], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm13, ymmword ptr [{t} + 928]",
                "vmovdqu ymmword ptr [{t} + 1056], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm12",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm13, ymmword ptr [{t} + 928]",
                "vpaddq ymm0, ymm0, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm10, ymm15",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm10, ymm15",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 928]",
                "vmovdqu ymm10, ymmword ptr [{t} + 832]",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 768]",
                "vpandq ymm13, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1088], ymm15",
                "vpsrlq ymm15, ymm0, 52",
                "vpmadd52luq ymm2, ymm10, ymm3",
                "vpmadd52huq ymm9, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm13, ymm13, 44",
                "vpaddq ymm13, ymm15, ymm13",
                "vpmadd52huq ymm1, ymm10, ymm3",
                "vpmadd52luq ymm11, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm6, ymm10, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm12, ymm10, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52luq ymm5, ymm3, ymmword ptr [{t} + 896]",
                "vpaddq ymm2, ymm8, ymm2",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm9, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm4",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 1056]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 1088]",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 1024]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm10, ymmword ptr [{t} + 1088]",
                "vmovdqu ymm10, ymmword ptr [{t} + 896]",
                "vpmadd52luq ymm6, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm7, ymm10, ymm3",
                "vpaddq ymm2, ymm2, ymm13",
                "vpmadd52huq ymm12, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm5, ymm1",
                "vpaddq ymm1, ymm1, ymm14",
                "vpmadd52huq ymm11, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm9, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpandq ymm3, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm5, ymm2, 52",
                "vpmadd52huq ymm4, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 928]",
                "vpsllq ymm3, ymm3, 44",
                "vpaddq ymm3, ymm5, ymm3",
                "vpmadd52huq ymm8, ymm10, ymmword ptr [{t} + 928]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 1088]",
                "vpaddq ymm6, ymm6, ymm7",
                "vpaddq ymm1, ymm1, ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm10, ymmword ptr [{t} + 1088]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm11",
                "vpermq ymm10, ymm1, 214",
                "vpblendd ymm11, ymm1, ymmword ptr [{t} + 640], 60",
                "vmovdqu ymm13, ymmword ptr [{t} + 640]",
                "vpblendd ymm1, ymm13, ymm1, 48",
                "vpmadd52luq ymm4, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm12",
                "vpermq ymm2, ymm6, 214",
                "vpandq ymm12, ymm11, qword ptr [{c} + 416]{{1to4}}",
                "vpblendd ymm13, ymm6, ymmword ptr [{t} + 608], 60",
                "vpsraq ymm11, ymm11, 52",
                "vmovdqu ymm14, ymmword ptr [{t} + 608]",
                "vpblendd ymm6, ymm14, ymm6, 48",
                "vpsraq ymm14, ymm1, 52",
                "vpaddq ymm0, ymm0, ymm9",
                "vpaddq ymm5, ymm5, ymm8",
                "vpaddq ymm8, ymm13, ymm11",
                "vpaddq ymm6, ymm6, ymm14",
                "vpaddq ymm3, ymm3, ymm7",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm7, ymm10, 52",
                "vpermq ymm9, ymm0, 214",
                "vpandq ymm10, ymm10, qword ptr [{c} + 416]{{1to4}}",
                "vpandq ymm11, ymm8, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm8, ymm8, 52",
                "vpaddq ymm2, ymm2, ymm7",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm12, ymm10",
                "vpermq ymm13, ymm3, 214",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm12, ymm10",
                "vpblendd ymm15, ymm0, ymmword ptr [{t} + 576], 60",
                "vmovdqu ymmword ptr [{t} + 1120], ymm1",
                "vpblendd ymm1, ymm3, ymmword ptr [{t} + 864], 60",
                "vmovdqu ymmword ptr [{t} + 1152], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 576]",
                "vpblendd ymm0, ymm14, ymm0, 48",
                "vpsraq ymm14, ymm6, 52",
                "vpaddq ymm4, ymm5, ymm4",
                "vpaddq ymm5, ymm15, ymm8",
                "vpaddq ymm0, ymm0, ymm14",
                "vmovdqu ymm8, ymmword ptr [{t} + 864]",
                "vpblendd ymm3, ymm8, ymm3, 48",
                "vpsraq ymm8, ymm2, 52",
                "vpaddq ymm8, ymm9, ymm8",
                "vpandq ymm2, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vpandq ymm6, ymm6, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm9, ymm4, 214",
                "vpandq ymm14, ymm5, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm5, ymm5, 52",
                "vpsraq ymm15, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1184], ymm0",
                "vpsraq ymm0, ymm8, 52",
                "vpandq ymm8, ymm8, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1216], ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm12, ymm2",
                "vmovdqu ymmword ptr [{t} + 1248], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm12, ymm2",
                "vmovdqu ymmword ptr [{t} + 1280], ymm2",
                "vpblendd ymm2, ymm4, ymmword ptr [{t} + 800], 60",
                "vmovdqu ymmword ptr [{t} + 1312], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 800]",
                "vpblendd ymm4, ymm14, ymm4, 48",
                "vpaddq ymm2, ymm2, ymm5",
                "vpaddq ymm4, ymm4, ymm15",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm12, ymm8",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm12, ymm8",
                "vpsrlq ymm15, ymm7, 52",
                "vmovdqu ymmword ptr [{t} + 1344], ymm8",
                "vpandq ymm8, ymm7, qword ptr [{c} + 360]{{1to4}}",
                "vpaddq ymm0, ymm9, ymm0",
                "vpsllq ymm8, ymm8, 44",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1376], ymm8",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1408], ymm8",
                "vpandq ymm8, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm2, ymm2, 52",
                "vmovdqu ymmword ptr [{t} + 1440], ymm8",
                "vpandq ymm8, ymm4, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm2",
                "vpsraq ymm2, ymm4, 52",
                "vpandq ymm4, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vmovdqu ymmword ptr [{t} + 1472], ymm8",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm7, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1504], ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52luq ymm1, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm0, ymm13, ymm0",
                "vpaddq ymm2, ymm3, ymm2",
                "vpmadd52luq ymm6, ymm11, ymm10",
                "vmovdqu ymm3, ymmword ptr [{t} + 1312]",
                "vpmadd52huq ymm3, ymm11, ymm10",
                "vpmadd52luq ymm5, ymm11, ymmword ptr [{t} + 1280]",
                "vpmadd52huq ymm14, ymm11, ymmword ptr [{t} + 1280]",
                "vpmadd52luq ymm9, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm12, ymm4",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm12, ymm4",
                "vmovdqu ymmword ptr [{t} + 1536], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm12, ymm0",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 1152]",
                "vmovdqu ymmword ptr [{t} + 1568], ymm8",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm12, ymm0",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm11, ymm0",
                "vpaddq ymm6, ymm6, ymm15",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 1248]",
                "vpmadd52huq ymm14, ymm10, ymmword ptr [{t} + 1248]",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 1376]",
                "vpmadd52luq ymm7, ymm11, ymmword ptr [{t} + 1344]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm11, ymm4",
                "vpmadd52huq ymm13, ymm11, ymmword ptr [{t} + 1344]",
                "vmovdqu ymmword ptr [{t} + 1600], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 1248]",
                "vpmadd52luq ymm2, ymm14, ymmword ptr [{t} + 1344]",
                "vmovdqu ymmword ptr [{t} + 1632], ymm0",
                "vpandq ymm0, ymm6, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1664], ymm11",
                "vpsrlq ymm11, ymm6, 52",
                "vmovdqu ymmword ptr [{t} + 1696], ymm8",
                "vmovdqu ymm8, ymmword ptr [{t} + 1408]",
                "vpmadd52huq ymm8, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm0, ymm0, 44",
                "vpmadd52huq ymm1, ymm6, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm3, ymm5, ymm3",
                "vpaddq ymm0, ymm11, ymm0",
                "vpmadd52luq ymm9, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm12, ymm14, ymm4",
                "vpaddq ymm3, ymm3, ymmword ptr [{t} + 1568]",
                "vpmadd52luq ymm7, ymm14, ymmword ptr [{t} + 1280]",
                "vmovdqu ymm5, ymmword ptr [{t} + 1440]",
                "vpmadd52luq ymm15, ymm5, ymmword ptr [{t} + 1280]",
                "vpaddq ymm0, ymm3, ymm0",
                "vpmadd52huq ymm13, ymm14, ymmword ptr [{t} + 1280]",
                "vpmadd52luq ymm2, ymm10, ymmword ptr [{t} + 1504]",
                "vpmadd52luq ymm8, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymm3, ymmword ptr [{t} + 1696]",
                "vpmadd52huq ymm3, ymm14, ymmword ptr [{t} + 1344]",
                "vpandq ymm11, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1728], ymm1",
                "vpsrlq ymm1, ymm0, 52",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm6, ymm11, 44",
                "vpmadd52huq ymm9, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm6",
                "vpmadd52luq ymm7, ymm5, ymm10",
                "vpmadd52luq ymm12, ymm5, ymmword ptr [{t} + 1344]",
                "vpaddq ymm2, ymm2, ymm15",
                "vpmadd52huq ymm13, ymm5, ymm10",
                "vmovdqu ymm6, ymmword ptr [{t} + 1664]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm6, ymmword ptr [{t} + 1632]",
                "vpmadd52huq ymm3, ymm10, ymmword ptr [{t} + 1504]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm6, ymm4",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm8, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm6, ymm7, ymmword ptr [{t} + 1600]",
                "vmovdqu ymm7, ymmword ptr [{t} + 1504]",
                "vpmadd52luq ymm12, ymm7, ymmword ptr [{t} + 1280]",
                "vmovdqu ymm15, ymmword ptr [{t} + 1248]",
                "vmovdqu ymmword ptr [{t} + 1760], ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm15, ymmword ptr [{t} + 1632]",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 1728]",
                "vpaddq ymm2, ymm2, ymm13",
                "vpmadd52huq ymm11, ymm15, ymm4",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm1, ymm6, ymm1",
                "vpaddq ymm2, ymm2, ymm9",
                "vpmadd52huq ymm10, ymm5, ymmword ptr [{t} + 1280]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm15, ymmword ptr [{t} + 1632]",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm8, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpandq ymm0, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm9, ymm1, 52",
                "vpsllq ymm0, ymm0, 44",
                "vpmadd52luq ymm12, ymm5, ymm4",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm7, ymmword ptr [{t} + 1632]",
                "vpaddq ymm0, ymm9, ymm0",
                "vpmadd52huq ymm11, ymm5, ymmword ptr [{t} + 1344]",
                "vpmadd52huq ymm13, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm0, ymm2, ymm0",
                "vpaddq ymm2, ymm3, ymm10",
                "vpmadd52huq ymm6, ymm5, ymm4",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm5, ymmword ptr [{t} + 1632]",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 1760]",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm5, ymmword ptr [{t} + 1632]",
                "vpandq ymm5, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm0, 52",
                "vpaddq ymm2, ymm2, ymm8",
                "vpmadd52luq ymm12, ymm7, ymmword ptr [{t} + 1344]",
                "vpsllq ymm5, ymm5, 44",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm7, ymmword ptr [{t} + 1632]",
                "vpmadd52huq ymm11, ymm7, ymmword ptr [{t} + 1280]",
                "vpaddq ymm5, ymm10, ymm5",
                "vpmadd52luq ymm13, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm5",
                "vpmadd52huq ymm6, ymm7, ymmword ptr [{t} + 1344]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm3, ymm7, ymm4",
                "vpermq ymm1, ymm2, 208",
                "vpermq ymm10, ymm2, 229",
                "vpmadd52huq ymm9, ymm7, ymm4",
                "vpermq ymm2, ymm2, 234",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm7, ymm12, ymm11",
                "vpmadd52luq ymm13, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmullq ymm1, ymm1, ymmword ptr [{c} + 160]",
                "vpmullq ymm10, ymm10, ymmword ptr [{c} + 192]",
                "vpaddq ymm7, ymm7, ymm14",
                "vpaddq ymm3, ymm3, ymm6",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 224]",
                "vpmadd52huq ymm5, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm4, ymm15, ymm4",
                "vpaddq ymm6, ymm8, ymm9",
                "vpermq ymm8, ymm7, 208",
                "vpermq ymm9, ymm7, 229",
                "vpaddq ymm1, ymm1, ymm10",
                "vpaddq ymm3, ymm3, ymm13",
                "vpermq ymm7, ymm7, 234",
                "vpermq ymm10, ymm4, 208",
                "vpaddq ymm1, ymm1, ymm2",
                "vpermq ymm2, ymm4, 229",
                "vpermq ymm4, ymm4, 234",
                "vpmadd52luq ymm5, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmullq ymm0, ymm8, ymmword ptr [{c} + 160]",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpermq ymm8, ymm3, 208",
                "vpermq ymm11, ymm3, 229",
                "vpmullq ymm10, ymm10, ymmword ptr [{c} + 160]",
                "vpmullq ymm9, ymm9, ymmword ptr [{c} + 192]",
                "vpermq ymm3, ymm3, 234",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 192]",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 224]",
                "vpmullq ymm7, ymm7, ymmword ptr [{c} + 224]",
                "vpmullq ymm8, ymm8, ymmword ptr [{c} + 160]",
                "vpaddq ymm0, ymm0, ymm9",
                "vpaddq ymm5, ymm6, ymm5",
                "vpmullq ymm6, ymm11, ymmword ptr [{c} + 192]",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 224]",
                "vpaddq ymm2, ymm10, ymm2",
                "vpermq ymm9, ymm5, 208",
                "vpermq ymm10, ymm5, 229",
                "vpaddq ymm2, ymm2, ymm4",
                "vpaddq ymm0, ymm0, ymm7",
                "vpermq ymm4, ymm5, 234",
                "vpaddq ymm5, ymm8, ymm6",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 448]{{1to4}}",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 440]{{1to4}}",
                "vpaddq ymm3, ymm5, ymm3",
                "vpmullq ymm5, ymm9, ymmword ptr [{c} + 160]",
                "vpmullq ymm6, ymm10, ymmword ptr [{c} + 192]",
                "vpsraq ymm7, ymm2, 48",
                "vpandq ymm2, ymm2, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm7",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 224]",
                "vpsllq ymm8, ymm7, 44",
                "vpsllq ymm9, ymm7, 36",
                "vpsubq ymm0, ymm0, ymm8",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsllq ymm7, ymm7, 16",
                "vpaddq ymm5, ymm5, ymm6",
                "vpaddq ymm2, ymm2, ymm7",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 464]{{1to4}}",
                "vpandq ymm6, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm1, ymm1, 52",
                "vpaddq ymm0, ymm0, ymm1",
                "vpaddq ymm1, ymm5, ymm4",
                "vpermq ymm4, ymm6, 161",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 456]{{1to4}}",
                "vpandq ymm5, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm3, ymm0",
                "vpsubq ymm1, ymm1, ymm9",
                "vpermq ymm3, ymm5, 161",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm4, ymmword ptr [{t} + 1216]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm4, ymmword ptr [{t} + 1184]",
                "vpandq ymm7, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm1, ymm0",
                "vpermq ymm1, ymm7, 161",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm4, ymmword ptr [{t} + 1472]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymmword ptr [{t} + 1120]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm4, ymmword ptr [{t} + 1120]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm4, ymmword ptr [{t} + 1216]",
                "vpandq ymm11, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm2, ymm0",
                "vpermq ymm2, ymm11, 161",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymmword ptr [{t} + 1184]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm4, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm5, ymm3, ymmword ptr [{t} + 1120]",
                "vpmadd52luq ymm6, ymm3, ymmword ptr [{t} + 1216]",
                "vpermq ymm0, ymm0, 161",
                "vpmadd52luq ymm7, ymm3, ymmword ptr [{t} + 1184]",
                "vpsrlq ymm13, ymm8, 52",
                "vpandq ymm14, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm10, ymm3, ymmword ptr [{t} + 1120]",
                "vpsllq ymm14, ymm14, 44",
                "vmovdqu ymmword ptr [{t} + 1792], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm11, ymm3, ymmword ptr [{t} + 1216]",
                "vpmadd52huq ymm12, ymm3, ymmword ptr [{t} + 1184]",
                "vpaddq ymm5, ymm5, ymm9",
                "vpmadd52luq ymm6, ymm1, ymmword ptr [{t} + 1120]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm13",
                "vpmadd52luq ymm7, ymm1, ymmword ptr [{t} + 1216]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm4, ymmword ptr [{t} + 1536]",
                "vpaddq ymm5, ymm5, ymm14",
                "vpmadd52luq ymm0, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm4, ymmword ptr [{t} + 1536]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm11, ymm1, ymmword ptr [{t} + 1120]",
                "vpandq ymm8, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1824], ymm3",
                "vpsrlq ymm3, ymm5, 52",
                "vpaddq ymm6, ymm6, ymm10",
                "vpsllq ymm8, ymm8, 44",
                "vpmadd52huq ymm9, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm12, ymm1, ymmword ptr [{t} + 1216]",
                "vpaddq ymm6, ymm6, ymm15",
                "vpaddq ymm3, ymm3, ymm8",
                "vpmadd52luq ymm7, ymm2, ymmword ptr [{t} + 1120]",
                "vpmadd52luq ymm13, ymm1, ymmword ptr [{t} + 1184]",
                "vpaddq ymm3, ymm6, ymm3",
                "vpmadd52luq ymm0, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm14, ymm1, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm4, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm8, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm3, 52",
                "vpmadd52luq ymm9, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm5, ymm8, 44",
                "vpmadd52huq ymm12, ymm2, ymmword ptr [{t} + 1120]",
                "vpaddq ymm7, ymm7, ymm11",
                "vpaddq ymm5, ymm10, ymm5",
                "vmovdqu ymm8, ymmword ptr [{t} + 1792]",
                "vpmadd52luq ymm13, ymm8, ymmword ptr [{t} + 1120]",
                "vmovdqu ymm10, ymmword ptr [{t} + 1824]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm10, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm14, ymm8, ymmword ptr [{t} + 1120]",
                "vpmadd52huq ymm0, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm7, ymm4",
                "vpmadd52huq ymm6, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 1536]",
                "vpaddq ymm4, ymm4, ymm5",
                "vpmadd52luq ymm9, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm11, ymm1, ymmword ptr [{t} + 1472]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm10, ymmword ptr [{t} + 1472]",
                "vpandq ymm10, ymm4, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1856], ymm0",
                "vpsrlq ymm0, ymm4, 52",
                "vpsllq ymm10, ymm10, 44",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm1, ymmword ptr [{t} + 1536]",
                "vmovdqu ymmword ptr [{t} + 1888], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm6, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm10",
                "vpmadd52huq ymm7, ymm1, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm5, ymm2, ymmword ptr [{t} + 1216]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm1, ymmword ptr [{t} + 1536]",
                "vpmadd52luq ymm11, ymm2, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm15, ymm2, ymmword ptr [{t} + 1216]",
                "vpmadd52luq ymm8, ymm2, ymmword ptr [{t} + 1472]",
                "vpmadd52huq ymm14, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm7, ymm2, ymmword ptr [{t} + 1184]",
                "vpmadd52luq ymm6, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm1, ymm13, ymm5",
                "vpmadd52huq ymm9, ymm4, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm3, ymm2, ymmword ptr [{t} + 1472]",
                "vpaddq ymm1, ymm1, ymm12",
                "vpaddq ymm5, ymm15, ymmword ptr [{t} + 1888]",
                "vmovdqu ymm10, ymmword ptr [{t} + 1792]",
                "vpmadd52luq ymm11, ymm10, ymmword ptr [{t} + 1216]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 1856]",
                "vpmadd52luq ymm14, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm8, ymm10, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 1216]",
                "vpaddq ymm0, ymm1, ymm0",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52luq ymm1, ymm2, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm3, ymm10, ymmword ptr [{t} + 1184]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm2, ymmword ptr [{t} + 1536]",
                "vpandq ymm2, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm0, 52",
                "vpaddq ymm5, ymm11, ymm5",
                "vpmadd52huq ymm6, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm12, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm2, ymm2, 44",
                "vpaddq ymm5, ymm5, ymm9",
                "vpaddq ymm2, ymm13, ymm2",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm10, ymmword ptr [{t} + 1536]",
                "vpaddq ymm7, ymm8, ymm7",
                "vpaddq ymm2, ymm5, ymm2",
                "vpmadd52luq ymm1, ymm10, ymmword ptr [{t} + 1472]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm10, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm4, ymm10, ymmword ptr [{t} + 1472]",
                "vpermq ymm8, ymm2, 236",
                "vpermq ymm2, ymm2, 225",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm12, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm7, ymm6",
                "vpermq ymm6, ymm0, 236",
                "vpermq ymm0, ymm0, 225",
                "vpaddq ymm1, ymm1, ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm3, ymm3, ymm8, 12",
                "vpaddq ymm4, ymm9, ymm4",
                "vpaddq ymm1, ymm1, ymm14",
                "vpsubq ymm2, ymm2, ymm3",
                "vpaddq ymm3, ymm5, ymm10",
                "vpaddq ymm4, ymm4, ymm12",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm5, ymm5, ymm6, 12",
                "vpermq ymm6, ymm1, 236",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 472]{{1to4}}",
                "vpermq ymm1, ymm1, 225",
                "vpsubq ymm0, ymm0, ymm5",
                "vpermq ymm5, ymm4, 236",
                "vpermq ymm4, ymm4, 225",
                "vpsraq ymm7, ymm2, 52",
                "vpandq ymm2, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vpbroadcastq ymm8, qword ptr [{m} + 16]",
                "vpblendvb ymm2, ymm2, ymmword ptr [{t} + 192], ymm8",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 480]{{1to4}}",
                "vpermq ymm9, ymm3, 236",
                "vpermq ymm3, ymm3, 225",
                "vpaddq ymm0, ymm0, ymm7",
                "vpxor xmm7, xmm7, xmm7",
                "vpblendd ymm6, ymm7, ymm6, 12",
                "vpbroadcastq ymm7, qword ptr [{m} + 8]",
                "vpblendvb ymm2, ymm2, ymmword ptr [{a}], ymm7",
                "vmovdqu ymmword ptr [{o}], ymm2",
                "vpsubq ymm1, ymm1, ymm6",
                "vpxor xmm2, xmm2, xmm2",
                "vpblendd ymm2, ymm2, ymm5, 12",
                "vpsraq ymm5, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsubq ymm2, ymm4, ymm2",
                "vpaddq ymm1, ymm1, ymm5",
                "vpxor xmm4, xmm4, xmm4",
                "vpblendd ymm4, ymm4, ymm9, 12",
                "vpblendvb ymm0, ymm0, ymmword ptr [{t} + 64], ymm8",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 488]{{1to4}}",
                "vpsraq ymm5, ymm1, 52",
                "vpsubq ymm3, ymm3, ymm4",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpblendvb ymm0, ymm0, ymmword ptr [{a} + 32], ymm7",
                "vmovdqu ymmword ptr [{o} + 32], ymm0",
                "vpaddq ymm0, ymm2, ymm5",
                "vpaddq ymm2, ymm3, qword ptr [{c} + 496]{{1to4}}",
                "vpblendvb ymm1, ymm1, ymmword ptr [{t} + 128], ymm8",
                "vpsraq ymm3, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpblendvb ymm1, ymm1, ymmword ptr [{a} + 64], ymm7",
                "vmovdqu ymmword ptr [{o} + 64], ymm1",
                "vpaddq ymm1, ymm2, ymm3",
                "vpblendvb ymm0, ymm0, ymmword ptr [{t} + 96], ymm8",
                "vpblendvb ymm1, ymm1, ymmword ptr [{t} + 160], ymm8",
                "vpblendvb ymm0, ymm0, ymmword ptr [{a} + 96], ymm7",
                "vmovdqu ymmword ptr [{o} + 96], ymm0",
                "vpblendvb ymm0, ymm1, ymmword ptr [{a} + 128], ymm7",
                "vmovdqu ymmword ptr [{o} + 128], ymm0",
                "vzeroupper",
                a = in(reg) a,
                b = in(reg) b,
                m = in(reg) m,
                o = in(reg) o,
                t = in(reg) t,
                c = in(reg) PROJ_CONSTS.0.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Variable-time P-256 homogeneous projective addition (`add-1998-cmo-2`,
    /// 4 rounds, 949 instructions, 300 multiply-adds) under mask `[neg]`.
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`Ifma::get`); `a`, `b`, and `o` must point to 32-byte-
    /// aligned 20-word `Lanes<5>` buffers (`o` disjoint from `a` and `b`); `m`
    /// must point to 1 mask word (`0` or `u64::MAX`); `t` must point to a
    /// disjoint 32-byte-aligned spill buffer of at least 240 words.
    #[cfg(feature = "std")]
    #[inline(never)]
    unsafe fn p256_proj_add_vt(
        a: *const u64,
        b: *const u64,
        m: *const u64,
        o: *mut u64,
        t: *mut u64,
    ) {
        // SAFETY: caller proves AVX-512 IFMA (`Ifma::get`), `a`, `b`, `o`
        // point to 32-byte-aligned 20-word `Lanes<5>` buffers (`o` and `t`
        // disjoint from inputs and each other), `m` holds the kernel's
        // mask words, and `t` has at least 240 words. Only
        // `ymm0..ymm15` are written, all sixteen are declared clobbered,
        // and the block ends with `vzeroupper`.
        unsafe {
            asm!(
                ".p2align 6",
                "vmovdqu ymm0, ymmword ptr [{b} + 128]",
                "vpmullq ymm1, ymm0, ymmword ptr [{c} + 160]",
                "vmovdqu ymm2, ymmword ptr [{b}]",
                "vpmullq ymm3, ymm2, ymmword ptr [{c} + 160]",
                "vpermq ymm4, ymmword ptr [{a}], 38",
                "vpermq ymm5, ymmword ptr [{a} + 32], 38",
                "vmovdqu ymm6, ymmword ptr [{b} + 32]",
                "vpmullq ymm7, ymm6, ymmword ptr [{c} + 160]",
                "vmovdqu ymm8, ymmword ptr [{b} + 64]",
                "vpmullq ymm9, ymm8, ymmword ptr [{c} + 160]",
                "vpermq ymm10, ymmword ptr [{a} + 64], 38",
                "vpermq ymm11, ymmword ptr [{a} + 96], 38",
                "vmovdqu ymm12, ymmword ptr [{b} + 96]",
                "vpmullq ymm13, ymm12, ymmword ptr [{c} + 160]",
                "vpermq ymm14, ymmword ptr [{a} + 128], 38",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 400]{{1to4}}",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 384]{{1to4}}",
                "vpsraq ymm15, ymm1, 48",
                "vpaddq ymm7, ymm7, qword ptr [{c} + 392]{{1to4}}",
                "vpandq ymm1, ymm1, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm15",
                "vmovdqu ymmword ptr [{t}], ymm11",
                "vpsllq ymm11, ymm15, 44",
                "vpaddq ymm13, ymm13, qword ptr [{c} + 424]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 32], ymm14",
                "vpsllq ymm14, ymm15, 36",
                "vpsubq ymm7, ymm7, ymm11",
                "vpsubq ymm11, ymm13, ymm14",
                "vpsllq ymm13, ymm15, 16",
                "vpsraq ymm14, ymm3, 52",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm7, ymm7, ymm14",
                "vpbroadcastq ymm14, qword ptr [{m}]",
                "vpblendvb ymm2, ymm2, ymm3, ymm14",
                "vpaddq ymm1, ymm1, ymm13",
                "vpsraq ymm3, ymm7, 52",
                "vpandq ymm7, ymm7, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm13, ymm2, 137",
                "vpaddq ymm3, ymm9, ymm3",
                "vpblendvb ymm6, ymm6, ymm7, ymm14",
                "vpandq ymm7, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm3, ymm3, 52",
                "vpermq ymm9, ymm6, 137",
                "vpaddq ymm3, ymm11, ymm3",
                "vpblendvb ymm7, ymm8, ymm7, ymm14",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymm13",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymm13",
                "vpandq ymm15, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 64], ymm6",
                "vpermq ymm6, ymm7, 137",
                "vpsraq ymm3, ymm3, 52",
                "vpaddq ymm1, ymm1, ymm3",
                "vpblendvb ymm3, ymm12, ymm15, ymm14",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm4, ymm9",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymm9",
                "vpblendvb ymm0, ymm0, ymm1, ymm14",
                "vpermq ymm1, ymm3, 137",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm4, ymm6",
                "vmovdqu ymmword ptr [{t} + 96], ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm4, ymm6",
                "vmovdqu ymmword ptr [{t} + 128], ymm7",
                "vpermq ymm7, ymm0, 137",
                "vmovdqu ymmword ptr [{t} + 160], ymm0",
                "vpsrlq ymm0, ymm8, 52",
                "vmovdqu ymmword ptr [{t} + 192], ymm2",
                "vpandq ymm2, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpsllq ymm2, ymm2, 44",
                "vmovdqu ymmword ptr [{t} + 224], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 256], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm12, ymm5, ymm13",
                "vpmadd52huq ymm15, ymm5, ymm13",
                "vmovdqu ymmword ptr [{t} + 288], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm4, ymm1",
                "vmovdqu ymmword ptr [{t} + 320], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm4, ymm1",
                "vpmadd52luq ymm14, ymm5, ymm9",
                "vpmadd52huq ymm3, ymm5, ymm9",
                "vpmadd52luq ymm10, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 352], ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm11, ymm12, ymm11",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymm7",
                "vpaddq ymm0, ymm11, ymm0",
                "vpmadd52luq ymm2, ymm5, ymm6",
                "vpmadd52huq ymm15, ymm5, ymm6",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 256]",
                "vpmadd52luq ymm14, ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm3, ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm1, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymm7",
                "vpandq ymm4, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 384], ymm3",
                "vpsrlq ymm3, ymm0, 52",
                "vpsllq ymm4, ymm4, 44",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm12, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm4",
                "vpmadd52luq ymm2, ymm9, ymmword ptr [{t} + 224]",
                "vpmadd52huq ymm15, ymm9, ymmword ptr [{t} + 224]",
                "vpaddq ymm4, ymm14, ymmword ptr [{t} + 320]",
                "vpmadd52luq ymm10, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm4, ymmword ptr [{t} + 288]",
                "vpmadd52luq ymm1, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm11, ymm6, ymmword ptr [{t} + 224]",
                "vpaddq ymm0, ymm4, ymm3",
                "vpmadd52luq ymm8, ymm13, ymmword ptr [{t} + 32]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm5, ymm7",
                "vpmadd52luq ymm2, ymm13, ymmword ptr [{t}]",
                "vpmadd52huq ymm15, ymm13, ymmword ptr [{t}]",
                "vpandq ymm4, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 416], ymm15",
                "vpsrlq ymm15, ymm0, 52",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm4, ymm4, 44",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm15, ymm4",
                "vpmadd52huq ymm11, ymm13, ymmword ptr [{t} + 32]",
                "vpmadd52luq ymm1, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymm13, ymmword ptr [{t} + 224]",
                "vpmadd52luq ymm3, ymm13, ymmword ptr [{t} + 352]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm5, ymmword ptr [{t} + 352]",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 384]",
                "vmovdqu ymmword ptr [{t} + 448], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm5, ymm7",
                "vmovdqu ymmword ptr [{t} + 480], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm13, ymm7",
                "vpaddq ymm2, ymm2, ymm12",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 352]",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm13, ymm7",
                "vpmadd52luq ymm15, ymm9, ymmword ptr [{t}]",
                "vpmadd52luq ymm3, ymm6, ymmword ptr [{t}]",
                "vpandq ymm5, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 512], ymm7",
                "vpsrlq ymm7, ymm2, 52",
                "vpmadd52huq ymm11, ymm13, ymmword ptr [{t} + 352]",
                "vmovdqu ymm13, ymmword ptr [{t}]",
                "vpmadd52luq ymm10, ymm13, ymmword ptr [{t} + 352]",
                "vpsllq ymm5, ymm5, 44",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmadd52huq ymm12, ymm13, ymm9",
                "vpmadd52luq ymm14, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm4, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm1, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm7, ymm8, ymm15",
                "vpmadd52luq ymm3, ymm9, ymmword ptr [{t} + 32]",
                "vpmadd52huq ymm0, ymm13, ymmword ptr [{t} + 352]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 416]",
                "vpmadd52huq ymm11, ymm13, ymm6",
                "vpmadd52luq ymm10, ymm6, ymmword ptr [{t} + 32]",
                "vpaddq ymm7, ymm7, ymmword ptr [{t} + 480]",
                "vpaddq ymm8, ymm12, ymmword ptr [{t} + 448]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymm15, ymmword ptr [{t} + 32]",
                "vmovdqu ymmword ptr [{t} + 544], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm15, ymmword ptr [{t} + 512]",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmadd52luq ymm4, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm13, ymmword ptr [{t} + 512]",
                "vpaddq ymm3, ymm3, ymm8",
                "vpmadd52huq ymm0, ymm15, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm13, ymmword ptr [{t} + 512]",
                "vpandq ymm7, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm8, ymm5, 52",
                "vpmadd52huq ymm11, ymm15, ymm9",
                "vpaddq ymm1, ymm3, ymm1",
                "vpmadd52huq ymm14, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm3, ymm7, 44",
                "vpaddq ymm3, ymm8, ymm3",
                "vpmadd52huq ymm12, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm15, ymmword ptr [{t} + 512]",
                "vpaddq ymm1, ymm1, ymm3",
                "vpmadd52luq ymm2, ymm15, ymmword ptr [{t} + 352]",
                "vpmadd52luq ymm4, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm6, ymm15, ymmword ptr [{t} + 352]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm8, ymm1, 237",
                "vpermq ymm1, ymm1, 120",
                "vpaddq ymm9, ymm11, ymmword ptr [{t} + 544]",
                "vpmadd52luq ymm12, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm9, ymm14",
                "vpaddq ymm0, ymm2, ymm0",
                "vpxor xmm2, xmm2, xmm2",
                "vpblendd ymm2, ymm2, ymm8, 15",
                "vpermq ymm8, ymm5, 237",
                "vpermq ymm5, ymm5, 120",
                "vpaddq ymm3, ymm10, ymm3",
                "vpaddq ymm6, ymm7, ymm6",
                "vpaddq ymm0, ymm0, ymm4",
                "vpsubq ymm1, ymm1, ymm2",
                "vpermq ymm2, ymm3, 237",
                "vpermq ymm3, ymm3, 120",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpaddq ymm4, ymm6, ymm12",
                "vpxor xmm6, xmm6, xmm6",
                "vpblendd ymm6, ymm6, ymm8, 15",
                "vpermq ymm7, ymm0, 237",
                "vpermq ymm0, ymm0, 120",
                "vpsubq ymm5, ymm5, ymm6",
                "vpermq ymm6, ymm4, 237",
                "vpermq ymm4, ymm4, 120",
                "vpxor xmm8, xmm8, xmm8",
                "vpblendd ymm2, ymm8, ymm2, 15",
                "vpaddq ymm5, ymm5, qword ptr [{c} + 440]{{1to4}}",
                "vpsubq ymm2, ymm3, ymm2",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm3, ymm3, ymm7, 15",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 448]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpblendd ymm6, ymm7, ymm6, 15",
                "vpsubq ymm0, ymm0, ymm3",
                "vpsraq ymm3, ymm2, 48",
                "vpsubq ymm4, ymm4, ymm6",
                "vpandq ymm2, ymm2, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm3",
                "vpsllq ymm6, ymm3, 44",
                "vpaddq ymm4, ymm4, qword ptr [{c} + 456]{{1to4}}",
                "vpsllq ymm7, ymm3, 36",
                "vpsubq ymm5, ymm5, ymm6",
                "vpsubq ymm4, ymm4, ymm7",
                "vpsllq ymm3, ymm3, 16",
                "vpsraq ymm6, ymm1, 52",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm6",
                "vpblendd ymm6, ymm1, ymmword ptr [{a}], 48",
                "vpblendd ymm7, ymm1, ymmword ptr [{t} + 192], 48",
                "vpaddq ymm2, ymm2, ymm3",
                "vpsraq ymm3, ymm5, 52",
                "vpandq ymm5, ymm5, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm6, ymm7",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, ymm7",
                "vpaddq ymm0, ymm0, ymm3",
                "vpblendd ymm3, ymm5, ymmword ptr [{t} + 64], 48",
                "vpblendd ymm10, ymm5, ymmword ptr [{a} + 32], 48",
                "vpandq ymm11, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm6, ymm3",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm6, ymm3",
                "vpaddq ymm0, ymm4, ymm0",
                "vpblendd ymm4, ymm11, ymmword ptr [{t} + 128], 48",
                "vpblendd ymm14, ymm11, ymmword ptr [{a} + 64], 48",
                "vpandq ymm15, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 576], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm6, ymm4",
                "vmovdqu ymmword ptr [{t} + 608], ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm6, ymm4",
                "vmovdqu ymmword ptr [{t} + 640], ymm1",
                "vpsrlq ymm1, ymm8, 52",
                "vmovdqu ymmword ptr [{t} + 672], ymm14",
                "vpandq ymm14, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm2, ymm0",
                "vpblendd ymm2, ymm15, ymmword ptr [{t} + 96], 48",
                "vpsllq ymm14, ymm14, 44",
                "vmovdqu ymmword ptr [{t} + 704], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 736], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 768], ymm4",
                "vpblendd ymm4, ymm15, ymmword ptr [{a} + 96], 48",
                "vpmadd52luq ymm12, ymm10, ymm7",
                "vpmadd52huq ymm13, ymm10, ymm7",
                "vmovdqu ymmword ptr [{t} + 800], ymm15",
                "vpblendd ymm15, ymm0, ymmword ptr [{t} + 160], 48",
                "vmovdqu ymmword ptr [{t} + 832], ymm4",
                "vpblendd ymm4, ymm0, ymmword ptr [{a} + 128], 48",
                "vmovdqu ymmword ptr [{t} + 864], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm6, ymm2",
                "vmovdqu ymmword ptr [{t} + 896], ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm6, ymm2",
                "vpmadd52luq ymm11, ymm10, ymm3",
                "vpmadd52huq ymm5, ymm10, ymm3",
                "vpmadd52luq ymm14, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 928], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm9, ymm12, ymm9",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm6, ymm15",
                "vpaddq ymm1, ymm9, ymm1",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm4, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 704]",
                "vpmadd52luq ymm11, ymm7, ymmword ptr [{t} + 672]",
                "vpmadd52huq ymm5, ymm7, ymmword ptr [{t} + 672]",
                "vpmadd52huq ymm2, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, ymm15",
                "vpandq ymm6, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 960], ymm5",
                "vpsrlq ymm5, ymm1, 52",
                "vpsllq ymm6, ymm6, 44",
                "vmovdqu ymmword ptr [{t} + 992], ymm10",
                "vmovdqu ymm10, ymmword ptr [{t} + 672]",
                "vpmadd52luq ymm8, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm12, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm6",
                "vpmadd52luq ymm0, ymm10, ymm3",
                "vpmadd52huq ymm4, ymm10, ymm3",
                "vpaddq ymm6, ymm11, ymm13",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 736]",
                "vpmadd52luq ymm2, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm9, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm6, ymm5",
                "vpmadd52luq ymm8, ymm7, ymmword ptr [{t} + 896]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm15, ymmword ptr [{t} + 992]",
                "vpmadd52luq ymm0, ymm7, ymmword ptr [{t} + 832]",
                "vpmadd52huq ymm4, ymm7, ymmword ptr [{t} + 832]",
                "vpandq ymm6, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm1, 52",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm6, ymm6, 44",
                "vpmadd52huq ymm14, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm6, ymm13, ymm6",
                "vpmadd52huq ymm9, ymm7, ymmword ptr [{t} + 896]",
                "vpmadd52luq ymm2, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 928]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm15, ymmword ptr [{t} + 992]",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 960]",
                "vmovdqu ymm13, ymmword ptr [{t} + 992]",
                "vmovdqu ymmword ptr [{t} + 1024], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm13, ymmword ptr [{t} + 928]",
                "vmovdqu ymmword ptr [{t} + 1056], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm12",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm13, ymmword ptr [{t} + 928]",
                "vpaddq ymm0, ymm0, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm10, ymm15",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm10, ymm15",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 928]",
                "vmovdqu ymm10, ymmword ptr [{t} + 832]",
                "vpmadd52luq ymm5, ymm10, ymmword ptr [{t} + 768]",
                "vpandq ymm13, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1088], ymm15",
                "vpsrlq ymm15, ymm0, 52",
                "vpmadd52luq ymm14, ymm10, ymm3",
                "vpmadd52huq ymm9, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm13, ymm13, 44",
                "vpaddq ymm13, ymm15, ymm13",
                "vpmadd52huq ymm1, ymm10, ymm3",
                "vpmadd52luq ymm11, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm6, ymm10, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm12, ymm10, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52luq ymm5, ymm3, ymmword ptr [{t} + 896]",
                "vpaddq ymm8, ymm8, ymm14",
                "vpmadd52huq ymm2, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm9, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm8, ymm4",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 1056]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 1088]",
                "vpaddq ymm4, ymm4, ymmword ptr [{t} + 1024]",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm10, ymmword ptr [{t} + 1088]",
                "vmovdqu ymm10, ymmword ptr [{t} + 896]",
                "vpmadd52luq ymm6, ymm10, ymmword ptr [{t} + 768]",
                "vpmadd52huq ymm7, ymm10, ymm3",
                "vpaddq ymm3, ymm4, ymm13",
                "vpmadd52huq ymm12, ymm10, ymmword ptr [{t} + 768]",
                "vpaddq ymm1, ymm5, ymm1",
                "vpaddq ymm1, ymm1, ymm2",
                "vpmadd52huq ymm11, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm9, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpandq ymm2, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm4, ymm3, 52",
                "vpmadd52huq ymm8, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm0, ymm10, ymmword ptr [{t} + 928]",
                "vpsllq ymm2, ymm2, 44",
                "vpaddq ymm2, ymm4, ymm2",
                "vpmadd52huq ymm14, ymm10, ymmword ptr [{t} + 928]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm10, ymmword ptr [{t} + 1088]",
                "vpaddq ymm5, ymm6, ymm7",
                "vpaddq ymm1, ymm1, ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm10, ymmword ptr [{t} + 1088]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm11",
                "vpermq ymm7, ymm1, 214",
                "vpblendd ymm10, ymm1, ymmword ptr [{t} + 640], 60",
                "vmovdqu ymm11, ymmword ptr [{t} + 640]",
                "vpblendd ymm1, ymm11, ymm1, 48",
                "vpmadd52luq ymm8, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm12",
                "vpermq ymm3, ymm5, 214",
                "vpandq ymm11, ymm10, qword ptr [{c} + 416]{{1to4}}",
                "vpblendd ymm12, ymm5, ymmword ptr [{t} + 608], 60",
                "vpsraq ymm10, ymm10, 52",
                "vmovdqu ymm13, ymmword ptr [{t} + 608]",
                "vpblendd ymm5, ymm13, ymm5, 48",
                "vpsraq ymm13, ymm1, 52",
                "vpaddq ymm0, ymm0, ymm9",
                "vpaddq ymm4, ymm4, ymm14",
                "vpaddq ymm9, ymm12, ymm10",
                "vpaddq ymm5, ymm5, ymm13",
                "vpaddq ymm2, ymm2, ymm6",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm6, ymm7, 52",
                "vpermq ymm10, ymm0, 214",
                "vpandq ymm7, ymm7, qword ptr [{c} + 416]{{1to4}}",
                "vpandq ymm12, ymm9, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm9, ymm9, 52",
                "vpaddq ymm3, ymm3, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm11, ymm7",
                "vpermq ymm13, ymm2, 214",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm11, ymm7",
                "vpblendd ymm15, ymm0, ymmword ptr [{t} + 576], 60",
                "vmovdqu ymmword ptr [{t} + 1120], ymm1",
                "vpblendd ymm1, ymm2, ymmword ptr [{t} + 864], 60",
                "vmovdqu ymmword ptr [{t} + 1152], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 576]",
                "vpblendd ymm0, ymm14, ymm0, 48",
                "vpsraq ymm14, ymm5, 52",
                "vpaddq ymm4, ymm4, ymm8",
                "vpaddq ymm8, ymm15, ymm9",
                "vpaddq ymm0, ymm0, ymm14",
                "vmovdqu ymm9, ymmword ptr [{t} + 864]",
                "vpblendd ymm2, ymm9, ymm2, 48",
                "vpsraq ymm9, ymm3, 52",
                "vpaddq ymm9, ymm10, ymm9",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpandq ymm5, ymm5, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm10, ymm4, 214",
                "vpandq ymm14, ymm8, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm8, ymm8, 52",
                "vpsraq ymm15, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1184], ymm0",
                "vpsraq ymm0, ymm9, 52",
                "vpandq ymm9, ymm9, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1216], ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm11, ymm3",
                "vmovdqu ymmword ptr [{t} + 1248], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm11, ymm3",
                "vmovdqu ymmword ptr [{t} + 1280], ymm3",
                "vpblendd ymm3, ymm4, ymmword ptr [{t} + 800], 60",
                "vmovdqu ymmword ptr [{t} + 1312], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 800]",
                "vpblendd ymm4, ymm14, ymm4, 48",
                "vpaddq ymm3, ymm3, ymm8",
                "vpaddq ymm4, ymm4, ymm15",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm11, ymm9",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm11, ymm9",
                "vpsrlq ymm15, ymm6, 52",
                "vmovdqu ymmword ptr [{t} + 1344], ymm9",
                "vpandq ymm9, ymm6, qword ptr [{c} + 360]{{1to4}}",
                "vpaddq ymm0, ymm10, ymm0",
                "vpsllq ymm9, ymm9, 44",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1376], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1408], ymm9",
                "vpandq ymm9, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm3, ymm3, 52",
                "vmovdqu ymmword ptr [{t} + 1440], ymm9",
                "vpandq ymm9, ymm4, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm3",
                "vpsraq ymm3, ymm4, 52",
                "vpandq ymm4, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vmovdqu ymmword ptr [{t} + 1472], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm6, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1504], ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52luq ymm1, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm0, ymm13, ymm0",
                "vpaddq ymm2, ymm2, ymm3",
                "vpmadd52luq ymm5, ymm12, ymm7",
                "vmovdqu ymm3, ymmword ptr [{t} + 1312]",
                "vpmadd52huq ymm3, ymm12, ymm7",
                "vpmadd52luq ymm8, ymm12, ymmword ptr [{t} + 1280]",
                "vpmadd52huq ymm14, ymm12, ymmword ptr [{t} + 1280]",
                "vpmadd52luq ymm10, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm11, ymm4",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm11, ymm4",
                "vmovdqu ymmword ptr [{t} + 1536], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm11, ymm0",
                "vpaddq ymm5, ymm5, ymmword ptr [{t} + 1152]",
                "vmovdqu ymmword ptr [{t} + 1568], ymm9",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm11, ymm0",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm12, ymm0",
                "vpaddq ymm5, ymm5, ymm15",
                "vpmadd52luq ymm8, ymm7, ymmword ptr [{t} + 1248]",
                "vpmadd52huq ymm14, ymm7, ymmword ptr [{t} + 1248]",
                "vpaddq ymm5, ymm5, ymmword ptr [{t} + 1376]",
                "vpmadd52luq ymm6, ymm12, ymmword ptr [{t} + 1344]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm12, ymm4",
                "vpmadd52huq ymm13, ymm12, ymmword ptr [{t} + 1344]",
                "vmovdqu ymmword ptr [{t} + 1600], ymm14",
                "vmovdqu ymm14, ymmword ptr [{t} + 1248]",
                "vpmadd52luq ymm2, ymm14, ymmword ptr [{t} + 1344]",
                "vmovdqu ymmword ptr [{t} + 1632], ymm0",
                "vpandq ymm0, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1664], ymm12",
                "vpsrlq ymm12, ymm5, 52",
                "vmovdqu ymmword ptr [{t} + 1696], ymm9",
                "vmovdqu ymm9, ymmword ptr [{t} + 1408]",
                "vpmadd52huq ymm9, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm0, ymm0, 44",
                "vpmadd52huq ymm1, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm3, ymm8, ymm3",
                "vpaddq ymm0, ymm12, ymm0",
                "vpmadd52luq ymm10, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm11, ymm14, ymm4",
                "vpaddq ymm3, ymm3, ymmword ptr [{t} + 1568]",
                "vpmadd52luq ymm6, ymm14, ymmword ptr [{t} + 1280]",
                "vmovdqu ymm8, ymmword ptr [{t} + 1440]",
                "vpmadd52luq ymm15, ymm8, ymmword ptr [{t} + 1280]",
                "vpaddq ymm0, ymm3, ymm0",
                "vpmadd52huq ymm13, ymm14, ymmword ptr [{t} + 1280]",
                "vpmadd52luq ymm2, ymm7, ymmword ptr [{t} + 1504]",
                "vpmadd52luq ymm9, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymm3, ymmword ptr [{t} + 1696]",
                "vpmadd52huq ymm3, ymm14, ymmword ptr [{t} + 1344]",
                "vpandq ymm12, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1728], ymm1",
                "vpsrlq ymm1, ymm0, 52",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm5, ymm12, 44",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm5",
                "vpmadd52luq ymm6, ymm8, ymm7",
                "vpmadd52luq ymm11, ymm8, ymmword ptr [{t} + 1344]",
                "vpaddq ymm2, ymm2, ymm15",
                "vpmadd52huq ymm13, ymm8, ymm7",
                "vmovdqu ymm5, ymmword ptr [{t} + 1664]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 1632]",
                "vpmadd52huq ymm3, ymm7, ymmword ptr [{t} + 1504]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm5, ymm4",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm9, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm5, ymm6, ymmword ptr [{t} + 1600]",
                "vmovdqu ymm6, ymmword ptr [{t} + 1504]",
                "vpmadd52luq ymm11, ymm6, ymmword ptr [{t} + 1280]",
                "vmovdqu ymm15, ymmword ptr [{t} + 1248]",
                "vmovdqu ymmword ptr [{t} + 1760], ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm15, ymmword ptr [{t} + 1632]",
                "vpaddq ymm5, ymm5, ymmword ptr [{t} + 1728]",
                "vpaddq ymm2, ymm2, ymm13",
                "vpmadd52huq ymm12, ymm15, ymm4",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm1, ymm5, ymm1",
                "vpaddq ymm2, ymm2, ymm10",
                "vpmadd52huq ymm7, ymm8, ymmword ptr [{t} + 1280]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm15, ymmword ptr [{t} + 1632]",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm9, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpandq ymm0, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm1, 52",
                "vpsllq ymm0, ymm0, 44",
                "vpmadd52luq ymm11, ymm8, ymm4",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm6, ymmword ptr [{t} + 1632]",
                "vpaddq ymm0, ymm10, ymm0",
                "vpmadd52huq ymm12, ymm8, ymmword ptr [{t} + 1344]",
                "vpmadd52huq ymm13, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm0, ymm2, ymm0",
                "vpaddq ymm2, ymm3, ymm7",
                "vpmadd52huq ymm5, ymm8, ymm4",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm8, ymmword ptr [{t} + 1632]",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 1760]",
                "vpmadd52luq ymm14, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm8, ymmword ptr [{t} + 1632]",
                "vpandq ymm8, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm0, 52",
                "vpaddq ymm2, ymm2, ymm9",
                "vpmadd52luq ymm11, ymm6, ymmword ptr [{t} + 1344]",
                "vpsllq ymm8, ymm8, 44",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm6, ymmword ptr [{t} + 1632]",
                "vpmadd52huq ymm12, ymm6, ymmword ptr [{t} + 1280]",
                "vpaddq ymm8, ymm10, ymm8",
                "vpmadd52luq ymm13, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm8",
                "vpmadd52huq ymm5, ymm6, ymmword ptr [{t} + 1344]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm14, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm3, ymm6, ymm4",
                "vpermq ymm1, ymm2, 208",
                "vpermq ymm10, ymm2, 229",
                "vpmadd52huq ymm7, ymm6, ymm4",
                "vpermq ymm2, ymm2, 234",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm6, ymm11, ymm12",
                "vpmadd52luq ymm13, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmullq ymm1, ymm1, ymmword ptr [{c} + 160]",
                "vpmullq ymm10, ymm10, ymmword ptr [{c} + 192]",
                "vpaddq ymm6, ymm6, ymm14",
                "vpaddq ymm3, ymm3, ymm5",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 224]",
                "vpmadd52huq ymm8, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm4, ymm15, ymm4",
                "vpaddq ymm5, ymm9, ymm7",
                "vpermq ymm7, ymm6, 208",
                "vpermq ymm9, ymm6, 229",
                "vpaddq ymm1, ymm1, ymm10",
                "vpaddq ymm3, ymm3, ymm13",
                "vpermq ymm6, ymm6, 234",
                "vpermq ymm10, ymm4, 208",
                "vpaddq ymm1, ymm1, ymm2",
                "vpermq ymm2, ymm4, 229",
                "vpermq ymm4, ymm4, 234",
                "vpmadd52luq ymm8, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmullq ymm0, ymm7, ymmword ptr [{c} + 160]",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpermq ymm7, ymm3, 208",
                "vpermq ymm11, ymm3, 229",
                "vpmullq ymm10, ymm10, ymmword ptr [{c} + 160]",
                "vpmullq ymm9, ymm9, ymmword ptr [{c} + 192]",
                "vpermq ymm3, ymm3, 234",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 192]",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 224]",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 224]",
                "vpmullq ymm7, ymm7, ymmword ptr [{c} + 160]",
                "vpaddq ymm0, ymm0, ymm9",
                "vpaddq ymm5, ymm5, ymm8",
                "vpmullq ymm8, ymm11, ymmword ptr [{c} + 192]",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 224]",
                "vpaddq ymm2, ymm10, ymm2",
                "vpermq ymm9, ymm5, 208",
                "vpermq ymm10, ymm5, 229",
                "vpaddq ymm2, ymm2, ymm4",
                "vpaddq ymm0, ymm0, ymm6",
                "vpermq ymm4, ymm5, 234",
                "vpaddq ymm5, ymm7, ymm8",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 448]{{1to4}}",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 440]{{1to4}}",
                "vpaddq ymm3, ymm5, ymm3",
                "vpmullq ymm5, ymm9, ymmword ptr [{c} + 160]",
                "vpmullq ymm6, ymm10, ymmword ptr [{c} + 192]",
                "vpsraq ymm7, ymm2, 48",
                "vpandq ymm2, ymm2, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm1, ymm1, ymm7",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 224]",
                "vpsllq ymm8, ymm7, 44",
                "vpsllq ymm9, ymm7, 36",
                "vpsubq ymm0, ymm0, ymm8",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsllq ymm7, ymm7, 16",
                "vpaddq ymm5, ymm5, ymm6",
                "vpaddq ymm2, ymm2, ymm7",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 464]{{1to4}}",
                "vpandq ymm6, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm1, ymm1, 52",
                "vpaddq ymm0, ymm0, ymm1",
                "vpaddq ymm1, ymm5, ymm4",
                "vpermq ymm4, ymm6, 161",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm5, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 456]{{1to4}}",
                "vpermq ymm5, ymm5, 161",
                "vpaddq ymm0, ymm3, ymm0",
                "vpsubq ymm1, ymm1, ymm9",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm4, ymmword ptr [{t} + 1216]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm4, ymmword ptr [{t} + 1184]",
                "vpandq ymm7, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm1, ymm0",
                "vpermq ymm1, ymm7, 161",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm4, ymmword ptr [{t} + 1472]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm4, ymmword ptr [{t} + 1120]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm4, ymmword ptr [{t} + 1120]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm4, ymmword ptr [{t} + 1216]",
                "vpandq ymm11, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm2, ymm0",
                "vpermq ymm2, ymm11, 161",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm4, ymmword ptr [{t} + 1184]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm4, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm3, ymm5, ymmword ptr [{t} + 1120]",
                "vpmadd52luq ymm6, ymm5, ymmword ptr [{t} + 1216]",
                "vpermq ymm0, ymm0, 161",
                "vpmadd52luq ymm7, ymm5, ymmword ptr [{t} + 1184]",
                "vpsrlq ymm13, ymm8, 52",
                "vpandq ymm14, ymm8, qword ptr [{c} + 360]{{1to4}}",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm8, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm10, ymm5, ymmword ptr [{t} + 1120]",
                "vpsllq ymm14, ymm14, 44",
                "vmovdqu ymmword ptr [{t} + 1792], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm11, ymm5, ymmword ptr [{t} + 1216]",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 1184]",
                "vpaddq ymm3, ymm3, ymm9",
                "vpmadd52luq ymm6, ymm1, ymmword ptr [{t} + 1120]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm13",
                "vpmadd52luq ymm7, ymm1, ymmword ptr [{t} + 1216]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm4, ymmword ptr [{t} + 1536]",
                "vpaddq ymm3, ymm3, ymm14",
                "vpmadd52luq ymm0, ymm8, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm4, ymmword ptr [{t} + 1536]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm8, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm11, ymm1, ymmword ptr [{t} + 1120]",
                "vpandq ymm8, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1824], ymm5",
                "vpsrlq ymm5, ymm3, 52",
                "vpaddq ymm6, ymm6, ymm10",
                "vpsllq ymm8, ymm8, 44",
                "vpmadd52huq ymm9, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm12, ymm1, ymmword ptr [{t} + 1216]",
                "vpaddq ymm6, ymm6, ymm15",
                "vpaddq ymm5, ymm5, ymm8",
                "vpmadd52luq ymm7, ymm2, ymmword ptr [{t} + 1120]",
                "vpmadd52luq ymm13, ymm1, ymmword ptr [{t} + 1184]",
                "vpaddq ymm5, ymm6, ymm5",
                "vpmadd52luq ymm0, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm14, ymm1, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm4, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm8, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm5, 52",
                "vpmadd52luq ymm9, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm3, ymm8, 44",
                "vpmadd52huq ymm12, ymm2, ymmword ptr [{t} + 1120]",
                "vpaddq ymm7, ymm7, ymm11",
                "vpaddq ymm3, ymm10, ymm3",
                "vmovdqu ymm8, ymmword ptr [{t} + 1792]",
                "vpmadd52luq ymm13, ymm8, ymmword ptr [{t} + 1120]",
                "vmovdqu ymm10, ymmword ptr [{t} + 1824]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm10, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm14, ymm8, ymmword ptr [{t} + 1120]",
                "vpmadd52huq ymm0, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm7, ymm4",
                "vpmadd52huq ymm6, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 1536]",
                "vpaddq ymm3, ymm4, ymm3",
                "vpmadd52luq ymm9, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm10, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm11, ymm1, ymmword ptr [{t} + 1472]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm10, ymmword ptr [{t} + 1472]",
                "vpandq ymm10, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1856], ymm0",
                "vpsrlq ymm0, ymm3, 52",
                "vpsllq ymm10, ymm10, 44",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm1, ymmword ptr [{t} + 1536]",
                "vmovdqu ymmword ptr [{t} + 1888], ymm14",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm6, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm10",
                "vpmadd52huq ymm7, ymm1, ymmword ptr [{t} + 1472]",
                "vpmadd52luq ymm4, ymm2, ymmword ptr [{t} + 1216]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm1, ymmword ptr [{t} + 1536]",
                "vpmadd52luq ymm11, ymm2, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm15, ymm2, ymmword ptr [{t} + 1216]",
                "vpmadd52luq ymm8, ymm2, ymmword ptr [{t} + 1472]",
                "vpmadd52huq ymm14, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm7, ymm2, ymmword ptr [{t} + 1184]",
                "vpmadd52luq ymm6, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm1, ymm13, ymm4",
                "vpmadd52huq ymm9, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm5, ymm2, ymmword ptr [{t} + 1472]",
                "vpaddq ymm1, ymm1, ymm12",
                "vpaddq ymm4, ymm15, ymmword ptr [{t} + 1888]",
                "vmovdqu ymm10, ymmword ptr [{t} + 1792]",
                "vpmadd52luq ymm11, ymm10, ymmword ptr [{t} + 1216]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm1, ymm1, ymmword ptr [{t} + 1856]",
                "vpmadd52luq ymm14, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm8, ymm10, ymmword ptr [{t} + 1184]",
                "vpmadd52huq ymm7, ymm10, ymmword ptr [{t} + 1216]",
                "vpaddq ymm0, ymm1, ymm0",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52luq ymm1, ymm2, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm5, ymm10, ymmword ptr [{t} + 1184]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm2, ymmword ptr [{t} + 1536]",
                "vpandq ymm2, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm0, 52",
                "vpaddq ymm4, ymm11, ymm4",
                "vpmadd52huq ymm6, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm12, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm2, ymm2, 44",
                "vpaddq ymm4, ymm4, ymm9",
                "vpaddq ymm2, ymm13, ymm2",
                "vpmadd52luq ymm14, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm10, ymmword ptr [{t} + 1536]",
                "vpaddq ymm7, ymm8, ymm7",
                "vpaddq ymm2, ymm4, ymm2",
                "vpmadd52luq ymm1, ymm10, ymmword ptr [{t} + 1472]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm10, ymmword ptr [{t} + 1536]",
                "vpmadd52huq ymm3, ymm10, ymmword ptr [{t} + 1472]",
                "vpermq ymm8, ymm2, 236",
                "vpermq ymm2, ymm2, 225",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm12, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm7, ymm6",
                "vpermq ymm6, ymm0, 236",
                "vpermq ymm0, ymm0, 225",
                "vpaddq ymm1, ymm1, ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm5, ymm5, ymm8, 12",
                "vpaddq ymm3, ymm9, ymm3",
                "vpaddq ymm1, ymm1, ymm14",
                "vpsubq ymm2, ymm2, ymm5",
                "vpaddq ymm4, ymm4, ymm10",
                "vpaddq ymm3, ymm3, ymm12",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm5, ymm5, ymm6, 12",
                "vpermq ymm6, ymm1, 236",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 472]{{1to4}}",
                "vpermq ymm1, ymm1, 225",
                "vpsubq ymm0, ymm0, ymm5",
                "vpermq ymm5, ymm3, 236",
                "vpermq ymm3, ymm3, 225",
                "vpsraq ymm7, ymm2, 52",
                "vpandq ymm2, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o}], ymm2",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 480]{{1to4}}",
                "vpermq ymm2, ymm4, 236",
                "vpermq ymm4, ymm4, 225",
                "vpaddq ymm0, ymm0, ymm7",
                "vpxor xmm7, xmm7, xmm7",
                "vpblendd ymm6, ymm7, ymm6, 12",
                "vpsubq ymm1, ymm1, ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpblendd ymm5, ymm6, ymm5, 12",
                "vpsraq ymm6, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 32], ymm0",
                "vpsubq ymm0, ymm3, ymm5",
                "vpaddq ymm1, ymm1, ymm6",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm2, ymm3, ymm2, 12",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 488]{{1to4}}",
                "vpsraq ymm3, ymm1, 52",
                "vpsubq ymm2, ymm4, ymm2",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 64], ymm1",
                "vpaddq ymm0, ymm0, ymm3",
                "vpaddq ymm1, ymm2, qword ptr [{c} + 496]{{1to4}}",
                "vpsraq ymm2, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 96], ymm0",
                "vpaddq ymm0, ymm1, ymm2",
                "vmovdqu ymmword ptr [{o} + 128], ymm0",
                "vzeroupper",
                a = in(reg) a,
                b = in(reg) b,
                m = in(reg) m,
                o = in(reg) o,
                t = in(reg) t,
                c = in(reg) PROJ_CONSTS.0.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Variable-time P-256 homogeneous projective mixed addition (`madd-1998-cmo`,
    /// `Z2 = 1`, 4 rounds with 15-product squaring on `r2`, 854 instructions,
    /// 280 multiply-adds). `b` holds `(X2, +Y2, -Y2)` in `R = 2^260` Montgomery
    /// form and `m[0]` selects lane 2 vs lane 1.
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`Ifma::get`); `a`, `b`, and `o` must point to 32-byte-
    /// aligned 20-word `Lanes<5>` buffers (`o` disjoint from `a` and `b`); `m`
    /// must point to 1 mask word (`0` or `u64::MAX`); `t` must point to a
    /// disjoint 32-byte-aligned spill buffer of at least 200 words.
    #[cfg(feature = "std")]
    #[inline(never)]
    unsafe fn p256_proj_madd_vt(
        a: *const u64,
        b: *const u64,
        m: *const u64,
        o: *mut u64,
        t: *mut u64,
    ) {
        // SAFETY: caller proves AVX-512 IFMA (`Ifma::get`), `a`, `b`, `o`
        // point to 32-byte-aligned 20-word `Lanes<5>` buffers (`o` and `t`
        // disjoint from inputs and each other), `m` holds the kernel's
        // mask words, and `t` has at least 200 words. Only
        // `ymm0..ymm15` are written, all sixteen are declared clobbered,
        // and the block ends with `vzeroupper`.
        unsafe {
            asm!(
                ".p2align 6",
                "vpermq ymm0, ymmword ptr [{b}], 216",
                "vpermq ymm1, ymmword ptr [{a} + 32], 234",
                "vpermq ymm2, ymmword ptr [{a} + 64], 234",
                "vpermq ymm3, ymmword ptr [{a} + 96], 234",
                "vpermq ymm4, ymmword ptr [{b} + 32], 216",
                "vpermq ymm5, ymmword ptr [{a}], 234",
                "vmovdqu ymm6, ymmword ptr [{b}]",
                "vpbroadcastq ymm7, qword ptr [{m}]",
                "vpblendvb ymm0, ymm6, ymm0, ymm7",
                "vpermq ymm6, ymmword ptr [{b} + 64], 216",
                "vpermq ymm8, ymmword ptr [{a} + 128], 234",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm0, ymm1",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm0, ymm2",
                "vpermq ymm11, ymmword ptr [{b} + 96], 216",
                "vpermq ymm12, ymmword ptr [{b} + 128], 216",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm0, ymm3",
                "vmovdqu ymm14, ymmword ptr [{b} + 32]",
                "vpblendvb ymm4, ymm14, ymm4, ymm7",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm0, ymm5",
                "vpermq ymm15, ymmword ptr [{a} + 128], 225",
                "vmovdqu ymmword ptr [{t}], ymm15",
                "vpermq ymm15, ymmword ptr [{a}], 225",
                "vmovdqu ymmword ptr [{t} + 32], ymm15",
                "vmovdqu ymm15, ymmword ptr [{b} + 64]",
                "vpblendvb ymm6, ymm15, ymm6, ymm7",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm0, ymm5",
                "vmovdqu ymmword ptr [{t} + 64], ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm0, ymm1",
                "vmovdqu ymmword ptr [{t} + 96], ymm15",
                "vpermq ymm15, ymmword ptr [{a} + 32], 225",
                "vmovdqu ymmword ptr [{t} + 128], ymm15",
                "vpermq ymm15, ymmword ptr [{a} + 64], 225",
                "vmovdqu ymmword ptr [{t} + 160], ymm15",
                "vmovdqu ymm15, ymmword ptr [{b} + 96]",
                "vpblendvb ymm11, ymm15, ymm11, ymm7",
                "vmovdqu ymm15, ymmword ptr [{b} + 128]",
                "vpblendvb ymm7, ymm15, ymm12, ymm7",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm0, ymm2",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm0, ymm3",
                "vmovdqu ymmword ptr [{t} + 192], ymm3",
                "vpermq ymm3, ymmword ptr [{a} + 96], 225",
                "vpmadd52luq ymm9, ymm4, ymm5",
                "vpmadd52luq ymm10, ymm4, ymm1",
                "vpmadd52luq ymm13, ymm4, ymm2",
                "vmovdqu ymmword ptr [{t} + 224], ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm14, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 256], ymm7",
                "vpsrlq ymm7, ymm14, 52",
                "vmovdqu ymmword ptr [{t} + 288], ymm11",
                "vpandq ymm11, ymm14, qword ptr [{c} + 360]{{1to4}}",
                "vpmadd52huq ymm6, ymm4, ymm5",
                "vpsllq ymm11, ymm11, 44",
                "vmovdqu ymmword ptr [{t} + 320], ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm0, ymm8",
                "vpmadd52huq ymm12, ymm4, ymm1",
                "vpmadd52huq ymm15, ymm4, ymm2",
                "vpaddq ymm9, ymm9, ymmword ptr [{t} + 96]",
                "vpmadd52luq ymm10, ymm5, ymmword ptr [{t} + 64]",
                "vmovdqu ymmword ptr [{t} + 352], ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm0, ymm8",
                "vpaddq ymm0, ymm9, ymm7",
                "vpmadd52luq ymm13, ymm1, ymmword ptr [{t} + 64]",
                "vpmadd52luq ymm3, ymm14, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm11",
                "vpmadd52luq ymm6, ymm2, ymmword ptr [{t} + 64]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm14, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 64]",
                "vpmadd52huq ymm15, ymm1, ymmword ptr [{t} + 64]",
                "vpandq ymm9, ymm0, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm11, ymm0, 52",
                "vpaddq ymm10, ymm10, ymmword ptr [{t} + 320]",
                "vpsllq ymm9, ymm9, 44",
                "vpmadd52huq ymm4, ymm2, ymmword ptr [{t} + 64]",
                "vmovdqu ymmword ptr [{t} + 384], ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm14, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm9, ymm11, ymm9",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm14, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm13, ymm5, ymmword ptr [{t} + 288]",
                "vpaddq ymm7, ymm10, ymm7",
                "vpmadd52luq ymm3, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm6, ymm5, ymmword ptr [{t} + 256]",
                "vpaddq ymm7, ymm7, ymm9",
                "vpmadd52huq ymm15, ymm5, ymmword ptr [{t} + 288]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm4, ymm5, ymmword ptr [{t} + 256]",
                "vpmadd52huq ymm2, ymm0, qword ptr [{c} + 352]{{1to4}}",
                "vpandq ymm5, ymm7, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm10, ymm7, 52",
                "vpaddq ymm12, ymm13, ymm12",
                "vpmadd52huq ymm11, ymm0, qword ptr [{c} + 368]{{1to4}}",
                "vpsllq ymm5, ymm5, 44",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm8, ymmword ptr [{t} + 352]",
                "vpaddq ymm5, ymm10, ymm5",
                "vpmadd52huq ymm3, ymm7, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymm10, ymmword ptr [{t} + 352]",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm10, ymmword ptr [{t} + 192]",
                "vpmadd52huq ymm9, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 416], ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm10, ymm8",
                "vpmadd52luq ymm2, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm10, ymmword ptr [{t} + 192]",
                "vpaddq ymm10, ymm12, ymm11",
                "vmovdqu ymm11, ymmword ptr [{t} + 64]",
                "vpmadd52luq ymm13, ymm11, ymmword ptr [{t} + 192]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52luq ymm12, ymm11, ymm8",
                "vpaddq ymm5, ymm10, ymm5",
                "vpmadd52luq ymm14, ymm1, ymmword ptr [{t} + 288]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm4, ymm11, ymmword ptr [{t} + 192]",
                "vpmadd52luq ymm9, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 448], ymm3",
                "vpandq ymm3, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 480], ymm9",
                "vpsrlq ymm9, ymm5, 52",
                "vpmadd52luq ymm2, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm11, ymm8",
                "vpsllq ymm3, ymm3, 44",
                "vpaddq ymm3, ymm9, ymm3",
                "vmovdqu ymm9, ymmword ptr [{t} + 288]",
                "vpmadd52luq ymm13, ymm9, ymmword ptr [{t} + 384]",
                "vpmadd52luq ymm12, ymm9, ymmword ptr [{t} + 192]",
                "vpaddq ymm6, ymm6, ymm14",
                "vpmadd52huq ymm0, ymm9, ymm1",
                "vpmadd52huq ymm10, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm15",
                "vpmadd52huq ymm4, ymm9, ymmword ptr [{t} + 384]",
                "vmovdqu ymm11, ymmword ptr [{t} + 480]",
                "vpmadd52luq ymm11, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 448]",
                "vpmadd52huq ymm2, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm7, ymm9, ymmword ptr [{t} + 192]",
                "vpaddq ymm3, ymm6, ymm3",
                "vpmadd52luq ymm13, ymm1, ymmword ptr [{t} + 256]",
                "vmovdqu ymm6, ymmword ptr [{t} + 256]",
                "vpmadd52luq ymm12, ymm6, ymmword ptr [{t} + 384]",
                "vpaddq ymm0, ymm0, ymmword ptr [{t} + 416]",
                "vpmadd52luq ymm10, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm6, ymm8",
                "vpandq ymm15, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 512], ymm14",
                "vpsrlq ymm14, ymm3, 52",
                "vpmadd52huq ymm4, ymm6, ymm1",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52huq ymm1, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm5, ymm15, 44",
                "vpaddq ymm5, ymm14, ymm5",
                "vpmadd52huq ymm7, ymm6, ymmword ptr [{t} + 384]",
                "vpmadd52huq ymm11, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm0, ymm13, ymm0",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm9, ymm8",
                "vpaddq ymm0, ymm0, ymm2",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm9, ymm8",
                "vpmadd52luq ymm10, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm4, ymm12, ymm4",
                "vpaddq ymm0, ymm0, ymm5",
                "vpmadd52huq ymm1, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm6, ymm8",
                "vpaddq ymm4, ymm4, ymm11",
                "vpermq ymm0, ymm0, 225",
                "vpaddq ymm8, ymm13, ymmword ptr [{t} + 512]",
                "vpmadd52luq ymm14, ymm6, ymmword ptr [{t} + 192]",
                "vpermq ymm4, ymm4, 225",
                "vpmadd52huq ymm2, ymm6, ymmword ptr [{t} + 192]",
                "vpermq ymm6, ymm8, 225",
                "vpmadd52luq ymm1, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpsubq ymm0, ymm0, ymmword ptr [{t} + 32]",
                "vpsubq ymm3, ymm4, ymmword ptr [{t} + 128]",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 384]{{1to4}}",
                "vpsubq ymm4, ymm6, ymmword ptr [{t}]",
                "vpaddq ymm6, ymm14, ymm7",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 392]{{1to4}}",
                "vpaddq ymm4, ymm4, qword ptr [{c} + 400]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm10",
                "vpaddq ymm2, ymm5, ymm2",
                "vpsraq ymm5, ymm4, 48",
                "vpermq ymm6, ymm6, 225",
                "vpaddq ymm1, ymm2, ymm1",
                "vpandq ymm2, ymm4, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm5",
                "vpsllq ymm4, ymm5, 44",
                "vpermq ymm1, ymm1, 225",
                "vpsllq ymm7, ymm5, 36",
                "vpsubq ymm3, ymm3, ymm4",
                "vpsraq ymm4, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsllq ymm5, ymm5, 16",
                "vpaddq ymm3, ymm3, ymm4",
                "vpsubq ymm4, ymm6, ymmword ptr [{t} + 160]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52luq ymm6, ymm0, ymm0",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm0, ymm0",
                "vpaddq ymm2, ymm2, ymm5",
                "vmovdqu ymm5, ymmword ptr [{a}]",
                "vpblendd ymm9, ymm5, ymm0, 12",
                "vpermq ymm10, ymm0, 37",
                "vpsraq ymm11, ymm3, 52",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vpsubq ymm1, ymm1, ymmword ptr [{t} + 224]",
                "vpaddq ymm4, ymm4, ymm11",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm0, ymm3",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 424]{{1to4}}",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm0, ymm3",
                "vmovdqu ymm13, ymmword ptr [{a} + 32]",
                "vpblendd ymm14, ymm13, ymm3, 12",
                "vpermq ymm15, ymm3, 37",
                "vpsubq ymm1, ymm1, ymm7",
                "vpblendd ymm5, ymm10, ymm5, 60",
                "vpandq ymm7, ymm4, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm4, ymm4, 52",
                "vpaddq ymm1, ymm1, ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm0, ymm7",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 544], ymm5",
                "vpsrlq ymm5, ymm6, 52",
                "vmovdqu ymmword ptr [{t} + 576], ymm9",
                "vpandq ymm9, ymm6, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 608], ymm14",
                "vmovdqu ymm14, ymmword ptr [{a} + 64]",
                "vmovdqu ymmword ptr [{t} + 640], ymm3",
                "vpblendd ymm3, ymm14, ymm7, 12",
                "vmovdqu ymmword ptr [{t} + 672], ymm3",
                "vpermq ymm3, ymm7, 37",
                "vpsllq ymm9, ymm9, 44",
                "vpblendd ymm13, ymm15, ymm13, 60",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 704], ymm13",
                "vpsraq ymm13, ymm1, 52",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 736], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm6, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm13",
                "vpaddq ymm11, ymm11, ymm11",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm0, ymm7",
                "vmovdqu ymmword ptr [{t} + 768], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm0, ymm1",
                "vpaddq ymm12, ymm12, ymm12",
                "vmovdqu ymmword ptr [{t} + 800], ymm12",
                "vmovdqu ymm12, ymmword ptr [{a} + 96]",
                "vmovdqu ymmword ptr [{t} + 832], ymm13",
                "vpblendd ymm13, ymm12, ymm1, 12",
                "vmovdqu ymmword ptr [{t} + 864], ymm13",
                "vpermq ymm13, ymm1, 37",
                "vpaddq ymm8, ymm11, ymm8",
                "vpblendd ymm3, ymm3, ymm14, 60",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm0, ymm2",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm6, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 896], ymm3",
                "vmovdqu ymm3, ymmword ptr [{a} + 128]",
                "vmovdqu ymmword ptr [{t} + 928], ymm14",
                "vpblendd ymm14, ymm3, ymm2, 12",
                "vmovdqu ymmword ptr [{t} + 960], ymm14",
                "vpermq ymm14, ymm2, 37",
                "vpaddq ymm5, ymm8, ymm5",
                "vpmadd52luq ymm10, ymm6, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm4, ymm4",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm0, ymm1",
                "vpaddq ymm5, ymm5, ymm9",
                "vmovdqu ymm8, ymmword ptr [{t} + 640]",
                "vpmadd52luq ymm4, ymm8, ymm8",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm0, ymm2",
                "vpblendd ymm0, ymm13, ymm12, 60",
                "vmovdqu ymm12, ymmword ptr [{t} + 736]",
                "vpmadd52huq ymm12, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm15, ymm8, ymm7",
                "vpblendd ymm3, ymm14, ymm3, 60",
                "vpandq ymm13, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm14, ymm5, 52",
                "vmovdqu ymmword ptr [{t} + 992], ymm3",
                "vmovdqu ymm3, ymmword ptr [{t} + 832]",
                "vpaddq ymm3, ymm3, ymm3",
                "vpsllq ymm13, ymm13, 44",
                "vpmadd52luq ymm11, ymm8, ymm1",
                "vpmadd52huq ymm3, ymm8, ymm8",
                "vpaddq ymm13, ymm14, ymm13",
                "vmovdqu ymm14, ymmword ptr [{t} + 928]",
                "vpmadd52huq ymm14, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm10, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm4, ymm4, ymmword ptr [{t} + 800]",
                "vpmadd52huq ymm6, ymm8, ymm7",
                "vpmadd52huq ymm9, ymm8, ymm1",
                "vpaddq ymm4, ymm4, ymmword ptr [{t} + 768]",
                "vpmadd52luq ymm12, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1024], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52huq ymm0, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm5, ymm15, ymm15",
                "vpaddq ymm4, ymm4, ymm13",
                "vpaddq ymm3, ymm5, ymm3",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm8, ymm2",
                "vpaddq ymm11, ymm11, ymm11",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52luq ymm13, ymm7, ymm2",
                "vpaddq ymm3, ymm3, ymm14",
                "vpmadd52luq ymm11, ymm7, ymm7",
                "vpmadd52huq ymm10, ymm4, qword ptr [{c} + 368]{{1to4}}",
                "vpandq ymm14, ymm4, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm15, ymm4, 52",
                "vpsllq ymm14, ymm14, 44",
                "vmovdqu ymmword ptr [{t} + 1056], ymm10",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm8, ymm2",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm6, ymm6, ymm6",
                "vpaddq ymm9, ymm9, ymm9",
                "vpaddq ymm14, ymm15, ymm14",
                "vpmadd52huq ymm0, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm12, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm14",
                "vpmadd52luq ymm5, ymm7, ymm1",
                "vpmadd52huq ymm9, ymm7, ymm7",
                "vpaddq ymm13, ymm13, ymm13",
                "vpaddq ymm6, ymm11, ymm6",
                "vpmadd52luq ymm13, ymm1, ymm1",
                "vpandq ymm11, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm14, ymm3, 52",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm7, ymm2",
                "vpaddq ymm6, ymm6, ymmword ptr [{t} + 1056]",
                "vpmadd52huq ymm10, ymm7, ymm1",
                "vpsllq ymm7, ymm11, 44",
                "vpmadd52huq ymm8, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52luq ymm0, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm14, ymm7",
                "vpmadd52huq ymm12, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm4, ymm6, ymm4",
                "vpaddq ymm5, ymm5, ymm5",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm1, ymm2",
                "vpaddq ymm5, ymm5, ymm9",
                "vpandq ymm9, ymm4, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm11, ymm4, 52",
                "vpaddq ymm14, ymm15, ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm1, ymm2",
                "vmovdqu ymmword ptr [{t} + 1088], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm2, ymm2",
                "vpsllq ymm9, ymm9, 44",
                "vpmadd52luq ymm8, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm14, ymm1, ymm1",
                "vpaddq ymm1, ymm10, ymm10",
                "vpmadd52luq ymm0, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm3, ymm5, ymm12",
                "vpaddq ymm5, ymm11, ymm9",
                "vpaddq ymm1, ymm13, ymm1",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm2, ymm2",
                "vpaddq ymm2, ymm3, ymm5",
                "vpmadd52huq ymm6, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm3, ymm7, ymm7",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm2, ymm2, 197",
                "vmovdqu ymm7, ymmword ptr [{t} + 1088]",
                "vpaddq ymm7, ymm7, ymm7",
                "vpaddq ymm3, ymm3, ymm14",
                "vpaddq ymm7, ymm15, ymm7",
                "vpmadd52luq ymm8, ymm4, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm0, ymm4, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm6, ymm4, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm9, ymm5",
                "vpandq ymm5, ymm2, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm2, ymm2, 52",
                "vpermq ymm4, ymm4, 197",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm5, ymmword ptr [{t} + 608]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm5, ymmword ptr [{t} + 672]",
                "vpaddq ymm3, ymm3, ymm8",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm5, ymmword ptr [{t} + 864]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm5, ymmword ptr [{t} + 576]",
                "vpaddq ymm0, ymm1, ymm0",
                "vpermq ymm1, ymm3, 197",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm5, ymmword ptr [{t} + 576]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm5, ymmword ptr [{t} + 608]",
                "vpaddq ymm6, ymm7, ymm6",
                "vpermq ymm0, ymm0, 197",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm5, ymmword ptr [{t} + 672]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm5, ymmword ptr [{t} + 864]",
                "vpermq ymm6, ymm6, 197",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52luq ymm14, ymm5, ymmword ptr [{t} + 960]",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm5, ymmword ptr [{t} + 960]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm11, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1120], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm11, qword ptr [{c} + 376]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1152], ymm15",
                "vpsrlq ymm15, ymm11, 52",
                "vmovdqu ymmword ptr [{t} + 1184], ymm15",
                "vpandq ymm15, ymm11, qword ptr [{c} + 360]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm2",
                "vpsllq ymm2, ymm15, 44",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm11, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1216], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52luq ymm15, ymm11, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1248], ymm15",
                "vpandq ymm15, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm1, ymm0",
                "vpmadd52luq ymm9, ymm15, ymmword ptr [{t} + 576]",
                "vpmadd52luq ymm10, ymm15, ymmword ptr [{t} + 608]",
                "vpmadd52luq ymm5, ymm11, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm8, ymm15, ymmword ptr [{t} + 672]",
                "vpandq ymm1, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm0, ymm6, ymm0",
                "vpmadd52huq ymm12, ymm15, ymmword ptr [{t} + 576]",
                "vpmadd52huq ymm7, ymm15, ymmword ptr [{t} + 608]",
                "vpmadd52huq ymm13, ymm15, ymmword ptr [{t} + 672]",
                "vpmadd52luq ymm14, ymm1, ymmword ptr [{t} + 672]",
                "vpandq ymm6, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm0, ymm0, 52",
                "vpaddq ymm3, ymm9, ymm3",
                "vpaddq ymm0, ymm4, ymm0",
                "vpmadd52luq ymm10, ymm1, ymmword ptr [{t} + 576]",
                "vmovdqu ymm4, ymmword ptr [{t} + 1120]",
                "vpmadd52huq ymm4, ymm1, ymmword ptr [{t} + 672]",
                "vpaddq ymm3, ymm3, ymmword ptr [{t} + 1184]",
                "vpmadd52luq ymm8, ymm1, ymmword ptr [{t} + 608]",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52luq ymm9, ymm15, ymmword ptr [{t} + 960]",
                "vpaddq ymm2, ymm3, ymm2",
                "vpmadd52huq ymm7, ymm1, ymmword ptr [{t} + 576]",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52luq ymm3, ymm15, ymmword ptr [{t} + 864]",
                "vmovdqu ymm11, ymmword ptr [{t} + 1152]",
                "vpmadd52huq ymm11, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm13, ymm1, ymmword ptr [{t} + 608]",
                "vmovdqu ymmword ptr [{t} + 1280], ymm15",
                "vpandq ymm15, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1312], ymm7",
                "vpsrlq ymm7, ymm2, 52",
                "vpaddq ymm10, ymm10, ymm12",
                "vpsllq ymm12, ymm15, 44",
                "vmovdqu ymm15, ymmword ptr [{t} + 1248]",
                "vpmadd52huq ymm15, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm5, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm10, ymm10, ymmword ptr [{t} + 1216]",
                "vpaddq ymm7, ymm7, ymm12",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 576]",
                "vpmadd52luq ymm9, ymm1, ymmword ptr [{t} + 864]",
                "vpaddq ymm7, ymm10, ymm7",
                "vpmadd52luq ymm14, ymm0, ymmword ptr [{t} + 576]",
                "vpmadd52luq ymm3, ymm6, ymmword ptr [{t} + 608]",
                "vpmadd52luq ymm11, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52huq ymm13, ymm6, ymmword ptr [{t} + 576]",
                "vpandq ymm10, ymm7, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm12, ymm7, 52",
                "vpmadd52huq ymm4, ymm0, ymmword ptr [{t} + 576]",
                "vmovdqu ymmword ptr [{t} + 1344], ymm4",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm2, ymm10, 44",
                "vpaddq ymm8, ymm8, ymmword ptr [{t} + 1312]",
                "vpaddq ymm2, ymm12, ymm2",
                "vpmadd52huq ymm5, ymm7, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm9, ymm6, ymmword ptr [{t} + 672]",
                "vpaddq ymm8, ymm8, ymm15",
                "vpaddq ymm3, ymm14, ymm3",
                "vmovdqu ymm10, ymmword ptr [{t} + 1280]",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm10, ymmword ptr [{t} + 960]",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm10, ymmword ptr [{t} + 864]",
                "vpaddq ymm2, ymm8, ymm2",
                "vpaddq ymm3, ymm3, ymm13",
                "vpmadd52luq ymm11, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm1, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm4, ymm7, qword ptr [{c} + 352]{{1to4}}",
                "vpandq ymm10, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm2, 52",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm3, ymm3, ymm5",
                "vpsllq ymm5, ymm10, 44",
                "vpmadd52luq ymm9, ymm0, ymmword ptr [{t} + 608]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52huq ymm10, ymm0, ymmword ptr [{t} + 960]",
                "vpaddq ymm5, ymm13, ymm5",
                "vpmadd52huq ymm12, ymm1, ymmword ptr [{t} + 864]",
                "vpmadd52huq ymm14, ymm6, ymmword ptr [{t} + 608]",
                "vpaddq ymm3, ymm3, ymm5",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 864]",
                "vpmadd52huq ymm11, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52luq ymm4, ymm7, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm1, ymmword ptr [{t} + 960]",
                "vpandq ymm1, ymm3, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm7, ymm3, 52",
                "vpmadd52huq ymm15, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm1, ymm1, 44",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm14, ymm14, ymmword ptr [{t} + 1344]",
                "vpaddq ymm1, ymm7, ymm1",
                "vpmadd52huq ymm12, ymm6, ymmword ptr [{t} + 672]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52luq ymm7, ymm6, ymmword ptr [{t} + 960]",
                "vpaddq ymm9, ymm9, ymm14",
                "vpmadd52luq ymm8, ymm0, ymmword ptr [{t} + 672]",
                "vpxor xmm14, xmm14, xmm14",
                "vpmadd52huq ymm14, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm9, ymm9, ymm11",
                "vpmadd52luq ymm4, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm5, ymm6, ymmword ptr [{t} + 864]",
                "vpaddq ymm10, ymm10, ymm13",
                "vpaddq ymm1, ymm9, ymm1",
                "vpmadd52luq ymm15, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52huq ymm2, ymm6, ymmword ptr [{t} + 960]",
                "vpmadd52huq ymm12, ymm0, ymmword ptr [{t} + 608]",
                "vpmadd52luq ymm7, ymm0, ymmword ptr [{t} + 864]",
                "vpermq ymm6, ymm10, 20",
                "vpermq ymm9, ymm10, 101",
                "vpermq ymm10, ymm10, 166",
                "vpmadd52huq ymm14, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm0, ymmword ptr [{t} + 960]",
                "vpermq ymm13, ymm1, 20",
                "vpmadd52huq ymm5, ymm0, ymmword ptr [{t} + 672]",
                "vpmadd52huq ymm4, ymm3, qword ptr [{c} + 368]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1376], ymm11",
                "vpermq ymm11, ymm1, 101",
                "vpermq ymm1, ymm1, 166",
                "vpmadd52huq ymm2, ymm0, ymmword ptr [{t} + 864]",
                "vpmullq ymm0, ymm6, ymmword ptr [{c} + 256]",
                "vpaddq ymm6, ymm8, ymm12",
                "vpmullq ymm8, ymm9, ymmword ptr [{c} + 288]",
                "vpmullq ymm9, ymm10, ymmword ptr [{c} + 320]",
                "vpmullq ymm10, ymm13, ymmword ptr [{c} + 256]",
                "vpmullq ymm11, ymm11, ymmword ptr [{c} + 288]",
                "vpaddq ymm4, ymm6, ymm4",
                "vpaddq ymm5, ymm7, ymm5",
                "vpmullq ymm1, ymm1, ymmword ptr [{c} + 320]",
                "vpmadd52luq ymm15, ymm3, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm8",
                "vpmadd52luq ymm14, ymm3, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 1376]",
                "vpermq ymm3, ymm4, 20",
                "vpermq ymm6, ymm4, 101",
                "vpaddq ymm7, ymm10, ymm11",
                "vpaddq ymm0, ymm0, ymm9",
                "vpermq ymm4, ymm4, 166",
                "vpaddq ymm1, ymm7, ymm1",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 448]{{1to4}}",
                "vpaddq ymm5, ymm5, ymm15",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 256]",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 288]",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 432]{{1to4}}",
                "vpsraq ymm7, ymm0, 48",
                "vpandq ymm0, ymm0, qword ptr [{c} + 408]{{1to4}}",
                "vpaddq ymm2, ymm2, ymm14",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 320]",
                "vpaddq ymm1, ymm1, ymm7",
                "vpermq ymm8, ymm5, 20",
                "vpermq ymm9, ymm5, 101",
                "vpsllq ymm10, ymm7, 44",
                "vpsllq ymm11, ymm7, 36",
                "vpaddq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpermq ymm5, ymm5, 166",
                "vpsllq ymm7, ymm7, 16",
                "vpermq ymm12, ymm2, 20",
                "vpaddq ymm3, ymm3, ymm6",
                "vpaddq ymm0, ymm0, ymm7",
                "vpandq ymm6, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm1, ymm1, 52",
                "vpermq ymm7, ymm2, 101",
                "vpermq ymm2, ymm2, 166",
                "vpaddq ymm3, ymm3, ymm4",
                "vpmullq ymm4, ymm8, ymmword ptr [{c} + 256]",
                "vpmullq ymm8, ymm9, ymmword ptr [{c} + 288]",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 440]{{1to4}}",
                "vpmullq ymm5, ymm5, ymmword ptr [{c} + 320]",
                "vpmullq ymm9, ymm12, ymmword ptr [{c} + 256]",
                "vpsubq ymm3, ymm3, ymm10",
                "vpmullq ymm7, ymm7, ymmword ptr [{c} + 288]",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 320]",
                "vpaddq ymm4, ymm4, ymm8",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 464]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52luq ymm8, ymm6, ymmword ptr [{t} + 704]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm6, ymmword ptr [{t} + 896]",
                "vpaddq ymm1, ymm3, ymm1",
                "vpaddq ymm3, ymm4, ymm5",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52luq ymm4, ymm6, ymmword ptr [{t} + 1024]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52luq ymm5, ymm6, ymmword ptr [{t} + 544]",
                "vpaddq ymm7, ymm9, ymm7",
                "vpandq ymm9, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpxor xmm12, xmm12, xmm12",
                "vpmadd52huq ymm12, ymm6, ymmword ptr [{t} + 544]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm6, ymmword ptr [{t} + 704]",
                "vpsraq ymm1, ymm1, 52",
                "vpaddq ymm1, ymm3, ymm1",
                "vpaddq ymm2, ymm7, ymm2",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm6, ymmword ptr [{t} + 896]",
                "vpxor xmm7, xmm7, xmm7",
                "vpmadd52huq ymm7, ymm6, ymmword ptr [{t} + 1024]",
                "vpmadd52luq ymm8, ymm9, ymmword ptr [{t} + 544]",
                "vpmadd52luq ymm10, ymm9, ymmword ptr [{t} + 704]",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 456]{{1to4}}",
                "vpandq ymm14, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm1, ymm1, 52",
                "vpsubq ymm2, ymm2, ymm11",
                "vpmadd52luq ymm4, ymm9, ymmword ptr [{t} + 896]",
                "vpsrlq ymm11, ymm5, 52",
                "vpandq ymm15, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1408], ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm13, ymm9, ymmword ptr [{t} + 544]",
                "vpsllq ymm15, ymm15, 44",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1440], ymm6",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm1, ymm2, ymm1",
                "vpmadd52huq ymm3, ymm9, ymmword ptr [{t} + 704]",
                "vpmadd52huq ymm7, ymm9, ymmword ptr [{t} + 896]",
                "vpaddq ymm2, ymm8, ymm12",
                "vpmadd52luq ymm10, ymm14, ymmword ptr [{t} + 544]",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm12, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vpsraq ymm1, ymm1, 52",
                "vpaddq ymm2, ymm2, ymm11",
                "vpaddq ymm0, ymm0, ymm1",
                "vpmadd52luq ymm4, ymm14, ymmword ptr [{t} + 704]",
                "vmovdqu ymm1, ymmword ptr [{t} + 1408]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52luq ymm11, ymm1, ymmword ptr [{t} + 992]",
                "vpaddq ymm2, ymm2, ymm15",
                "vpmadd52luq ymm6, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm1, ymmword ptr [{t} + 992]",
                "vpxor xmm1, xmm1, xmm1",
                "vpmadd52luq ymm1, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm3, ymm14, ymmword ptr [{t} + 544]",
                "vpandq ymm5, ymm2, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1472], ymm9",
                "vpsrlq ymm9, ymm2, 52",
                "vpaddq ymm10, ymm10, ymm13",
                "vpsllq ymm5, ymm5, 44",
                "vpmadd52huq ymm8, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm7, ymm14, ymmword ptr [{t} + 704]",
                "vpaddq ymm10, ymm10, ymmword ptr [{t} + 1440]",
                "vpaddq ymm5, ymm9, ymm5",
                "vpmadd52luq ymm4, ymm12, ymmword ptr [{t} + 544]",
                "vpmadd52luq ymm11, ymm14, ymmword ptr [{t} + 896]",
                "vpaddq ymm5, ymm10, ymm5",
                "vpmadd52luq ymm6, ymm2, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm15, ymm14, ymmword ptr [{t} + 896]",
                "vpmadd52huq ymm1, ymm2, qword ptr [{c} + 368]{{1to4}}",
                "vpxor xmm9, xmm9, xmm9",
                "vpmadd52huq ymm9, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpandq ymm10, ymm5, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm5, 52",
                "vpmadd52luq ymm8, ymm2, qword ptr [{c} + 376]{{1to4}}",
                "vpsllq ymm2, ymm10, 44",
                "vpmadd52huq ymm7, ymm12, ymmword ptr [{t} + 544]",
                "vpaddq ymm3, ymm4, ymm3",
                "vpaddq ymm2, ymm13, ymm2",
                "vpmadd52luq ymm11, ymm0, ymmword ptr [{t} + 544]",
                "vmovdqu ymm4, ymmword ptr [{t} + 1472]",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm4, ymmword ptr [{t} + 992]",
                "vpmadd52huq ymm15, ymm0, ymmword ptr [{t} + 544]",
                "vpmadd52huq ymm6, ymm5, qword ptr [{c} + 368]{{1to4}}",
                "vpaddq ymm1, ymm3, ymm1",
                "vpmadd52huq ymm9, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm3, xmm3, xmm3",
                "vpmadd52huq ymm3, ymm4, ymmword ptr [{t} + 992]",
                "vpaddq ymm1, ymm1, ymm2",
                "vpmadd52luq ymm8, ymm5, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm4, ymmword ptr [{t} + 1024]",
                "vpmadd52luq ymm10, ymm14, ymmword ptr [{t} + 1024]",
                "vpxor xmm13, xmm13, xmm13",
                "vpmadd52huq ymm13, ymm4, ymmword ptr [{t} + 1024]",
                "vpandq ymm4, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vmovdqu ymmword ptr [{t} + 1504], ymm6",
                "vpsrlq ymm6, ymm1, 52",
                "vpsllq ymm4, ymm4, 44",
                "vmovdqu ymmword ptr [{t} + 1536], ymm0",
                "vpxor xmm0, xmm0, xmm0",
                "vpmadd52luq ymm0, ymm14, ymmword ptr [{t} + 992]",
                "vmovdqu ymmword ptr [{t} + 1568], ymm15",
                "vpxor xmm15, xmm15, xmm15",
                "vpmadd52huq ymm15, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm9, ymm5, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm4, ymm6, ymm4",
                "vpmadd52huq ymm3, ymm14, ymmword ptr [{t} + 1024]",
                "vpmadd52luq ymm2, ymm12, ymmword ptr [{t} + 704]",
                "vpxor xmm5, xmm5, xmm5",
                "vpmadd52huq ymm5, ymm14, ymmword ptr [{t} + 992]",
                "vpmadd52luq ymm10, ymm12, ymmword ptr [{t} + 896]",
                "vpmadd52huq ymm13, ymm12, ymmword ptr [{t} + 704]",
                "vpmadd52luq ymm0, ymm12, ymmword ptr [{t} + 1024]",
                "vpmadd52huq ymm15, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpmadd52huq ymm3, ymm12, ymmword ptr [{t} + 896]",
                "vpmadd52luq ymm9, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpaddq ymm2, ymm11, ymm2",
                "vpmadd52huq ymm8, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm5, ymm12, ymmword ptr [{t} + 1024]",
                "vpaddq ymm2, ymm2, ymm7",
                "vpaddq ymm6, ymm13, ymmword ptr [{t} + 1568]",
                "vmovdqu ymm7, ymmword ptr [{t} + 1536]",
                "vpmadd52luq ymm10, ymm7, ymmword ptr [{t} + 704]",
                "vpxor xmm11, xmm11, xmm11",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpaddq ymm2, ymm2, ymmword ptr [{t} + 1504]",
                "vpmadd52luq ymm15, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpmadd52luq ymm0, ymm7, ymmword ptr [{t} + 896]",
                "vpmadd52huq ymm3, ymm7, ymmword ptr [{t} + 704]",
                "vpaddq ymm1, ymm2, ymm4",
                "vpxor xmm2, xmm2, xmm2",
                "vpmadd52luq ymm2, ymm12, ymmword ptr [{t} + 992]",
                "vpmadd52huq ymm5, ymm7, ymmword ptr [{t} + 896]",
                "vpxor xmm4, xmm4, xmm4",
                "vpmadd52huq ymm4, ymm12, ymmword ptr [{t} + 992]",
                "vpandq ymm12, ymm1, qword ptr [{c} + 360]{{1to4}}",
                "vpsrlq ymm13, ymm1, 52",
                "vpaddq ymm6, ymm10, ymm6",
                "vpmadd52huq ymm9, ymm1, qword ptr [{c} + 368]{{1to4}}",
                "vpmadd52huq ymm11, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpsllq ymm10, ymm12, 44",
                "vpaddq ymm6, ymm6, ymm8",
                "vpaddq ymm8, ymm13, ymm10",
                "vpmadd52luq ymm15, ymm1, qword ptr [{c} + 352]{{1to4}}",
                "vpxor xmm10, xmm10, xmm10",
                "vpmadd52luq ymm10, ymm7, ymmword ptr [{t} + 992]",
                "vpaddq ymm0, ymm0, ymm3",
                "vpaddq ymm3, ymm6, ymm8",
                "vpmadd52luq ymm2, ymm7, ymmword ptr [{t} + 1024]",
                "vpxor xmm6, xmm6, xmm6",
                "vpmadd52huq ymm6, ymm7, ymmword ptr [{t} + 992]",
                "vpmadd52huq ymm4, ymm7, ymmword ptr [{t} + 1024]",
                "vpermq ymm7, ymm3, 236",
                "vpmullq ymm3, ymm3, ymmword ptr [{c} + 160]",
                "vpaddq ymm0, ymm0, ymm9",
                "vpmadd52luq ymm11, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpxor xmm8, xmm8, xmm8",
                "vpmadd52huq ymm8, ymm1, qword ptr [{c} + 376]{{1to4}}",
                "vpermq ymm1, ymm0, 236",
                "vpmullq ymm0, ymm0, ymmword ptr [{c} + 160]",
                "vpaddq ymm2, ymm2, ymm5",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm5, ymm5, ymm7, 12",
                "vpaddq ymm4, ymm10, ymm4",
                "vpaddq ymm2, ymm2, ymm15",
                "vpaddq ymm3, ymm3, ymm5",
                "vpaddq ymm4, ymm4, ymm11",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm1, ymm5, ymm1, 12",
                "vpermq ymm5, ymm2, 236",
                "vpaddq ymm3, ymm3, qword ptr [{c} + 472]{{1to4}}",
                "vpmullq ymm2, ymm2, ymmword ptr [{c} + 160]",
                "vpaddq ymm6, ymm6, ymm8",
                "vpaddq ymm0, ymm0, ymm1",
                "vpermq ymm1, ymm4, 236",
                "vpmullq ymm4, ymm4, ymmword ptr [{c} + 160]",
                "vpsraq ymm7, ymm3, 52",
                "vpermq ymm8, ymm6, 236",
                "vpmullq ymm6, ymm6, ymmword ptr [{c} + 160]",
                "vpandq ymm3, ymm3, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o}], ymm3",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 480]{{1to4}}",
                "vpaddq ymm0, ymm0, ymm7",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm3, ymm3, ymm5, 12",
                "vpaddq ymm2, ymm2, ymm3",
                "vpxor xmm3, xmm3, xmm3",
                "vpblendd ymm1, ymm3, ymm1, 12",
                "vpsraq ymm3, ymm0, 52",
                "vpxor xmm5, xmm5, xmm5",
                "vpblendd ymm5, ymm5, ymm8, 12",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 32], ymm0",
                "vpaddq ymm0, ymm4, ymm1",
                "vpaddq ymm1, ymm2, ymm3",
                "vpaddq ymm2, ymm6, ymm5",
                "vpaddq ymm0, ymm0, qword ptr [{c} + 488]{{1to4}}",
                "vpsraq ymm3, ymm1, 52",
                "vpaddq ymm2, ymm2, qword ptr [{c} + 496]{{1to4}}",
                "vpandq ymm1, ymm1, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 64], ymm1",
                "vpaddq ymm0, ymm0, ymm3",
                "vpsraq ymm1, ymm0, 52",
                "vpandq ymm0, ymm0, qword ptr [{c} + 416]{{1to4}}",
                "vmovdqu ymmword ptr [{o} + 96], ymm0",
                "vpaddq ymm0, ymm2, ymm1",
                "vmovdqu ymmword ptr [{o} + 128], ymm0",
                "vzeroupper",
                a = in(reg) a,
                b = in(reg) b,
                m = in(reg) m,
                o = in(reg) o,
                t = in(reg) t,
                c = in(reg) PROJ_CONSTS.0.as_ptr(),
                out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _, out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
                options(nostack, preserves_flags),
            );
        }
    }

    // One unrolled entry of the 16-entry constant-time masked scan.
    macro_rules! scan16_entry {
        ($moff:literal, $e0:literal, $e1:literal, $e2:literal, $e3:literal, $e4:literal) => {
            concat!(
                "vpbroadcastq ymm5, qword ptr [{m} + ",
                $moff,
                "]\n",
                "vpandq ymm6, ymm5, ymmword ptr [{w} + ",
                $e0,
                "]\n",
                "vpaddq ymm0, ymm0, ymm6\n",
                "vpandq ymm7, ymm5, ymmword ptr [{w} + ",
                $e1,
                "]\n",
                "vpaddq ymm1, ymm1, ymm7\n",
                "vpandq ymm8, ymm5, ymmword ptr [{w} + ",
                $e2,
                "]\n",
                "vpaddq ymm2, ymm2, ymm8\n",
                "vpandq ymm9, ymm5, ymmword ptr [{w} + ",
                $e3,
                "]\n",
                "vpaddq ymm3, ymm3, ymm9\n",
                "vpandq ymm10, ymm5, ymmword ptr [{w} + ",
                $e4,
                "]\n",
                "vpaddq ymm4, ymm4, ymm10\n",
            )
        };
    }

    /// Fully unrolled (zero-loop) constant-time masked scan over 16 `Lanes<5>`
    /// window entries using integer-domain DOIT `vpandq` + `vpaddq`.
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F and AVX-512VL (`Ifma::get`);
    /// `w` must point to 16 contiguous 32-byte-aligned `Lanes<5>` entries,
    /// `masks` to 16 one-hot (or all-zero) `u64` masks, and `out` to a
    /// 32-byte-aligned `Lanes<5>`.
    #[inline(never)]
    pub(super) unsafe fn scan16_p256_asm(w: *const u64, masks: *const u64, out: *mut u64) {
        // SAFETY: caller upholds AVX-512VL, alignment, and buffer sizes; only
        // ymm0..ymm10 are written, all declared clobbered, ended by vzeroupper.
        unsafe {
            asm!(
                "vpxorq ymm0, ymm0, ymm0",
                "vpxorq ymm1, ymm1, ymm1",
                "vpxorq ymm2, ymm2, ymm2",
                "vpxorq ymm3, ymm3, ymm3",
                "vpxorq ymm4, ymm4, ymm4",
                scan16_entry!("0", "0", "32", "64", "96", "128"),
                scan16_entry!("8", "160", "192", "224", "256", "288"),
                scan16_entry!("16", "320", "352", "384", "416", "448"),
                scan16_entry!("24", "480", "512", "544", "576", "608"),
                scan16_entry!("32", "640", "672", "704", "736", "768"),
                scan16_entry!("40", "800", "832", "864", "896", "928"),
                scan16_entry!("48", "960", "992", "1024", "1056", "1088"),
                scan16_entry!("56", "1120", "1152", "1184", "1216", "1248"),
                scan16_entry!("64", "1280", "1312", "1344", "1376", "1408"),
                scan16_entry!("72", "1440", "1472", "1504", "1536", "1568"),
                scan16_entry!("80", "1600", "1632", "1664", "1696", "1728"),
                scan16_entry!("88", "1760", "1792", "1824", "1856", "1888"),
                scan16_entry!("96", "1920", "1952", "1984", "2016", "2048"),
                scan16_entry!("104", "2080", "2112", "2144", "2176", "2208"),
                scan16_entry!("112", "2240", "2272", "2304", "2336", "2368"),
                scan16_entry!("120", "2400", "2432", "2464", "2496", "2528"),
                "vmovdqa ymmword ptr [{out} + 0], ymm0",
                "vmovdqa ymmword ptr [{out} + 32], ymm1",
                "vmovdqa ymmword ptr [{out} + 64], ymm2",
                "vmovdqa ymmword ptr [{out} + 96], ymm3",
                "vmovdqa ymmword ptr [{out} + 128], ymm4",
                "vzeroupper",
                w = in(reg) w,
                m = in(reg) masks,
                out = in(reg) out,
                out("xmm0") _,
                out("xmm1") _,
                out("xmm2") _,
                out("xmm3") _,
                out("xmm4") _,
                out("xmm5") _,
                out("xmm6") _,
                out("xmm7") _,
                out("xmm8") _,
                out("xmm9") _,
                out("xmm10") _,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Select `|digit|`'s entry from `w` into `out` via [`scan16_p256_asm`],
    /// returning `(neg_mask, zero_mask)`. Constant time in `digit`.
    #[inline(always)]
    fn select_p256(_: Ifma, w: &[Lanes<5>; ENTRIES], digit: i8, out: &mut Lanes<5>) -> (u64, u64) {
        let negative = u64::from((digit as u8) >> 7);
        let magnitude = ((digit as i16 ^ (digit as i16 >> 7)) - (digit as i16 >> 7)) as u32;
        {
            let mut masks = ScanMasks::<ENTRIES>::zeroed();
            masks.set(magnitude, 1);
            // SAFETY: `Ifma` proves AVX-512VL; `w`, `masks`, and `out` match the sizes.
            unsafe { scan16_p256_asm(w.as_ptr().cast(), masks.get().as_ptr(), out.mut_ptr()) };
        }
        (negative.wrapping_neg(), super::zero_mask(digit))
    }

    /// Load a Jacobian `Point<P256>` into homogeneous projective `Lanes<5>`
    /// (`(X*Z : Y : Z^3 : 0)` in Montgomery `R = 2^260` form). Constant time.
    fn load_proj(t: Ifma, p: &Point<P256>, sp: &mut Spill<{ k::P256_SPILL_WORDS }>) -> Lanes<5> {
        let xj = p.x();
        let yj = p.y();
        let zj = p.z();
        let xp = xj.mul(&zj);
        let zp = zj.square().mul(&zj);
        let mut j = Lanes::<5>::zero();
        let mut limbs = [0u64; 5];
        P256::to_limbs(&xp, &mut limbs);
        j.set(0, &limbs);
        P256::to_limbs(&yj, &mut limbs);
        j.set(1, &limbs);
        P256::to_limbs(&zp, &mut limbs);
        j.set(2, &limbs);
        let mut o = Lanes::<5>::zero();
        // SAFETY: `t` proves AVX-512 IFMA; one lane vector in, one out.
        unsafe {
            super::run::<P256>(
                t,
                k::p256_from_fp,
                j.ptr(),
                core::ptr::null(),
                &NONE,
                o.mut_ptr(),
                sp,
            );
        }
        j.words_mut().zeroize();
        limbs.zeroize();
        o
    }

    /// Store a homogeneous projective `Lanes<5>` back to a Jacobian `Point<P256>`
    /// (`(Xp*Zp : Yp*Zp^2 : Zp)`). Constant time.
    fn store_proj(t: Ifma, v: &Lanes<5>, sp: &mut Spill<{ k::P256_SPILL_WORDS }>) -> Point<P256> {
        let mut o = Lanes::<5>::zero();
        // SAFETY: `t` proves AVX-512 IFMA; one lane vector in, one out.
        unsafe {
            super::run::<P256>(
                t,
                k::p256_to_fp,
                v.ptr(),
                core::ptr::null(),
                &NONE,
                o.mut_ptr(),
                sp,
            );
        }
        let mut limbs = [0u64; 5];
        o.get(0, &mut limbs);
        let xp = P256::from_limbs(&limbs);
        o.get(1, &mut limbs);
        let yp = P256::from_limbs(&limbs);
        o.get(2, &mut limbs);
        let zp = P256::from_limbs(&limbs);
        o.words_mut().zeroize();
        limbs.zeroize();
        let z2 = zp.square();
        Point::from_coordinates(xp.mul(&zp), yp.mul(&z2), zp)
    }

    /// Constant-time P-256 variable-base scalar multiplication on DAG-scheduled
    /// homogeneous projective IFMA kernels (called inside `Cleared` + `mcdt::Guard`).
    #[inline(always)]
    pub(super) fn mul_scalar_unguarded(t: Ifma, p: &Point<P256>, scalar: &P256Fn) -> Point<P256> {
        // Preserve the four `Secret` guards expected by `each_multiplication_wipes_the_scalar`.
        let bytes = Secret::new(Encoded(scalar.to_bytes()));
        let mut digits = Secret::new([0i8; MAX_DIGITS_W]);
        signed_digits_into(bytes.as_ref(), WIDTH, &mut digits);
        let n = digit_count(bytes.as_ref().len(), WIDTH);
        let mut sp = Spill::<{ k::P256_SPILL_WORDS }>::zero();
        let base = load_proj(t, p, &mut sp);

        // Build window 1..=16 times `base` in homogeneous projective coordinates.
        let mut w = [Lanes::<5>::zero(); ENTRIES];
        w[0] = base;
        for j in 1..ENTRIES / 2 {
            let (done, rest) = w.split_at_mut(2 * j - 1);
            // SAFETY: `t` proves AVX-512 IFMA; window slots and `sp` are
            // distinct and 32-byte aligned; `count == 1` only reads `a`.
            unsafe {
                p256_proj_double_n(done[j - 1].mut_ptr(), rest[0].mut_ptr(), 1, sp.mut_ptr());
                p256_proj_add_ct(
                    rest[0].ptr(),
                    base.ptr(),
                    NONE.as_ptr(),
                    rest[1].mut_ptr(),
                    sp.mut_ptr(),
                );
            }
        }
        let (done, rest) = w.split_at_mut(ENTRIES - 1);
        // SAFETY: as above.
        unsafe {
            p256_proj_double_n(
                done[ENTRIES / 2 - 1].mut_ptr(),
                rest[0].mut_ptr(),
                1,
                sp.mut_ptr(),
            );
        }

        let mut acc = Pair::<Lanes<5>, 1>::new();
        let mut e = Lanes::<5>::zero();
        let (neg, zero) = select_p256(t, &w, digits[n - 1], &mut e);
        let m_top = [neg, zero, u64::MAX];
        let (aa, ao) = acc.step();
        // SAFETY: `aa` and `ao` are distinct `Lanes<5>` buffers; `e`, `m_top`, `sp` satisfy bounds.
        unsafe {
            p256_proj_add_ct(aa, e.ptr(), m_top.as_ptr(), ao, sp.mut_ptr());
        }
        let mut acc_inf = zero;
        for i in (1..n - 1).rev() {
            let (neg, zero) = select_p256(t, &w, digits[i], &mut e);
            let m = [neg, zero, acc_inf];
            let (da, do_) = acc.step_n(WIDTH);
            // SAFETY: `t` proves AVX-512 IFMA; `da` and `do_` are distinct, `WIDTH >= 1`.
            unsafe {
                p256_proj_double_n(da, do_, WIDTH, sp.mut_ptr());
            }
            let (aa, ao) = acc.step();
            // SAFETY: `aa` and `ao` are distinct `Lanes<5>` buffers.
            unsafe {
                p256_proj_add_ct(aa, e.ptr(), m.as_ptr(), ao, sp.mut_ptr());
            }
            acc_inf &= zero;
        }
        // Final 5 doublings before the complete addition of digit 0.
        let (da, do_) = acc.step_n(WIDTH);
        // SAFETY: as above.
        unsafe {
            p256_proj_double_n(da, do_, WIDTH, sp.mut_ptr());
        }

        let mut sum = store_proj(t, &acc.cur()[0], &mut sp);
        Point::cmov(
            &mut sum,
            &Point::identity(),
            Choice::from_u8((acc_inf & 1) as u8),
        );
        let (neg, _) = select_p256(t, &w, digits[0], &mut e);
        let mut entry = Secret::new(store_proj(t, &e, &mut sp));
        let sign = ic_core::ct::value_barrier((neg & 1) as u8);
        entry.negate_y_masked(ic_core::ct::value_barrier(u64::from(sign).wrapping_neg()));
        let mut out = sum.add(&entry);
        Point::cmov(&mut out, &Point::identity(), p.is_identity());

        e.words_mut().zeroize();
        for v in w.iter_mut() {
            v.words_mut().zeroize();
        }
        acc.wipe();
        sp.words_mut().zeroize();
        out
    }

    /// Static `.bss` storage for P-256's 256 odd generator multiples pre-converted
    /// to Montgomery `R = 2^260` form `(x*R, +y*R, -y*R, 0)` for `p256_proj_madd_vt`.
    /// Zero heap allocations and no large stack frame on first use.
    #[cfg(feature = "std")]
    struct StaticGTable {
        init: std::sync::OnceLock<()>,
        data: core::cell::UnsafeCell<[Lanes<5>; 256]>,
    }

    // SAFETY: `data` is written exclusively inside `init.get_or_init`, which
    // establishes a happens-before edge before any shared reference is returned.
    #[cfg(feature = "std")]
    unsafe impl Sync for StaticGTable {}

    #[cfg(feature = "std")]
    impl StaticGTable {
        const fn new() -> Self {
            Self {
                init: std::sync::OnceLock::new(),
                data: core::cell::UnsafeCell::new([Lanes([[0; 4]; 5]); 256]),
            }
        }

        fn get_or_init(
            &self,
            t: Ifma,
            g: &[crate::nist::point::AffinePoint<P256>],
        ) -> &[Lanes<5>; 256] {
            self.init.get_or_init(|| {
                let mut sp = Spill::<{ k::P256_SPILL_WORDS }>::zero();
                let mut limbs = [0u64; 5];
                // SAFETY: `OnceLock::get_or_init` guarantees exclusive access once.
                let dst = unsafe { &mut *self.data.get() };
                for (slot, pt) in dst.iter_mut().zip(g.iter()) {
                    let mut j = Lanes::<5>::zero();
                    let neg_y = pt.y.neg();
                    P256::to_limbs(&pt.x, &mut limbs);
                    j.set(0, &limbs);
                    P256::to_limbs(&pt.y, &mut limbs);
                    j.set(1, &limbs);
                    P256::to_limbs(&neg_y, &mut limbs);
                    j.set(2, &limbs);
                    // SAFETY: `t` proves AVX-512 IFMA; one lane vector in, one out.
                    unsafe {
                        super::run::<P256>(
                            t,
                            k::p256_from_fp,
                            j.ptr(),
                            core::ptr::null(),
                            &NONE,
                            slot.mut_ptr(),
                            &mut sp,
                        );
                    }
                }
            });
            // SAFETY: initialization has completed; `self.data` is now immutable.
            unsafe { &*self.data.get() }
        }
    }

    #[cfg(feature = "std")]
    static G_PROJ_TABLE: StaticGTable = StaticGTable::new();

    /// Variable-time `a*G + b*p` for P-256 ECDSA verification (**public inputs
    /// only**) using DAG-scheduled homogeneous projective IFMA kernels, fused
    /// multi-step doublings, mixed `G` additions with 15-product squaring, and
    /// pre-negated static `G` multiples in `.bss`.
    #[cfg(feature = "std")]
    pub(super) fn joint_vartime(
        t: Ifma,
        g: &[crate::nist::point::AffinePoint<P256>],
        p: &Point<P256>,
        g_events: &[(u16, i16)],
        q_events: &[(u16, i16)],
    ) -> Option<Point<P256>> {
        use crate::nist::gentable::HasGeneratorTable;
        use crate::nist::verify::Q_ODD;
        use core::mem::MaybeUninit;

        let mut gi = g_events.len();
        let mut qi = q_events.len();
        if gi == 0 && qi == 0 {
            return Some(Point::identity());
        }

        let mut sp_uninit = MaybeUninit::<Spill<{ k::P256_SPILL_WORDS }>>::uninit();
        let sp: *mut u64 = sp_uninit.as_mut_ptr().cast();

        // Fast-path when `p` is affine (Z == 1, always true after SEC1 decode):
        // homogeneous projective `(X : Y : 1)` equals Jacobian `(X : Y : 1)`.
        let mut j = Lanes::<5>::zero();
        let mut limbs = [0u64; 5];
        if p.z().0 == Fp::ONE.0 {
            P256::to_limbs(&p.x(), &mut limbs);
            j.set(0, &limbs);
            P256::to_limbs(&p.y(), &mut limbs);
            j.set(1, &limbs);
            P256::to_limbs(&Fp::ONE, &mut limbs);
            j.set(2, &limbs);
        } else {
            let zj = p.z();
            let xp = p.x().mul(&zj);
            let zp = zj.square().mul(&zj);
            P256::to_limbs(&xp, &mut limbs);
            j.set(0, &limbs);
            P256::to_limbs(&p.y(), &mut limbs);
            j.set(1, &limbs);
            P256::to_limbs(&zp, &mut limbs);
            j.set(2, &limbs);
        }

        // Build Q, 3Q, ..., 15Q in homogeneous projective `Lanes<5>`.
        let mut q = [const { MaybeUninit::<Lanes<5>>::uninit() }; Q_ODD];
        // SAFETY: `t` proves AVX-512 IFMA; `j`, `q[0]`, `sp` satisfy bounds.
        unsafe {
            (k::p256_from_fp)(
                j.ptr(),
                core::ptr::null(),
                NONE.as_ptr(),
                q[0].as_mut_ptr().cast(),
                sp,
            );
        }
        let mut twice = MaybeUninit::<Lanes<5>>::uninit();
        // SAFETY: `q[0]` was just written; `twice` and `sp` are distinct; `count == 1` only reads `a`.
        unsafe {
            p256_proj_double_n(q[0].as_mut_ptr().cast(), twice.as_mut_ptr().cast(), 1, sp);
        }
        for idx in 1..Q_ODD {
            let (done, rest) = q.split_at_mut(idx);
            // SAFETY: `done[idx - 1]` and `twice` are initialized; `rest[0]` is distinct.
            unsafe {
                p256_proj_add_vt(
                    done[idx - 1].as_ptr().cast(),
                    twice.as_ptr().cast(),
                    NONE.as_ptr(),
                    rest[0].as_mut_ptr().cast(),
                    sp,
                );
            }
        }

        // Pre-converted `G` odd-multiples table in `.bss` when `g` is the
        // canonical generator table; fallback conversion for custom slices.
        let canonical_g = <P256 as HasGeneratorTable>::odd_generator_multiples();
        let g_proj: Option<&[Lanes<5>; 256]> =
            if g.len() == 256 && core::ptr::eq(g.as_ptr(), canonical_g.as_ptr()) {
                Some(G_PROJ_TABLE.get_or_init(t, canonical_g))
            } else {
                None
            };

        let mut acc = [MaybeUninit::new(Lanes::<5>::zero()), MaybeUninit::uninit()];
        let mut cur = 0usize;
        let mut tmp_g = MaybeUninit::<Lanes<5>>::uninit();
        let mut started = false;
        let mut cur_pos = 0u16;

        while gi > 0 || qi > 0 {
            let gp = if gi > 0 {
                i32::from(g_events[gi - 1].0)
            } else {
                -1
            };
            let qp = if qi > 0 {
                i32::from(q_events[qi - 1].0)
            } else {
                -1
            };
            let next_pos = gp.max(qp) as u16;
            if started {
                let gap = usize::from(cur_pos - next_pos);
                if gap > 0 {
                    let next = cur ^ 1;
                    // SAFETY: `acc[cur]` holds the live accumulator; `acc[next]` is distinct.
                    unsafe {
                        p256_proj_double_n(
                            acc[cur].as_mut_ptr().cast(),
                            acc[next].as_mut_ptr().cast(),
                            gap,
                            sp,
                        );
                    }
                    cur ^= gap & 1;
                }
            }
            cur_pos = next_pos;

            if gp == i32::from(next_pos) {
                gi -= 1;
                let digit = g_events[gi].1;
                let idx = (digit.unsigned_abs() >> 1) as usize;
                let neg = (i64::from(digit) >> 63) as u64;
                let g_entry: &Lanes<5> = if let Some(tbl) = g_proj {
                    &tbl[idx]
                } else {
                    let entry = &g[idx];
                    let mut gj = Lanes::<5>::zero();
                    let neg_y = entry.y.neg();
                    P256::to_limbs(&entry.x, &mut limbs);
                    gj.set(0, &limbs);
                    P256::to_limbs(&entry.y, &mut limbs);
                    gj.set(1, &limbs);
                    P256::to_limbs(&neg_y, &mut limbs);
                    gj.set(2, &limbs);
                    // SAFETY: `t` proves AVX-512 IFMA; `gj` and `tmp_g` are valid.
                    unsafe {
                        (k::p256_from_fp)(
                            gj.ptr(),
                            core::ptr::null(),
                            NONE.as_ptr(),
                            tmp_g.as_mut_ptr().cast(),
                            sp,
                        );
                        tmp_g.assume_init_ref()
                    }
                };
                if !started {
                    let mut init = Lanes::<5>::zero();
                    let y_lane = if neg != 0 { 2 } else { 1 };
                    for k in 0..5 {
                        init.0[k][0] = g_entry.0[k][0];
                        init.0[k][1] = g_entry.0[k][y_lane];
                        init.0[k][2] = R_MONT_LIMBS[k];
                    }
                    acc[cur].write(init);
                } else {
                    let next = cur ^ 1;
                    let m = [neg];
                    // SAFETY: `acc[cur]` and `g_entry` are initialized; `acc[next]` is distinct.
                    unsafe {
                        p256_proj_madd_vt(
                            acc[cur].as_ptr().cast(),
                            g_entry.ptr(),
                            m.as_ptr(),
                            acc[next].as_mut_ptr().cast(),
                            sp,
                        );
                    }
                    cur = next;
                }
                started = true;
            }
            if qp == i32::from(next_pos) {
                qi -= 1;
                let digit = q_events[qi].1;
                let idx = (digit.unsigned_abs() >> 1) as usize;
                let neg = (i64::from(digit) >> 63) as u64;
                if !started {
                    if neg == 0 {
                        // SAFETY: `q[idx]` was initialized above.
                        acc[cur].write(unsafe { *q[idx].assume_init_ref() });
                    } else {
                        let next = cur ^ 1;
                        let m = [u64::MAX, 0, u64::MAX];
                        // SAFETY: `acc[cur]` is zero-initialized, `q[idx]` is initialized, `acc[next]` is distinct.
                        unsafe {
                            p256_proj_add_ct(
                                acc[cur].as_ptr().cast(),
                                q[idx].as_ptr().cast(),
                                m.as_ptr(),
                                acc[next].as_mut_ptr().cast(),
                                sp,
                            );
                        }
                        cur = next;
                    }
                } else {
                    let next = cur ^ 1;
                    let m = [neg];
                    // SAFETY: `acc[cur]` and `q[idx]` are initialized; `acc[next]` is distinct.
                    unsafe {
                        p256_proj_add_vt(
                            acc[cur].as_ptr().cast(),
                            q[idx].as_ptr().cast(),
                            m.as_ptr(),
                            acc[next].as_mut_ptr().cast(),
                            sp,
                        );
                    }
                    cur = next;
                }
                started = true;
            }
        }

        if cur_pos > 0 {
            let gap = usize::from(cur_pos);
            let next = cur ^ 1;
            // SAFETY: `acc[cur]` is initialized; `acc[next]` is distinct; `gap >= 1`.
            unsafe {
                p256_proj_double_n(
                    acc[cur].as_mut_ptr().cast(),
                    acc[next].as_mut_ptr().cast(),
                    gap,
                    sp,
                );
            }
            cur ^= gap & 1;
        }

        let _ = t;
        let mut o = MaybeUninit::<Lanes<5>>::uninit();
        // SAFETY: `acc[cur]` is initialized; `o` is written in full by `p256_to_fp`.
        unsafe {
            (k::p256_to_fp)(
                acc[cur].as_ptr().cast(),
                core::ptr::null(),
                NONE.as_ptr(),
                o.as_mut_ptr().cast(),
                sp,
            );
        }
        // SAFETY: `p256_to_fp` just wrote all limbs of `o`.
        let o = unsafe { o.assume_init_ref() };
        o.get(0, &mut limbs);
        let xp = P256::from_limbs(&limbs);
        o.get(1, &mut limbs);
        let yp = P256::from_limbs(&limbs);
        o.get(2, &mut limbs);
        let zp = P256::from_limbs(&limbs);
        if bool::from(zp.is_zero()) {
            None
        } else {
            let z2 = zp.square();
            Some(Point::from_coordinates(xp.mul(&zp), yp.mul(&z2), zp))
        }
    }

    #[cfg(test)]
    fn affine_bytes(p: &Point<P256>) -> Option<([u8; 32], [u8; 32])> {
        p.to_affine().map(|a| (a.x.to_bytes(), a.y.to_bytes()))
    }

    #[cfg(test)]
    #[test]
    fn p256_proj_mul_scalar_edge_cases() {
        let Some(t) = Ifma::get() else { return };
        let g = Point::<P256>::generator();
        let id = Point::<P256>::identity();
        // Zero scalar, one, two, n - 1, and identity base point.
        let zero = P256Fn::ZERO;
        let one = P256Fn::ONE;
        let two = one.add(&one);
        let minus_one = zero.sub(&one);
        for (k, want) in [
            (zero, id),
            (one, g),
            (two, g.double()),
            (minus_one, g.neg()),
        ] {
            let got = super::mul_scalar::<P256>(t, &g, &k);
            assert_eq!(affine_bytes(&got), affine_bytes(&want));
            assert!(affine_bytes(&super::mul_scalar::<P256>(t, &id, &k)).is_none());
        }
    }

    #[cfg(all(test, feature = "std"))]
    #[test]
    fn p256_proj_joint_vartime_edge_cases() {
        use crate::nist::gentable::HasGeneratorTable;
        let Some(t) = Ifma::get() else { return };
        let canon = <P256 as HasGeneratorTable>::odd_generator_multiples();
        let g = Point::<P256>::generator();
        let q = g.double().add(&g); // 3*G (non-affine Z != 1 too!)
                                    // Empty events -> identity.
        assert!(bool::from(
            joint_vartime(t, canon, &q, &[], &[]).unwrap().is_identity()
        ));
        // Single negative G event (!started with neg != 0).
        let neg_g = joint_vartime(t, canon, &q, &[(0, -1)], &[]).unwrap();
        assert_eq!(affine_bytes(&neg_g), affine_bytes(&g.neg()));
        // Single negative Q event (!started with neg != 0).
        let neg_q = joint_vartime(t, canon, &q, &[], &[(0, -1)]).unwrap();
        assert_eq!(affine_bytes(&neg_q), affine_bytes(&q.neg()));
        // Exception case: G + (-G) via G and Q=G must decline with None.
        assert!(joint_vartime(t, canon, &g, &[(0, 1)], &[(0, -1)]).is_none());
        // Exception case: G + G via G and Q=G must decline with None.
        assert!(joint_vartime(t, canon, &g, &[(0, 1)], &[(0, 1)]).is_none());
        // Non-canonical `g` slice exercises the fallback conversion path.
        let copy = [canon[0], canon[1]];
        let got = joint_vartime(t, &copy, &q, &[(0, -1), (2, 3)], &[(1, -1)]).unwrap();
        // 4*(3G) - G - 2*(3G) = 5G.
        let five_g = g.double().double().add(&g);
        assert_eq!(affine_bytes(&got), affine_bytes(&five_g));
    }
}

/// For `scripts/ct-audit`: every kernel, the secret digit's read of a
/// window of lane vectors, and the conversion of a result back to the `Fp`
/// form, as functions it can compile and read. `unsafe` where they need
/// AVX-512 IFMA; nothing runs them.
#[cfg(feature = "ct-probes")]
pub mod probes {
    use super::*;

    pub use super::Lanes;
    /// A P-256 lane vector.
    pub type P256 = Lanes<{ k::P256_LIMBS }>;
    /// A P-384 lane vector.
    pub type P384 = Lanes<{ k::P384_LIMBS }>;
    /// Words of P-256 spill space.
    pub const P256_SPILL: usize = k::P256_SPILL_WORDS;
    /// Words of P-384 spill space.
    pub const P384_SPILL: usize = k::P384_SPILL_WORDS;
    /// 32-byte-aligned spill buffer for the P-256 homogeneous projective IFMA
    /// kernels ([`p256_proj_double_n`] and [`p256_proj_add_ct`]).
    #[repr(C, align(32))]
    pub struct P256ProjSpill([u64; P256_SPILL]);

    macro_rules! kernels {
        ($($name:ident = $kernel:path, $v:ty, $spill:expr;)*) => {$(
            /// The kernel, with room for whatever it reads and writes:
            /// three lane vectors through `a` and `o`, two through `b`,
            /// twelve words of masks.
            ///
            /// # Safety
            ///
            /// The CPU must have AVX-512 IFMA (`Ifma::get`).
            #[inline(always)]
            pub unsafe fn $name(a: &[$v; 3], b: &[$v; 2], m: &[u64; 12], o: &mut [$v; 3], t: &mut [u64; $spill]) {
                // SAFETY: every buffer is as large as any kernel reads or
                // writes, and `o` and `t` are exclusive; the caller's for
                // the CPU.
                unsafe { $kernel(a.as_ptr().cast(), b.as_ptr().cast(), m.as_ptr(), o.as_mut_ptr().cast(), t.as_mut_ptr()) }
                // As a multiplication ends after its last kernel (`Cleared`),
                // so that the gate checks that `clear_vectors` zeroes every
                // register this kernel names. The probe holds no `Ifma`, so
                // it calls the unchecked form; the caller's contract (AVX-512
                // IFMA, which implies AVX) covers it.
                // SAFETY: this fn's contract requires the CPU to have AVX-512
                // IFMA, and that implies AVX, which `vzeroall` needs.
                unsafe { clear_vectors_unchecked() }
            }
        )*};
    }

    kernels! {
        p256_double = k::p256_double, P256, P256_SPILL;
        p256_add = k::p256_add, P256, P256_SPILL;
        p256_madd = k::p256_madd, P256, P256_SPILL;
        p256_madd4 = k::p256_madd4, P256, P256_SPILL;
        p256_from_fp = k::p256_from_fp, P256, P256_SPILL;
        p256_to_fp = k::p256_to_fp, P256, P256_SPILL;
        p256_to_fp4 = k::p256_to_fp4, P256, P256_SPILL;
        p384_double = k::p384_double, P384, P384_SPILL;
        p384_add = k::p384_add, P384, P384_SPILL;
        p384_madd = k::p384_madd, P384, P384_SPILL;
        p384_madd4 = k::p384_madd4, P384, P384_SPILL;
        p384_from_fp = k::p384_from_fp, P384, P384_SPILL;
        p384_to_fp = k::p384_to_fp, P384, P384_SPILL;
        p384_to_fp4 = k::p384_to_fp4, P384, P384_SPILL;
    }

    /// The read each digit of `mul_scalar` makes, the digit secret: the
    /// entry for `|digit|` by a masked scan over all sixteen, and the
    /// digit's sign and zero masks.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX2.
    #[inline(always)]
    pub unsafe fn p256_select(w: &[P256; ENTRIES], digit: i8, out: &mut P256) -> [u64; 2] {
        // SAFETY: the caller guarantees AVX2.
        let (neg, zero) = unsafe { select(w, digit, out) };
        [neg, zero]
    }

    /// See [`p256_select`].
    ///
    /// # Safety
    ///
    /// As [`p256_select`].
    #[inline(always)]
    pub unsafe fn p384_select(w: &[P384; ENTRIES], digit: i8, out: &mut P384) -> [u64; 2] {
        // SAFETY: the caller guarantees AVX2.
        let (neg, zero) = unsafe { select(w, digit, out) };
        [neg, zero]
    }

    /// The scan [`p256_select`] hands the one-hot masks to by address, alone:
    /// `out` the OR of the entries under their masks.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX2.
    #[inline(always)]
    pub unsafe fn p256_scan(w: &[P256; ENTRIES], masks: &[u64; ENTRIES], out: &mut P256) {
        // SAFETY: the caller guarantees AVX2.
        unsafe { <P256 as Vector>::scan(w, masks, out) }
    }

    /// See [`p256_scan`].
    ///
    /// # Safety
    ///
    /// As [`p256_scan`].
    #[inline(always)]
    pub unsafe fn p384_scan(w: &[P384; ENTRIES], masks: &[u64; ENTRIES], out: &mut P384) {
        // SAFETY: the caller guarantees AVX2.
        unsafe { <P384 as Vector>::scan(w, masks, out) }
    }

    /// The whole of P-256's multiplication on AVX-512 IFMA, `k * p`, the
    /// scalar secret (`mul_scalar` inside its MCDT guard, with
    /// the vector clear): `k` the scalar ring's Montgomery-form words, `p`
    /// and the result Jacobian `Fp` words.
    ///
    /// # Safety
    ///
    /// The CPU must have what `Ifma::get` asks for: AVX2, AVX-512F, -DQ,
    /// -VL and IFMA.
    #[inline(always)]
    pub unsafe fn p256_mul_scalar(p: &[[u64; 4]; 3], k: &[u64; 4]) -> [[u64; 4]; 3] {
        use crate::p256::{Fn, Fp, P256};
        // The caller's guarantee stands for the token `Ifma::get` makes.
        let t = Ifma(());
        let _cleared = Cleared(t);
        let p = Point::<P256>::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]));
        let r = mul_scalar_unguarded(t, &p, &Fn(*k));
        [r.x().0, r.y().0, r.z().0]
    }

    /// See [`p256_mul_scalar`]; P-384.
    ///
    /// # Safety
    ///
    /// As [`p256_mul_scalar`].
    #[inline(always)]
    pub unsafe fn p384_mul_scalar(p: &[[u64; 6]; 3], k: &[u64; 6]) -> [[u64; 6]; 3] {
        use crate::p384::{Fn, Fp, P384};
        // The caller's guarantee stands for the token `Ifma::get` makes.
        let t = Ifma(());
        let _cleared = Cleared(t);
        let p = Point::<P384>::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]));
        let r = mul_scalar_unguarded(t, &p, &Fn(*k));
        [r.x().0, r.y().0, r.z().0]
    }

    /// A `to_fp` result's limbs, a secret-derived coordinate, reduced to
    /// the `Fp` form.
    #[inline(always)]
    pub fn p256_from_limbs(limbs: &[u64; 5]) -> [u64; 4] {
        <crate::p256::P256 as LaneCurve>::from_limbs(limbs).0
    }

    /// See [`p256_from_limbs`].
    #[inline(always)]
    pub fn p384_from_limbs(limbs: &[u64; 8]) -> [u64; 6] {
        <crate::p384::P384 as LaneCurve>::from_limbs(limbs).0
    }

    /// Five fused P-256 homogeneous projective doublings
    /// (`p256_proj::p256_proj_double_n` at `WIDTH = 5`), followed by
    /// `clear_vectors_unchecked` as `Cleared` runs at the end of a
    /// multiplication.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512 IFMA (`Ifma::get`).
    #[inline(always)]
    pub unsafe fn p256_proj_double_n(a: &mut P256, o: &mut P256, t: &mut P256ProjSpill) {
        // SAFETY: the caller guarantees AVX-512 IFMA; `a`, `o`, and `t` are
        // distinct 32-byte-aligned buffers meeting the kernel's size contract,
        // and `WIDTH >= 1`.
        unsafe {
            p256_proj::p256_proj_double_n(a.mut_ptr(), o.mut_ptr(), WIDTH, t.0.as_mut_ptr());
        }
        // SAFETY: AVX-512 IFMA implies AVX, which `vzeroall` needs.
        unsafe { clear_vectors_unchecked() }
    }

    /// Constant-time P-256 homogeneous projective addition
    /// (`p256_proj::p256_proj_add_ct`) under masks `[neg, zero, acc_inf]`,
    /// followed by `clear_vectors_unchecked`.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512 IFMA (`Ifma::get`).
    #[inline(always)]
    pub unsafe fn p256_proj_add_ct(
        a: &P256,
        b: &P256,
        m: &[u64; 3],
        o: &mut P256,
        t: &mut P256ProjSpill,
    ) {
        // SAFETY: the caller guarantees AVX-512 IFMA; `a`, `b`, `o`, and `t`
        // are 32-byte-aligned (`o` and `t` disjoint from inputs and each
        // other), and `m` holds three mask words.
        unsafe {
            p256_proj::p256_proj_add_ct(
                a.ptr(),
                b.ptr(),
                m.as_ptr(),
                o.mut_ptr(),
                t.0.as_mut_ptr(),
            );
        }
        // SAFETY: AVX-512 IFMA implies AVX, which `vzeroall` needs.
        unsafe { clear_vectors_unchecked() }
    }

    /// Fully unrolled DOIT masked scan over 16 P-256 `Lanes<5>` entries
    /// (`p256_proj::scan16_p256_asm`).
    ///
    /// # Safety
    ///
    /// The CPU must have AVX2, AVX-512F and AVX-512VL (`Ifma::get`).
    #[inline(always)]
    pub unsafe fn p256_proj_scan16(w: &[P256; ENTRIES], masks: &[u64; ENTRIES], out: &mut P256) {
        // SAFETY: the caller guarantees AVX-512VL; `w`, `masks`, and `out`
        // match `scan16_p256_asm`'s sizes and 32-byte alignment.
        unsafe { p256_proj::scan16_p256_asm(w.as_ptr().cast(), masks.as_ptr(), out.mut_ptr()) }
    }
}

#[cfg(test)]
mod tests;
