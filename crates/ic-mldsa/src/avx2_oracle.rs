//! The NTT, its inverse and pointwise multiplication with AVX2 intrinsics,
//! eight coefficients to a register: what `crate::avx2` ran before its
//! kernels became generated assembly (`crate::avx2_kernels`), kept for the
//! tests as a second oracle beside the portable code. The portable code
//! panics on an overflowing sum in a debug build; this wraps, as the
//! assembly does, so the assembly can be compared with it on every input,
//! past the bounds the callers keep to as well as inside them.
//!
//! # Bit for bit, not merely equivalent
//!
//! Every function here computes exactly the integers its scalar counterpart
//! in [`crate::poly`] does, in every coefficient, not just the same values
//! modulo `q`, so the tests demand equality with the portable code on every
//! input rather than agreement after normalisation.
//!
//! Montgomery multiplication is the scalar one split across the halves of a
//! 64-bit product. The scalar form computes `t = low32(a * b) * q^-1` and
//! then `(a * b - t * q) >> 32`. `vpmuldq` gives the full signed product of
//! the even lanes, so `a * b` and `t * q` are formed exactly, for the even
//! lanes and then for the odd ones shifted down; their low halves are equal
//! by construction, so the difference shifted right is the scalar result.
//! `t` itself is `vpmulld`, the low half of a product, which is all the
//! scalar form keeps of it. For a multiplication by a fixed zeta, `t` is
//! `low32(a * low32(zeta * q^-1))`, the same integer, with the companion
//! constant computed once.
//!
//! The butterflies are the scalar butterflies, one layer after another, and
//! within a layer each butterfly depends only on its own two inputs, so the
//! order the registers are visited in changes nothing.
//!
//! # The last three layers
//!
//! The first five layers pair coefficients eight or more apart: whole
//! registers. The last three pair coefficients four, two and one apart,
//! inside a register. For those, each block of eight registers (64
//! coefficients) is transposed as an 8 by 8 matrix of 32-bit words, so that
//! coefficient `8i + j` of the block moves to lane `i` of register `j`:
//! pairs inside a register become pairs of registers, with a different zeta
//! in each lane, read from tables laid out to match. The block is
//! transposed back afterwards, so the result is in the standard order and
//! nothing outside this file knows. The tables are built by `const fn`s
//! from [`crate::poly::ZETAS`] rather than restated.
//!
//! # Safety
//!
//! Every function is `unsafe` because `#[target_feature]` requires it: the
//! caller must have established that the CPU supports AVX2, as
//! [`crate::poly`] does once through `avx2()`. The loads and stores are
//! unaligned and stay within the 256-coefficient arrays the references point
//! to: every offset is `8 * r` for `r < 32`.
//!
//! # Constant time
//!
//! No branch and no memory index here depends on a coefficient. The
//! multiplications, additions, shifts, blends and shuffles are single
//! instructions whose timing does not depend on their operands.

use core::arch::x86_64::*;

use crate::poly::{N, Q, QINV, ZETAS};

/// `2^64 / 256 mod q`, the inverse transform's scaling, as the scalar code
/// has it.
const INV_SCALE: i32 = 41978;

/// `x * q^-1 mod 2^32`, the companion a Montgomery multiplication by `x`
/// needs.
const fn qinv_of(x: i32) -> i32 {
    x.wrapping_mul(QINV)
}

/// Eight lanes of zetas and their companions.
#[derive(Clone, Copy)]
struct Lanes {
    z: [i32; 8],
    zq: [i32; 8],
}

const fn lanes(z: [i32; 8]) -> Lanes {
    let mut zq = [0i32; 8];
    let mut i = 0;
    while i < 8 {
        zq[i] = qinv_of(z[i]);
        i += 1;
    }
    Lanes { z, zq }
}

/// The zetas the transposed layers of block `b` take, forward: for the
/// layer pairing coefficients four apart, one table; two apart, two (for
/// register pairs starting at 0 and 1, then 4 and 5); one apart, four (for
/// pairs starting at 0, 2, 4 and 6). Lane `i` is the block's original
/// register `i`, coefficients `64b + 8i ..`.
///
/// A coefficient `c` sits in group `c / 8` of the four-apart layer, whose
/// zeta is `ZETAS[32 + c / 8]`; in group `c / 4` of the two-apart layer,
/// `ZETAS[64 + c / 4]`; in group `c / 2` of the one-apart layer,
/// `ZETAS[128 + c / 2]`. The inverse transform walks the zeta index down
/// from 256 and negates, so its group `g` of those layers takes
/// `-ZETAS[63 - g]`, `-ZETAS[127 - g]` and `-ZETAS[255 - g]`.
///
/// The block also carries the broadcast zetas of its 16-apart and 8-apart
/// layers, so that no zeta is indexed by the block number at run time: an
/// index computed in the loop is a bounds check, a branch the constant-time
/// gate rejects, and a panic path in code that must have none.
const fn block_tables(b: usize, inverse: bool) -> Block {
    let mut out = [Lanes {
        z: [0; 8],
        zq: [0; 8],
    }; 7];
    // (layer table index, zeta base, groups per original register, which group)
    let mut t = 0;
    while t < 7 {
        let (base, per, which) = match t {
            0 => (32, 1, 0),
            1 => (64, 2, 0),
            2 => (64, 2, 1),
            3 => (128, 4, 0),
            4 => (128, 4, 1),
            5 => (128, 4, 2),
            _ => (128, 4, 3),
        };
        let mut z = [0i32; 8];
        let mut i = 0;
        while i < 8 {
            let g = per * (8 * b + i) + which;
            z[i] = if inverse {
                -ZETAS[2 * base - 1 - g]
            } else {
                ZETAS[base + g]
            };
            i += 1;
        }
        out[t] = lanes(z);
        t += 1;
    }
    // 16 apart: group 2b + h, h = j / 4; 8 apart: group 4b + q, q = j / 2.
    // Forward from ZETAS[8 ..] and ZETAS[16 ..]; inverse negated from
    // ZETAS[15 - g] and ZETAS[31 - g].
    let mut z16 = [0i32; 2];
    let mut h = 0;
    while h < 2 {
        let g = 2 * b + h;
        z16[h] = if inverse {
            -ZETAS[15 - g]
        } else {
            ZETAS[8 + g]
        };
        h += 1;
    }
    let mut z8 = [0i32; 4];
    let mut q = 0;
    while q < 4 {
        let g = 4 * b + q;
        z8[q] = if inverse {
            -ZETAS[31 - g]
        } else {
            ZETAS[16 + g]
        };
        q += 1;
    }
    Block {
        lanes: out,
        z16,
        z8,
    }
}

/// What one block of 64 coefficients needs after the first three layers:
/// the transposed layers' per-lane zetas, and the zetas of the two layers
/// before the transposition.
#[derive(Clone, Copy)]
struct Block {
    lanes: [Lanes; 7],
    z16: [i32; 2],
    z8: [i32; 4],
}

const FORWARD: [Block; 4] = [
    block_tables(0, false),
    block_tables(1, false),
    block_tables(2, false),
    block_tables(3, false),
];
const INVERSE: [Block; 4] = [
    block_tables(0, true),
    block_tables(1, true),
    block_tables(2, true),
    block_tables(3, true),
];

/// A zeta broadcast to every lane, with its companion.
#[derive(Clone, Copy)]
struct Zeta {
    z: __m256i,
    zq: __m256i,
}

/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn broadcast(z: i32) -> Zeta {
    Zeta {
        z: _mm256_set1_epi32(z),
        zq: _mm256_set1_epi32(qinv_of(z)),
    }
}

/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// Every register read or written lies inside the array (see `load8`).
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load_lanes(l: &Lanes) -> Zeta {
    // SAFETY: both arrays are eight i32s, 32 bytes.
    unsafe {
        Zeta {
            z: _mm256_loadu_si256(l.z.as_ptr().cast()),
            zq: _mm256_loadu_si256(l.zq.as_ptr().cast()),
        }
    }
}

/// The scalar `montgomery_reduce` of `a * b` in each lane, given
/// `t = low32(a * b * q^-1)`.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn mont_finish(a: __m256i, b: __m256i, t: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let prod_even = _mm256_mul_epi32(a, b);
    let prod_odd = _mm256_mul_epi32(_mm256_srli_epi64(a, 32), _mm256_srli_epi64(b, 32));
    let tq_even = _mm256_mul_epi32(t, q);
    let tq_odd = _mm256_mul_epi32(_mm256_srli_epi64(t, 32), q);
    // The low halves cancel exactly; each result is the high half.
    let r_even = _mm256_srli_epi64(_mm256_sub_epi64(prod_even, tq_even), 32);
    let r_odd = _mm256_sub_epi64(prod_odd, tq_odd);
    _mm256_blend_epi32(r_even, r_odd, 0b1010_1010)
}

/// `montgomery_reduce(zeta * a)` in each lane.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn mul_zeta(a: __m256i, z: Zeta) -> __m256i {
    // SAFETY: AVX2, as the caller guarantees.
    unsafe { mont_finish(a, z.z, _mm256_mullo_epi32(a, z.zq)) }
}

/// `montgomery_reduce(a * b)` in each lane.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn mul_mont(a: __m256i, b: __m256i) -> __m256i {
    // SAFETY: AVX2, as the caller guarantees.
    unsafe {
        let t = _mm256_mullo_epi32(_mm256_mullo_epi32(a, b), _mm256_set1_epi32(QINV));
        mont_finish(a, b, t)
    }
}

/// The forward butterfly on registers `x[i]` and `x[j]`.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn ct_butterfly(x: &mut [__m256i; 8], i: usize, j: usize, z: Zeta) {
    // SAFETY: AVX2, as the caller guarantees.
    unsafe {
        let t = mul_zeta(x[j], z);
        x[j] = _mm256_sub_epi32(x[i], t);
        x[i] = _mm256_add_epi32(x[i], t);
    }
}

/// The inverse butterfly on registers `x[i]` and `x[j]`, `z` already
/// negated.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn gs_butterfly(x: &mut [__m256i; 8], i: usize, j: usize, z: Zeta) {
    // SAFETY: AVX2, as the caller guarantees.
    unsafe {
        let t = x[i];
        x[i] = _mm256_add_epi32(t, x[j]);
        x[j] = mul_zeta(_mm256_sub_epi32(t, x[j]), z);
    }
}

/// Transpose eight registers as an 8 by 8 matrix of 32-bit words. Its own
/// inverse.
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// These touch no memory; they are register arithmetic on their arguments.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn transpose(x: &mut [__m256i; 8]) {
    let t0 = _mm256_unpacklo_epi32(x[0], x[1]);
    let t1 = _mm256_unpackhi_epi32(x[0], x[1]);
    let t2 = _mm256_unpacklo_epi32(x[2], x[3]);
    let t3 = _mm256_unpackhi_epi32(x[2], x[3]);
    let t4 = _mm256_unpacklo_epi32(x[4], x[5]);
    let t5 = _mm256_unpackhi_epi32(x[4], x[5]);
    let t6 = _mm256_unpacklo_epi32(x[6], x[7]);
    let t7 = _mm256_unpackhi_epi32(x[6], x[7]);
    let u0 = _mm256_unpacklo_epi64(t0, t2);
    let u1 = _mm256_unpackhi_epi64(t0, t2);
    let u2 = _mm256_unpacklo_epi64(t1, t3);
    let u3 = _mm256_unpackhi_epi64(t1, t3);
    let u4 = _mm256_unpacklo_epi64(t4, t6);
    let u5 = _mm256_unpackhi_epi64(t4, t6);
    let u6 = _mm256_unpacklo_epi64(t5, t7);
    let u7 = _mm256_unpackhi_epi64(t5, t7);
    x[0] = _mm256_permute2x128_si256(u0, u4, 0x20);
    x[1] = _mm256_permute2x128_si256(u1, u5, 0x20);
    x[2] = _mm256_permute2x128_si256(u2, u6, 0x20);
    x[3] = _mm256_permute2x128_si256(u3, u7, 0x20);
    x[4] = _mm256_permute2x128_si256(u0, u4, 0x31);
    x[5] = _mm256_permute2x128_si256(u1, u5, 0x31);
    x[6] = _mm256_permute2x128_si256(u2, u6, 0x31);
    x[7] = _mm256_permute2x128_si256(u3, u7, 0x31);
}

/// Load registers `first, first + stride, ..` (eight of them).
///
/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// Every register read or written lies inside the array (see `load8`).
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn load8(c: &[i32; N], first: usize, stride: usize) -> [__m256i; 8] {
    let mut x = [_mm256_setzero_si256(); 8];
    for (m, v) in x.iter_mut().enumerate() {
        // SAFETY: `first + 7 * stride < 32` at every call, so each load
        // reads eight in-bounds coefficients.
        *v = unsafe { _mm256_loadu_si256(c.as_ptr().add(8 * (first + m * stride)).cast()) };
    }
    x
}

/// # Safety
///
/// The CPU must have AVX2, which `poly::avx2()` establishes before every call.
/// Every register read or written lies inside the array (see `load8`).
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn store8(c: &mut [i32; N], first: usize, stride: usize, x: &[__m256i; 8]) {
    for (m, v) in x.iter().enumerate() {
        // SAFETY: as in `load8`.
        unsafe { _mm256_storeu_si256(c.as_mut_ptr().add(8 * (first + m * stride)).cast(), *v) };
    }
}

/// The forward NTT, as [`crate::poly::Poly::ntt`].
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn ntt(c: &mut [i32; N]) {
    // SAFETY: AVX2, as the caller guarantees; the loads and stores are in
    // bounds (see `load8`).
    unsafe {
        // Layers pairing 128, 64 and 32 apart, on the eight registers
        // `i, i + 4, .., i + 28`: register `i + 4m` holds coefficients
        // `8i + 32m ..`. The 128-apart layer pairs `m` with `m + 4` (zeta
        // index 1), the 64-apart one `m` with `m + 2` within each half
        // (index 2 + m / 4), the 32-apart one `m` with `m + 1` (index
        // 4 + m / 2).
        let z1 = broadcast(ZETAS[1]);
        let z2 = [broadcast(ZETAS[2]), broadcast(ZETAS[3])];
        let z4 = [
            broadcast(ZETAS[4]),
            broadcast(ZETAS[5]),
            broadcast(ZETAS[6]),
            broadcast(ZETAS[7]),
        ];
        for i in 0..4 {
            let mut x = load8(c, i, 4);
            ct_butterfly(&mut x, 0, 4, z1);
            ct_butterfly(&mut x, 1, 5, z1);
            ct_butterfly(&mut x, 2, 6, z1);
            ct_butterfly(&mut x, 3, 7, z1);
            ct_butterfly(&mut x, 0, 2, z2[0]);
            ct_butterfly(&mut x, 1, 3, z2[0]);
            ct_butterfly(&mut x, 4, 6, z2[1]);
            ct_butterfly(&mut x, 5, 7, z2[1]);
            ct_butterfly(&mut x, 0, 1, z4[0]);
            ct_butterfly(&mut x, 2, 3, z4[1]);
            ct_butterfly(&mut x, 4, 5, z4[2]);
            ct_butterfly(&mut x, 6, 7, z4[3]);
            store8(c, i, 4, &x);
        }
        // The rest, a block of eight registers (64 coefficients) at a time.
        // Register `j` of block `b` holds coefficients `64b + 8j ..`; the
        // 16-apart layer pairs `j` with `j + 2` (index 8 + 2b + j / 4), the
        // 8-apart one `j` with `j + 1` (index 16 + 4b + j / 2), and the
        // rest run transposed.
        for (b, block) in FORWARD.iter().enumerate() {
            let tables = &block.lanes;
            let mut x = load8(c, 8 * b, 1);
            let z16 = [broadcast(block.z16[0]), broadcast(block.z16[1])];
            ct_butterfly(&mut x, 0, 2, z16[0]);
            ct_butterfly(&mut x, 1, 3, z16[0]);
            ct_butterfly(&mut x, 4, 6, z16[1]);
            ct_butterfly(&mut x, 5, 7, z16[1]);
            let z8 = [
                broadcast(block.z8[0]),
                broadcast(block.z8[1]),
                broadcast(block.z8[2]),
                broadcast(block.z8[3]),
            ];
            ct_butterfly(&mut x, 0, 1, z8[0]);
            ct_butterfly(&mut x, 2, 3, z8[1]);
            ct_butterfly(&mut x, 4, 5, z8[2]);
            ct_butterfly(&mut x, 6, 7, z8[3]);
            transpose(&mut x);
            let t = load_lanes(&tables[0]);
            ct_butterfly(&mut x, 0, 4, t);
            ct_butterfly(&mut x, 1, 5, t);
            ct_butterfly(&mut x, 2, 6, t);
            ct_butterfly(&mut x, 3, 7, t);
            let t = [load_lanes(&tables[1]), load_lanes(&tables[2])];
            ct_butterfly(&mut x, 0, 2, t[0]);
            ct_butterfly(&mut x, 1, 3, t[0]);
            ct_butterfly(&mut x, 4, 6, t[1]);
            ct_butterfly(&mut x, 5, 7, t[1]);
            let t = [
                load_lanes(&tables[3]),
                load_lanes(&tables[4]),
                load_lanes(&tables[5]),
                load_lanes(&tables[6]),
            ];
            ct_butterfly(&mut x, 0, 1, t[0]);
            ct_butterfly(&mut x, 2, 3, t[1]);
            ct_butterfly(&mut x, 4, 5, t[2]);
            ct_butterfly(&mut x, 6, 7, t[3]);
            transpose(&mut x);
            store8(c, 8 * b, 1, &x);
        }
    }
}

/// The inverse NTT, as [`crate::poly::Poly::inv_ntt`], scaling included.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn inv_ntt(c: &mut [i32; N]) {
    // SAFETY: AVX2, as the caller guarantees; the loads and stores are in
    // bounds (see `load8`).
    unsafe {
        // The forward transform's blocks in reverse: transposed layers
        // first, then 8 apart (group 4b + j / 2 of that layer takes
        // -ZETAS[31 - g]) and 16 apart (group 2b + j / 4, -ZETAS[15 - g]).
        for (b, block) in INVERSE.iter().enumerate() {
            let tables = &block.lanes;
            let mut x = load8(c, 8 * b, 1);
            transpose(&mut x);
            let t = [
                load_lanes(&tables[3]),
                load_lanes(&tables[4]),
                load_lanes(&tables[5]),
                load_lanes(&tables[6]),
            ];
            gs_butterfly(&mut x, 0, 1, t[0]);
            gs_butterfly(&mut x, 2, 3, t[1]);
            gs_butterfly(&mut x, 4, 5, t[2]);
            gs_butterfly(&mut x, 6, 7, t[3]);
            let t = [load_lanes(&tables[1]), load_lanes(&tables[2])];
            gs_butterfly(&mut x, 0, 2, t[0]);
            gs_butterfly(&mut x, 1, 3, t[0]);
            gs_butterfly(&mut x, 4, 6, t[1]);
            gs_butterfly(&mut x, 5, 7, t[1]);
            let t = load_lanes(&tables[0]);
            gs_butterfly(&mut x, 0, 4, t);
            gs_butterfly(&mut x, 1, 5, t);
            gs_butterfly(&mut x, 2, 6, t);
            gs_butterfly(&mut x, 3, 7, t);
            transpose(&mut x);
            let z8 = [
                broadcast(block.z8[0]),
                broadcast(block.z8[1]),
                broadcast(block.z8[2]),
                broadcast(block.z8[3]),
            ];
            gs_butterfly(&mut x, 0, 1, z8[0]);
            gs_butterfly(&mut x, 2, 3, z8[1]);
            gs_butterfly(&mut x, 4, 5, z8[2]);
            gs_butterfly(&mut x, 6, 7, z8[3]);
            let z16 = [broadcast(block.z16[0]), broadcast(block.z16[1])];
            gs_butterfly(&mut x, 0, 2, z16[0]);
            gs_butterfly(&mut x, 1, 3, z16[0]);
            gs_butterfly(&mut x, 4, 6, z16[1]);
            gs_butterfly(&mut x, 5, 7, z16[1]);
            store8(c, 8 * b, 1, &x);
        }
        // 32 apart (group m / 2, -ZETAS[7 - g]), 64 apart (group m / 4,
        // -ZETAS[3 - g]) and 128 apart (-ZETAS[1]), then the scaling.
        let z4 = [
            broadcast(-ZETAS[7]),
            broadcast(-ZETAS[6]),
            broadcast(-ZETAS[5]),
            broadcast(-ZETAS[4]),
        ];
        let z2 = [broadcast(-ZETAS[3]), broadcast(-ZETAS[2])];
        let z1 = broadcast(-ZETAS[1]);
        let f = broadcast(INV_SCALE);
        for i in 0..4 {
            let mut x = load8(c, i, 4);
            gs_butterfly(&mut x, 0, 1, z4[0]);
            gs_butterfly(&mut x, 2, 3, z4[1]);
            gs_butterfly(&mut x, 4, 5, z4[2]);
            gs_butterfly(&mut x, 6, 7, z4[3]);
            gs_butterfly(&mut x, 0, 2, z2[0]);
            gs_butterfly(&mut x, 1, 3, z2[0]);
            gs_butterfly(&mut x, 4, 6, z2[1]);
            gs_butterfly(&mut x, 5, 7, z2[1]);
            gs_butterfly(&mut x, 0, 4, z1);
            gs_butterfly(&mut x, 1, 5, z1);
            gs_butterfly(&mut x, 2, 6, z1);
            gs_butterfly(&mut x, 3, 7, z1);
            for v in x.iter_mut() {
                *v = mul_zeta(*v, f);
            }
            store8(c, i, 4, &x);
        }
    }
}

/// `out = a o b`, as [`crate::poly::Poly::pointwise`].
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn pointwise(out: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for r in 0..N / 8 {
        // SAFETY: AVX2, as the caller guarantees; `8 * r + 8 <= N`.
        unsafe {
            let x = _mm256_loadu_si256(a.as_ptr().add(8 * r).cast());
            let y = _mm256_loadu_si256(b.as_ptr().add(8 * r).cast());
            _mm256_storeu_si256(out.as_mut_ptr().add(8 * r).cast(), mul_mont(x, y));
        }
    }
}

/// `acc += a o b`, as [`crate::poly::Poly::pointwise_acc`].
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn pointwise_acc(acc: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for r in 0..N / 8 {
        // SAFETY: AVX2, as the caller guarantees; `8 * r + 8 <= N`.
        unsafe {
            let x = _mm256_loadu_si256(a.as_ptr().add(8 * r).cast());
            let y = _mm256_loadu_si256(b.as_ptr().add(8 * r).cast());
            let p = acc.as_mut_ptr().add(8 * r).cast();
            _mm256_storeu_si256(p, _mm256_add_epi32(_mm256_loadu_si256(p), mul_mont(x, y)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avx2_kernels::{ZetaTable, INV_NTT_ZETAS, NTT_ZETAS};

    /// The generated kernels' zeta tables against the tables these
    /// intrinsics built from [`crate::poly::ZETAS`] by `const fn`: each
    /// block's 16-apart and 8-apart zetas, broadcast, with their companions,
    /// then its seven per-lane tables, each as the zetas, the odd lanes'
    /// zetas moved down to the even lanes (`vpsrlq` by 32 of the zetas), and
    /// the same two of the companions; the layout
    /// `scripts/gen_mldsa_avx2.py` documents as `ENTRIES`.
    #[test]
    fn the_generated_zeta_tables_are_the_derived_ones() {
        fn odd_down(x: [i32; 8]) -> [i32; 8] {
            core::array::from_fn(|i| if i % 2 == 0 { x[i + 1] } else { 0 })
        }
        fn expect(block: &Block) -> std::vec::Vec<i32> {
            let mut out = std::vec::Vec::new();
            for z in block.z16.iter().chain(block.z8.iter()) {
                out.extend([*z; 8]);
                out.extend([qinv_of(*z); 8]);
            }
            for l in block.lanes.iter() {
                out.extend(l.z);
                out.extend(odd_down(l.z));
                out.extend(l.zq);
                out.extend(odd_down(l.zq));
            }
            out
        }
        for (got, want) in [(&NTT_ZETAS, &FORWARD), (&INV_NTT_ZETAS, &INVERSE)] {
            for (b, (g, w)) in got.iter().zip(want.iter()).enumerate() {
                let ZetaTable(words) = g;
                assert_eq!(&words[..], &expect(w)[..], "block {b}");
            }
        }
    }
}
