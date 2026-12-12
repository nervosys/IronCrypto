//! P-521 variable-base scalar multiplication on four-lane AVX-512 IFMA.
//!
//! # Representation
//!
//! Four field elements of `GF(2^521 - 1)` side by side in 256-bit `ymm`
//! registers, each element held as eleven 52-bit limbs (`10 * 52 + 1 = 521`):
//! limbs `0..10` strictly below `2^52`, and limb `10` in `{0, 1, 2}`.
//!
//! Because `2^521 == 1 (mod p)` and `vpmadd52luq`/`vpmadd52huq` split each
//! 52x52-bit limb product at exact radix `2^52`, `luq` for `(i, j)` and `huq`
//! for `(i', j')` with `i' + j' + 1 = i + j` land in the same column without
//! separate high-half accumulators. High columns `C[10..=20]` fit in the eleven
//! registers `ymm0..ymm10` with zero spills and fold in place onto limbs
//! `0..=10` by the exact Mersenne identity:
//!
//! ```text
//! out[m]  = (C[10 + m] >> 1) + ((C[11 + m] & 1) << 51)   for m = 0..=9
//! out[10] = (C[10] & 1) + (C[20] >> 1)
//! ```
//!
//! # Point formulas
//!
//! A homogeneous projective point `(X : Y : Z)` (`x = X/Z`, `y = Y/Z`) occupies
//! lanes `0..3` of one [`Lanes11`]. Doubling (`dbl-2007-bl`, `a = -3`) runs in
//! three `mul4` rounds, and full projective addition (`add-1998-cmo-2`) runs in
//! four `mul4` rounds, eliminating field inversions when building the 16-entry
//! five-bit signed window while keeping the entire IFMA code path under 4 KiB
//! in L1I (one `mul4_asm` kernel plus out-of-line `double4` and `add4`).
//!
//! # Constant time & register hygiene
//!
//! Every kernel uses only `ymm0..ymm15` (declared via `out("xmm0")..out("xmm15")`
//! so zero AVX-512-only registers are clobbered undeclared on Rust 1.87) and
//! zero opmask registers. Every scalar digit drives only constant-time masks
//! (`ScanMasks` + AVX2 `vpand`/`vpaddq` scan, conditional `Y` negation, and
//! tracked `acc_inf`). All secret stack buffers are zeroised, Intel's MCDT
//! mitigation (`ic_core::mcdt::Guard`) guards `vpmadd52*`, and
//! `ic_core::vregs::Wipe` clears vector registers before returning.

use core::arch::asm;
use core::arch::x86_64::*;

use super::{adx, digits5, fp_to_words, words_to_fp, WIDTH};
use crate::nist::arith::{barrier2, Field, ScanMasks, Secret};
use crate::nist::point::Point;
use crate::p521::P521;
use ic_core::Zeroize;

/// `2^52 - 1`.
const M52: u64 = (1u64 << 52) - 1;

/// Four P-521 field elements in 11 limbs at radix `2^52`, aligned to 32 bytes.
/// `pub` only so that `ct_probes` can name it.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct Lanes11([[u64; 4]; 11]);

impl Lanes11 {
    const ZERO: Self = Self([[0; 4]; 11]);
}

/// Constants for [`mul4_asm`] and [`sqr4_asm`], 32-byte aligned.
#[repr(C, align(32))]
struct FieldConsts {
    m52: [u64; 4], // offset 0
    one: [u64; 4], // offset 32
}

const _: () = {
    assert!(core::mem::offset_of!(FieldConsts, m52) == 0);
    assert!(core::mem::offset_of!(FieldConsts, one) == 32);
};

const FIELD_CONSTS: FieldConsts = FieldConsts {
    m52: [M52; 4],
    one: [1; 4],
};

/// Working scratch buffers passed into `double4` / `add4` so a single wipe at
/// the end of `mul_scalar` clears every secret intermediate even in `no_std`
/// debug builds.
#[repr(C, align(32))]
struct Scratch {
    a: Lanes11,
    b: Lanes11,
    s1: Lanes11,
    m2: Lanes11,
    m3: Lanes11,
    t1: Lanes11,
}

impl Scratch {
    const ZERO: Self = Self {
        a: Lanes11::ZERO,
        b: Lanes11::ZERO,
        s1: Lanes11::ZERO,
        m2: Lanes11::ZERO,
        m3: Lanes11::ZERO,
        t1: Lanes11::ZERO,
    };

    fn zeroize_all(&mut self) {
        self.a.0.as_flattened_mut().zeroize();
        self.b.0.as_flattened_mut().zeroize();
        self.s1.0.as_flattened_mut().zeroize();
        self.m2.0.as_flattened_mut().zeroize();
        self.m3.0.as_flattened_mut().zeroize();
        self.t1.0.as_flattened_mut().zeroize();
    }
}

/// Convert canonical plain 9-word P-521 element (`< p`) to 11 limbs of 52 bits.
#[inline]
fn words_to_limbs52(w: &[u64; 9]) -> [u64; 11] {
    let mut out = [0u64; 11];
    for (k, slot) in out.iter_mut().take(10).enumerate() {
        let bit = 52 * k;
        let (q, r) = (bit / 64, bit % 64);
        let mut v = w[q] >> r;
        if r > 12 {
            v |= w[q + 1] << (64 - r);
        }
        *slot = v & M52;
    }
    out[10] = (w[8] >> 8) & 1;
    out
}

/// Convert 11 limbs (`l[0..10] < 2^52`, `l[10] <= 2`) back to canonical 9-word
/// plain P-521 element (`< p`). Constant time.
#[inline]
fn limbs52_to_words(l: &[u64; 11]) -> [u64; 9] {
    let mut w = [0u64; 9];
    let mut acc = 0u128;
    let mut bits = 0u32;
    let mut o = 0usize;
    for &limb in l {
        acc += u128::from(limb) << bits;
        bits += 52;
        if bits >= 64 {
            w[o] = acc as u64;
            acc >>= 64;
            bits -= 64;
            o += 1;
        }
    }
    w[8] = acc as u64;
    adx::canonical(&w)
}

/// Pack a Jacobian `Point<P521>` as a homogeneous projective point `(X*Z : Y : Z^3)`
/// into lanes `0..3` of `Lanes11`.
fn load_point(p: &Point<P521>) -> Lanes11 {
    let xj = p.x();
    let yj = p.y();
    let zj = p.z();
    let xp = xj.mul(&zj);
    let zp = zj.square().mul(&zj);
    let lx = words_to_limbs52(&fp_to_words(&xp));
    let ly = words_to_limbs52(&fp_to_words(&yj));
    let lz = words_to_limbs52(&fp_to_words(&zp));
    let mut out = Lanes11::ZERO;
    for k in 0..11 {
        out.0[k] = [lx[k], ly[k], lz[k], 0];
    }
    out
}

/// Unpack a homogeneous projective point `(X : Y : Z)` in lanes `0..3` back to
/// a Jacobian `Point<P521>` (`(X*Z : Y*Z^2 : Z)`).
fn store_point(v: &Lanes11) -> Point<P521> {
    let mut lx = [0u64; 11];
    let mut ly = [0u64; 11];
    let mut lz = [0u64; 11];
    for k in 0..11 {
        lx[k] = v.0[k][0];
        ly[k] = v.0[k][1];
        lz[k] = v.0[k][2];
    }
    let wx = limbs52_to_words(&lx);
    let wy = limbs52_to_words(&ly);
    let wz = limbs52_to_words(&lz);
    lx.zeroize();
    ly.zeroize();
    lz.zeroize();
    let xp = words_to_fp(&wx);
    let yp = words_to_fp(&wy);
    let zp = words_to_fp(&wz);
    let z2 = zp.square();
    Point::from_coordinates(xp.mul(&zp), yp.mul(&z2), zp)
}

/// Shared assembly text for the in-place Mersenne fold of `C[10..=20]` in
/// `ymm0..ymm10`.
macro_rules! fold_high_11 {
    () => {
        concat!(
            "vmovdqa ymm15, ymmword ptr [{cst} + 32]\n",
            "vpand ymm14, ymm0, ymm15\n",
            "vpsrlq ymm0, ymm0, 1\n",
            "vpand ymm12, ymm1, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm0, ymm0, ymm12\n",
            "vpsrlq ymm1, ymm1, 1\n",
            "vpand ymm12, ymm2, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm1, ymm1, ymm12\n",
            "vpsrlq ymm2, ymm2, 1\n",
            "vpand ymm12, ymm3, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm2, ymm2, ymm12\n",
            "vpsrlq ymm3, ymm3, 1\n",
            "vpand ymm12, ymm4, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm3, ymm3, ymm12\n",
            "vpsrlq ymm4, ymm4, 1\n",
            "vpand ymm12, ymm5, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm4, ymm4, ymm12\n",
            "vpsrlq ymm5, ymm5, 1\n",
            "vpand ymm12, ymm6, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm5, ymm5, ymm12\n",
            "vpsrlq ymm6, ymm6, 1\n",
            "vpand ymm12, ymm7, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm6, ymm6, ymm12\n",
            "vpsrlq ymm7, ymm7, 1\n",
            "vpand ymm12, ymm8, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm7, ymm7, ymm12\n",
            "vpsrlq ymm8, ymm8, 1\n",
            "vpand ymm12, ymm9, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm8, ymm8, ymm12\n",
            "vpsrlq ymm9, ymm9, 1\n",
            "vpand ymm12, ymm10, ymm15\n",
            "vpsllq ymm12, ymm12, 51\n",
            "vpaddq ymm9, ymm9, ymm12\n",
            "vpsrlq ymm10, ymm10, 1\n",
            "vpaddq ymm10, ymm10, ymm14\n",
        )
    };
}

/// Shared assembly text for the single-pass `carry_fold` over `ymm0..ymm10`:
/// leaves `ymm0..ymm9 < 2^52` and `ymm10 in {0, 1, 2}`.
macro_rules! carry_fold_11 {
    () => {
        concat!(
            "vmovdqa ymm14, ymmword ptr [{cst} + 0]\n",
            "vmovdqa ymm15, ymmword ptr [{cst} + 32]\n",
            "vpsrlq ymm12, ymm9, 52\n",
            "vpand ymm9, ymm9, ymm14\n",
            "vpaddq ymm10, ymm10, ymm12\n",
            "vpsrlq ymm12, ymm10, 1\n",
            "vpand ymm10, ymm10, ymm15\n",
            "vpaddq ymm0, ymm0, ymm12\n",
            "vpsrlq ymm12, ymm0, 52\n",
            "vpand ymm0, ymm0, ymm14\n",
            "vpaddq ymm1, ymm1, ymm12\n",
            "vpsrlq ymm12, ymm1, 52\n",
            "vpand ymm1, ymm1, ymm14\n",
            "vpaddq ymm2, ymm2, ymm12\n",
            "vpsrlq ymm12, ymm2, 52\n",
            "vpand ymm2, ymm2, ymm14\n",
            "vpaddq ymm3, ymm3, ymm12\n",
            "vpsrlq ymm12, ymm3, 52\n",
            "vpand ymm3, ymm3, ymm14\n",
            "vpaddq ymm4, ymm4, ymm12\n",
            "vpsrlq ymm12, ymm4, 52\n",
            "vpand ymm4, ymm4, ymm14\n",
            "vpaddq ymm5, ymm5, ymm12\n",
            "vpsrlq ymm12, ymm5, 52\n",
            "vpand ymm5, ymm5, ymm14\n",
            "vpaddq ymm6, ymm6, ymm12\n",
            "vpsrlq ymm12, ymm6, 52\n",
            "vpand ymm6, ymm6, ymm14\n",
            "vpaddq ymm7, ymm7, ymm12\n",
            "vpsrlq ymm12, ymm7, 52\n",
            "vpand ymm7, ymm7, ymm14\n",
            "vpaddq ymm8, ymm8, ymm12\n",
            "vpsrlq ymm12, ymm8, 52\n",
            "vpand ymm8, ymm8, ymm14\n",
            "vpaddq ymm9, ymm9, ymm12\n",
            "vpsrlq ymm12, ymm9, 52\n",
            "vpand ymm9, ymm9, ymm14\n",
            "vpaddq ymm10, ymm10, ymm12\n",
        )
    };
}

/// Four-lane `a * b mod (2^521 - 1)` in 11 limbs of 52 bits, zero spills.
///
/// # Safety
///
/// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
/// AVX-512 IFMA (`crate::avx512::ifma()`). `a`, `b`, and `out` must point to
/// valid 32-byte-aligned [`Lanes11`] buffers whose inputs satisfy `l[0..10] <
/// 2^52` and `l[10] <= 2`.
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe extern "sysv64" fn mul4_asm(a: &Lanes11, b: &Lanes11, out: &mut Lanes11) {
    // SAFETY: caller guarantees AVX-512 IFMA support and valid aligned buffers;
    // only ymm0..ymm15 are touched, all declared via out("xmm0")..out("xmm15").
    unsafe {
        asm!(
            // Phase 1: high columns C[10..=20] in ymm0..ymm10.
            "vpxor ymm0, ymm0, ymm0",
            "vpxor ymm1, ymm1, ymm1",
            "vpxor ymm2, ymm2, ymm2",
            "vpxor ymm3, ymm3, ymm3",
            "vpxor ymm4, ymm4, ymm4",
            "vpxor ymm5, ymm5, ymm5",
            "vpxor ymm6, ymm6, ymm6",
            "vpxor ymm7, ymm7, ymm7",
            "vpxor ymm8, ymm8, ymm8",
            "vpxor ymm9, ymm9, ymm9",
            "vpxor ymm10, ymm10, ymm10",
            // j = 0
            "vmovdqa ymm11, ymmword ptr [{b} + 0]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 320]",
            // j = 1
            "vmovdqa ymm11, ymmword ptr [{b} + 32]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 320]",
            // j = 2
            "vmovdqa ymm11, ymmword ptr [{b} + 64]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 320]",
            // j = 3
            "vmovdqa ymm11, ymmword ptr [{b} + 96]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 320]",
            // j = 4
            "vmovdqa ymm11, ymmword ptr [{b} + 128]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 320]",
            // j = 5
            "vmovdqa ymm11, ymmword ptr [{b} + 160]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 320]",
            // j = 6
            "vmovdqa ymm11, ymmword ptr [{b} + 192]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 320]",
            // j = 7
            "vmovdqa ymm11, ymmword ptr [{b} + 224]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 320]",
            // j = 8
            "vmovdqa ymm11, ymmword ptr [{b} + 256]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 320]",
            // j = 9
            "vmovdqa ymm11, ymmword ptr [{b} + 288]",
            "vpmadd52huq ymm0, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 320]",
            "vpmadd52huq ymm10, ymm11, ymmword ptr [{a} + 320]",
            // j = 10
            "vmovdqa ymm11, ymmword ptr [{b} + 320]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52huq ymm10, ymm11, ymmword ptr [{a} + 288]",
            "vpmadd52luq ymm10, ymm11, ymmword ptr [{a} + 320]",
            // Fold C[10..=20] in place onto limbs 0..=10.
            fold_high_11!(),
            // Phase 2: low columns C[0..=9] onto ymm0..ymm9 (ymm10 untouched).
            // j = 9
            "vmovdqa ymm11, ymmword ptr [{b} + 288]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 0]",
            // j = 8
            "vmovdqa ymm11, ymmword ptr [{b} + 256]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 32]",
            // j = 7
            "vmovdqa ymm11, ymmword ptr [{b} + 224]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 64]",
            // j = 6
            "vmovdqa ymm11, ymmword ptr [{b} + 192]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 96]",
            // j = 5
            "vmovdqa ymm11, ymmword ptr [{b} + 160]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 128]",
            // j = 4
            "vmovdqa ymm11, ymmword ptr [{b} + 128]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 160]",
            // j = 3
            "vmovdqa ymm11, ymmword ptr [{b} + 96]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 192]",
            // j = 2
            "vmovdqa ymm11, ymmword ptr [{b} + 64]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 224]",
            // j = 1
            "vmovdqa ymm11, ymmword ptr [{b} + 32]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 256]",
            // j = 0
            "vmovdqa ymm11, ymmword ptr [{b} + 0]",
            "vpmadd52luq ymm0, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52huq ymm1, ymm11, ymmword ptr [{a} + 0]",
            "vpmadd52luq ymm1, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52huq ymm2, ymm11, ymmword ptr [{a} + 32]",
            "vpmadd52luq ymm2, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52huq ymm3, ymm11, ymmword ptr [{a} + 64]",
            "vpmadd52luq ymm3, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52huq ymm4, ymm11, ymmword ptr [{a} + 96]",
            "vpmadd52luq ymm4, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52huq ymm5, ymm11, ymmword ptr [{a} + 128]",
            "vpmadd52luq ymm5, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52huq ymm6, ymm11, ymmword ptr [{a} + 160]",
            "vpmadd52luq ymm6, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52huq ymm7, ymm11, ymmword ptr [{a} + 192]",
            "vpmadd52luq ymm7, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52huq ymm8, ymm11, ymmword ptr [{a} + 224]",
            "vpmadd52luq ymm8, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52huq ymm9, ymm11, ymmword ptr [{a} + 256]",
            "vpmadd52luq ymm9, ymm11, ymmword ptr [{a} + 288]",
            carry_fold_11!(),
            "vmovdqa ymmword ptr [{o} + 0], ymm0",
            "vmovdqa ymmword ptr [{o} + 32], ymm1",
            "vmovdqa ymmword ptr [{o} + 64], ymm2",
            "vmovdqa ymmword ptr [{o} + 96], ymm3",
            "vmovdqa ymmword ptr [{o} + 128], ymm4",
            "vmovdqa ymmword ptr [{o} + 160], ymm5",
            "vmovdqa ymmword ptr [{o} + 192], ymm6",
            "vmovdqa ymmword ptr [{o} + 224], ymm7",
            "vmovdqa ymmword ptr [{o} + 256], ymm8",
            "vmovdqa ymmword ptr [{o} + 288], ymm9",
            "vmovdqa ymmword ptr [{o} + 320], ymm10",
            a = in(reg) a.0.as_ptr(),
            b = in(reg) b.0.as_ptr(),
            o = in(reg) out.0.as_mut_ptr(),
            cst = in(reg) &FIELD_CONSTS,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack, preserves_flags),
        );
    }
}

/// Load limb `k` of `Lanes11` as a 256-bit vector.
///
/// # Safety
///
/// The CPU must support AVX2, and `k < 11`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn ld(x: &Lanes11, k: usize) -> __m256i {
    // SAFETY: `Lanes11` is `align(32)` over 11 rows of 4 `u64`s.
    unsafe { _mm256_load_si256(x.0[k].as_ptr().cast()) }
}

/// Store a 256-bit vector into limb `k` of `Lanes11`.
///
/// # Safety
///
/// The CPU must support AVX2, and `k < 11`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn st(out: &mut Lanes11, k: usize, v: __m256i) {
    // SAFETY: `Lanes11` is `align(32)` over 11 rows of 4 `u64`s.
    unsafe { _mm256_store_si256(out.0[k].as_mut_ptr().cast(), v) };
}

// The lane shuffles of `double4` and `add4` are written in asm. As intrinsics
// (`_mm256_permute4x64_epi64`, `_mm256_blend_epi32`), LLVM's shuffle combiner
// rewrote them into floating-point-domain forms (`vblendps`, `vunpcklpd`,
// `vunpckhpd`, `vmovlhps`, `vpermilps`), and four of those are not on Intel's
// DOIT list of data-operand-independent-timing instructions, so the
// constant-time claim for these secret-carrying shuffles would rest on
// instructions Intel does not document as such. `vpermq` and `vpblendd` are on
// the list. Each macro must be expanded inside an `unsafe` block, on a CPU
// with AVX2.

/// `_mm256_permute4x64_epi64(a, imm)`, emitted as exactly `vpermq`.
macro_rules! vpermq {
    ($a:expr, $imm:literal) => {{
        let a: __m256i = $a;
        let r: __m256i;
        asm!("vpermq {r}, {a}, {i}", r = lateout(ymm_reg) r, a = in(ymm_reg) a,
            i = const $imm, options(pure, nomem, nostack, preserves_flags));
        r
    }};
}

/// `_mm256_blend_epi32(a, b, imm)`, emitted as exactly `vpblendd`: 32-bit
/// element `i` comes from `b` where bit `i` of `imm` is set, else from `a`.
macro_rules! vpblendd {
    ($a:expr, $b:expr, $imm:literal) => {{
        let a: __m256i = $a;
        let b: __m256i = $b;
        let r: __m256i;
        asm!("vpblendd {r}, {a}, {b}, {i}", r = lateout(ymm_reg) r, a = in(ymm_reg) a,
            b = in(ymm_reg) b, i = const $imm, options(pure, nomem, nostack, preserves_flags));
        r
    }};
}

/// `_mm256_setzero_si256()`, emitted as exactly `vpxor`: once the zero vector
/// is an asm operand, LLVM materializes it as `vxorps`.
macro_rules! vzero {
    () => {{
        let r: __m256i;
        asm!("vpxor {r}, {r}, {r}", r = out(ymm_reg) r,
            options(pure, nomem, nostack, preserves_flags));
        r
    }};
}

/// `ld` as exactly `vmovdqa`, for `double4` and `add4`. Next to their asm
/// shuffles LLVM emitted `_mm256_load_si256` as `vmovaps`, which is not on
/// Intel's DOIT list. The other callers keep `ld`: there the intrinsic loads
/// feed integer intrinsics and compile to `vmovdqa` with the address folded,
/// while an asm load needs it in a register, and in `mul_scalar_impl`'s digit
/// loop that pushed the loop counter onto the stack.
///
/// # Safety
///
/// The CPU must support AVX2, and `k < 11`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn ld_dq(x: &Lanes11, k: usize) -> __m256i {
    let r: __m256i;
    // SAFETY: `Lanes11` is `align(32)` over 11 rows of 4 `u64`s, and the
    // caller guaranteed AVX2.
    unsafe {
        asm!("vmovdqa {r}, ymmword ptr [{p}]", r = out(ymm_reg) r,
            p = in(reg) x.0[k].as_ptr(), options(pure, readonly, nostack, preserves_flags));
    }
    r
}

/// `st` as exactly `vmovdqa`, for `double4` and `add4`; see `ld_dq`.
///
/// # Safety
///
/// The CPU must support AVX2, and `k < 11`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn st_dq(out: &mut Lanes11, k: usize, v: __m256i) {
    // SAFETY: `Lanes11` is `align(32)` over 11 rows of 4 `u64`s, and the
    // caller guaranteed AVX2.
    unsafe {
        asm!("vmovdqa ymmword ptr [{p}], {v}", p = in(reg) out.0[k].as_mut_ptr(),
            v = in(ymm_reg) v, options(nostack, preserves_flags));
    }
}

/// Pack 4 single-limb lanes `(l0[0], l1[1], l2[2], l3[3])` using 3 `vpblendd`s.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn pack4(l0: __m256i, l1: __m256i, l2: __m256i, l3: __m256i) -> __m256i {
    // SAFETY: caller guaranteed AVX2.
    unsafe {
        let lo = vpblendd!(l0, l1, 0x0c);
        let hi = vpblendd!(l2, l3, 0xc0);
        vpblendd!(lo, hi, 0xf0)
    }
}

/// `k * p` at limb index `limb`: `k * M52` for `limb < 10`, `k` for `limb == 10`.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn kp_limb(k: i64, limb: usize) -> __m256i {
    let v = if limb < 10 { k * (M52 as i64) } else { k };
    _mm256_set1_epi64x(v)
}

/// Evaluate uncarried limbs `0..11` via `eval(k)`, run the exact single-pass
/// Mersenne carry-fold, and pass each normalized limb `(k, v)` (`l[0..10] <
/// 2^52`, `l[10] in {0, 1, 2}`) to `emit(k, v)`. Keeps only ~5 `ymm` registers
/// live and allows callers to fuse subsequent lane packing into the same pass.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn carry_fold_each(
    mut eval: impl FnMut(usize) -> __m256i,
    mut emit: impl FnMut(usize, __m256i),
) {
    let m52 = _mm256_set1_epi64x(M52 as i64);
    let one = _mm256_set1_epi64x(1);

    let raw9 = eval(9);
    let raw10 = eval(10);
    let v9_base = _mm256_and_si256(raw9, m52);
    let v10_mid = _mm256_add_epi64(raw10, _mm256_srli_epi64(raw9, 52));
    let mut carry = _mm256_srli_epi64(v10_mid, 1);
    let v10_base = _mm256_and_si256(v10_mid, one);

    for k in 0..9 {
        let s = _mm256_add_epi64(eval(k), carry);
        carry = _mm256_srli_epi64(s, 52);
        emit(k, _mm256_and_si256(s, m52));
    }
    let s9 = _mm256_add_epi64(v9_base, carry);
    let c9 = _mm256_srli_epi64(s9, 52);
    emit(9, _mm256_and_si256(s9, m52));
    emit(10, _mm256_add_epi64(v10_base, c9));
}

/// Evaluate uncarried limbs `0..11` via `eval(k)`, carry-fold, and store into
/// `dst`.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn store_carry_fold(dst: &mut Lanes11, eval: impl FnMut(usize) -> __m256i) {
    // SAFETY: caller guaranteed AVX2; `dst` is `align(32)`.
    unsafe {
        carry_fold_each(eval, |k, v| st_dq(dst, k, v));
    }
}

/// `2 * p` in homogeneous projective coordinates (`dbl-2007-bl`, `a = -3`) in
/// three `mul4_asm` rounds (with `u = w / 3 = (X - Z)(X + Z)` avoiding a
/// carry-fold before Round 2):
/// - Round 1: `(X - Z, Y, X, 0) * (X + Z, Z, Y, 0) -> (u, s, XY, 0)`
/// - Round 2: `(u, XY, Y, s) * (u, s, s, s) -> (u^2, B, Ys, s^2)`
/// - Round 3: `(9u^2 - 8B, 36B - 27u^2, Ys, s^2) * (2s, u, Ys, 8s) -> (X3, w(4B-h), (Ys)^2, Z3)`
/// - Output: `(X3, w(4B-h) - 8(Ys)^2, Z3, 0)`.
///
/// # Safety
///
/// The CPU and OS must support AVX-512 IFMA (`crate::avx512::ifma()`).
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe extern "sysv64" fn double4(p: &Lanes11, out: &mut Lanes11, sc: &mut Scratch) {
    // SAFETY: caller guaranteed AVX2 and AVX-512 IFMA.
    unsafe {
        let zero = vzero!();

        // Round 1: sc.a = (X - Z, Y, X, 0), sc.b = (X + Z, Z, Y, 0)
        //       -> sc.s1 = (u = w/3, s = Y*Z, X*Y, 0).
        carry_fold_each(
            |k| {
                let pv = ld_dq(p, k);
                let x = vpermq!(pv, 0x00);
                let z = vpermq!(pv, 0xaa);
                let sub = _mm256_sub_epi64(_mm256_add_epi64(x, kp_limb(4, k)), z);
                let add = _mm256_add_epi64(x, z);
                vpblendd!(sub, add, 0x0c)
            },
            |k, xz| {
                let pv = ld_dq(p, k);
                let x = vpermq!(pv, 0x00);
                let y = vpermq!(pv, 0x55);
                let z = vpermq!(pv, 0xaa);
                // `pv` already holds Y in lane 1 and 0 in lane 3.
                st_dq(&mut sc.a, k, vpblendd!(vpblendd!(pv, xz, 0x03), x, 0x30));
                st_dq(&mut sc.b, k, pack4(vpermq!(xz, 0x55), z, y, zero));
            },
        );
        mul4_asm(&sc.a, &sc.b, &mut sc.s1);

        // Round 2 (no carry-fold needed): sc.a = (u, XY, Y, s), sc.b = (u, s, s, s)
        //       -> sc.m2 = (u^2, B = X*Y*s, Y*s, s^2).
        for k in 0..11 {
            let s1 = ld_dq(&sc.s1, k);
            let s = vpermq!(s1, 0x55);
            let xy = vpermq!(s1, 0xaa);
            let y = vpermq!(ld_dq(p, k), 0x55);
            st_dq(&mut sc.a, k, pack4(s1, xy, y, s));
            st_dq(&mut sc.b, k, vpblendd!(s, s1, 0x03));
        }
        mul4_asm(&sc.a, &sc.b, &mut sc.m2);

        // Round 3: h = 9*u^2 - 8*B, 3*(4*B - h) = 36*B - 27*u^2;
        //   sc.a = (h, 36*B - 27*u^2, Y*s, s^2), sc.b = (2*s, u, Y*s, 8*s)
        //   -> sc.m3 = (X3 = 2*h*s, w*(4*B - h), (Y*s)^2, Z3 = 8*s^3).
        carry_fold_each(
            |k| {
                let m2 = ld_dq(&sc.m2, k);
                let u2 = vpermq!(m2, 0x00);
                let b = vpermq!(m2, 0x55);
                let u2_3 = _mm256_add_epi64(u2, _mm256_slli_epi64(u2, 1));
                let u2_9 = _mm256_add_epi64(u2, _mm256_slli_epi64(u2, 3));
                let u2_27 = _mm256_add_epi64(u2_3, _mm256_slli_epi64(u2_3, 3));
                let b8 = _mm256_slli_epi64(b, 3);
                let b36 = _mm256_add_epi64(_mm256_slli_epi64(b, 5), _mm256_slli_epi64(b, 2));
                let h = _mm256_sub_epi64(_mm256_add_epi64(u2_9, kp_limb(16, k)), b8);
                let bm3 = _mm256_sub_epi64(_mm256_add_epi64(b36, kp_limb(64, k)), u2_27);
                let s = vpermq!(ld_dq(&sc.s1, k), 0x55);
                let s2 = _mm256_slli_epi64(s, 1);
                let s8 = _mm256_slli_epi64(s, 3);
                pack4(h, bm3, s2, s8)
            },
            |k, v| {
                let m2 = ld_dq(&sc.m2, k);
                let u = vpermq!(ld_dq(&sc.s1, k), 0x00);
                st_dq(&mut sc.a, k, vpblendd!(v, m2, 0xf0));
                st_dq(&mut sc.b, k, pack4(vpermq!(v, 0xaa), u, m2, v));
            },
        );
        mul4_asm(&sc.a, &sc.b, &mut sc.m3);

        // Output: (X3, w*(4*B - h) - 8*(Y*s)^2, Z3, 0).
        store_carry_fold(out, |k| {
            let m3 = ld_dq(&sc.m3, k);
            let ys2_8 = _mm256_slli_epi64(vpermq!(m3, 0xaa), 3);
            let y3 = _mm256_sub_epi64(_mm256_add_epi64(m3, kp_limb(16, k)), ys2_8);
            let z3 = vpermq!(m3, 0xff);
            pack4(m3, y3, z3, zero)
        });
    }
}

/// `p1 + p2` in homogeneous projective coordinates (`add-1998-cmo-2`) in four
/// `mul4_asm` rounds. Incomplete: exact for distinct finite points and
/// `P + (-P)`, wrong for `P + P` or identity inputs (handled by caller masks).
///
/// # Safety
///
/// The CPU and OS must support AVX-512 IFMA (`crate::avx512::ifma()`).
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe extern "sysv64" fn add4(p1: &Lanes11, p2: &Lanes11, out: &mut Lanes11, sc: &mut Scratch) {
    // SAFETY: caller guaranteed AVX2 and AVX-512 IFMA.
    unsafe {
        let zero = vzero!();

        // Round 1: sc.a = (Y2, Y1, X2, X1), sc.b = (Z1, Z2, Z1, Z2)
        //       -> sc.s1 = (Y2*Z1, Y1*Z2, X2*Z1, X1*Z2).
        for k in 0..11 {
            let v1 = ld_dq(p1, k);
            let v2 = ld_dq(p2, k);
            st_dq(
                &mut sc.a,
                k,
                pack4(vpermq!(v2, 0x55), v1, vpermq!(v2, 0x00), vpermq!(v1, 0x00)),
            );
            let z2 = vpermq!(v2, 0xaa);
            st_dq(&mut sc.b, k, pack4(vpermq!(v1, 0xaa), z2, v1, z2));
        }
        mul4_asm(&sc.a, &sc.b, &mut sc.s1);

        // Round 2: u = Y2*Z1 - Y1*Z2, v = X2*Z1 - X1*Z2;
        //   sc.a = (u, v, Z1, 0), sc.b = (u, v, Z2, 0), sc.t1 = (u, v, ..)
        //   -> sc.m2 = (u^2, v^2, w = Z1*Z2, 0).
        carry_fold_each(
            |k| {
                let s1 = ld_dq(&sc.s1, k);
                let p4 = kp_limb(4, k);
                let u =
                    _mm256_sub_epi64(_mm256_add_epi64(vpermq!(s1, 0x00), p4), vpermq!(s1, 0x55));
                let v =
                    _mm256_sub_epi64(_mm256_add_epi64(vpermq!(s1, 0xaa), p4), vpermq!(s1, 0xff));
                vpblendd!(u, v, 0x0c)
            },
            |k, uv| {
                st_dq(&mut sc.t1, k, uv);
                st_dq(&mut sc.a, k, vpblendd!(uv, ld_dq(p1, k), 0xf0));
                st_dq(&mut sc.b, k, vpblendd!(uv, ld_dq(p2, k), 0xf0));
            },
        );
        mul4_asm(&sc.a, &sc.b, &mut sc.m2);

        // Round 3: sc.a = (v^2, v^2, u^2, 0), sc.b = (v, X1*Z2, w, 0)
        //       -> sc.m3 = (v^3, R = v^2*X1*Z2, u^2*w, 0).
        for k in 0..11 {
            let m2 = ld_dq(&sc.m2, k);
            let vv = vpermq!(m2, 0x55);
            let uu = vpermq!(m2, 0x00);
            st_dq(&mut sc.a, k, vpblendd!(vpblendd!(vv, uu, 0x30), zero, 0xc0));
            st_dq(
                &mut sc.b,
                k,
                pack4(
                    vpermq!(ld_dq(&sc.t1, k), 0x55),
                    vpermq!(ld_dq(&sc.s1, k), 0xff),
                    m2,
                    zero,
                ),
            );
        }
        mul4_asm(&sc.a, &sc.b, &mut sc.m3);

        // Round 4: A = u^2*w - v^3 - 2*R, R - A = 3*R + v^3 - u^2*w;
        //   sc.a = (v, u, v^3, v^3), sc.b = (A, R - A, Y1*Z2, w)
        //   -> sc.s1 = (X3 = v*A, u*(R - A), v^3*Y1*Z2, Z3 = v^3*w).
        carry_fold_each(
            |k| {
                let m3 = ld_dq(&sc.m3, k);
                let vvv = vpermq!(m3, 0x00);
                let r = vpermq!(m3, 0x55);
                let uuw = vpermq!(m3, 0xaa);
                let r2 = _mm256_slli_epi64(r, 1);
                let r3 = _mm256_add_epi64(r, r2);
                let a = _mm256_sub_epi64(
                    _mm256_sub_epi64(_mm256_add_epi64(uuw, kp_limb(8, k)), vvv),
                    r2,
                );
                let ra = _mm256_sub_epi64(
                    _mm256_add_epi64(_mm256_add_epi64(r3, vvv), kp_limb(4, k)),
                    uuw,
                );
                vpblendd!(a, ra, 0x0c)
            },
            |k, ar| {
                let vu = vpermq!(ld_dq(&sc.t1, k), 0x01);
                let vvv = vpermq!(ld_dq(&sc.m3, k), 0x00);
                let y1z2 = vpermq!(ld_dq(&sc.s1, k), 0x55);
                let w = vpermq!(ld_dq(&sc.m2, k), 0xaa);
                st_dq(&mut sc.a, k, vpblendd!(vu, vvv, 0xf0));
                st_dq(&mut sc.b, k, vpblendd!(ar, vpblendd!(y1z2, w, 0xc0), 0xf0));
            },
        );
        mul4_asm(&sc.a, &sc.b, &mut sc.s1);

        // Output: (X3, u*(R - A) - v^3*Y1*Z2, Z3, 0).
        store_carry_fold(out, |k| {
            let s = ld_dq(&sc.s1, k);
            let y3 = _mm256_sub_epi64(_mm256_add_epi64(s, kp_limb(4, k)), vpermq!(s, 0xaa));
            let z3 = vpermq!(s, 0xff);
            pack4(s, y3, z3, zero)
        });
    }
}

/// Constant-time AVX2 masked scan over 16 `Lanes11` entries using `vpand` and
/// `vpaddq` (one-hot masks, Intel DOIT integer instructions).
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn scan_avx2_11(table: &[Lanes11; 16], masks: &[u64; 16], out: &mut Lanes11) {
    // SAFETY: caller guaranteed AVX2; `Lanes11` is `align(32)`.
    unsafe {
        let mut acc = [_mm256_setzero_si256(); 11];
        for (entry, &m) in table.iter().zip(masks) {
            let mv = _mm256_set1_epi64x(m as i64);
            for (a, row) in acc.iter_mut().zip(entry.0.iter()) {
                let x = _mm256_load_si256(row.as_ptr().cast());
                *a = _mm256_add_epi64(*a, _mm256_and_si256(x, mv));
            }
        }
        for (k, v) in acc.into_iter().enumerate() {
            st(out, k, v);
        }
    }
}

/// Conditionally negate lane 1 (`Y <- 4p - Y`, carried) of `q` when `neg_mask`
/// is all ones. Constant time, limb-by-limb (zero stack spills).
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn cond_negate_y(q: &mut Lanes11, neg_mask: u64) {
    // SAFETY: caller guaranteed AVX2.
    unsafe {
        let m52 = _mm256_set1_epi64x(M52 as i64);
        let one = _mm256_set1_epi64x(1);
        let lane1_mask = _mm256_setr_epi64x(0, neg_mask as i64, 0, 0);

        let q9 = ld(q, 9);
        let q10 = ld(q, 10);
        let r9 = _mm256_sub_epi64(kp_limb(4, 9), q9);
        let r10 = _mm256_sub_epi64(kp_limb(4, 10), q10);
        let v9_base = _mm256_and_si256(r9, m52);
        let v10_mid = _mm256_add_epi64(r10, _mm256_srli_epi64(r9, 52));
        let mut carry = _mm256_srli_epi64(v10_mid, 1);
        let v10_base = _mm256_and_si256(v10_mid, one);

        for k in 0..9 {
            let v = ld(q, k);
            let s = _mm256_add_epi64(_mm256_sub_epi64(kp_limb(4, k), v), carry);
            carry = _mm256_srli_epi64(s, 52);
            let neg = _mm256_and_si256(s, m52);
            let diff = _mm256_xor_si256(v, neg);
            st(
                q,
                k,
                _mm256_xor_si256(v, _mm256_and_si256(diff, lane1_mask)),
            );
        }
        let s9 = _mm256_add_epi64(v9_base, carry);
        let neg9 = _mm256_and_si256(s9, m52);
        let neg10 = _mm256_add_epi64(v10_base, _mm256_srli_epi64(s9, 52));
        st(
            q,
            9,
            _mm256_xor_si256(q9, _mm256_and_si256(_mm256_xor_si256(q9, neg9), lane1_mask)),
        );
        st(
            q,
            10,
            _mm256_xor_si256(
                q10,
                _mm256_and_si256(_mm256_xor_si256(q10, neg10), lane1_mask),
            ),
        );
    }
}

/// Select `q` (`digit * base`) from the 16-entry Jacobian window, applying
/// conditional `Y` negation. Returns `zero_mask` (all ones iff `digit == 0`).
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn select_window(table: &[Lanes11; 16], digit: i8, out: &mut Lanes11) -> u64 {
    let negative = u64::from((digit as u8) >> 7);
    let magnitude = ((digit as i16 ^ (digit as i16 >> 7)) - (digit as i16 >> 7)) as u32;
    {
        let mut masks = ScanMasks::<16>::zeroed();
        masks.set(magnitude, 1);
        // SAFETY: caller guaranteed AVX2.
        unsafe { scan_avx2_11(table, masks.get(), out) };
    }
    let neg_mask = ic_core::ct::value_barrier(negative.wrapping_neg());
    // SAFETY: caller guaranteed AVX2.
    unsafe { cond_negate_y(out, neg_mask) };
    (u64::from(digit as u8).wrapping_sub(1) >> 63).wrapping_neg()
}

/// Fused in-place constant-time accumulator update:
/// `acc = if keep { acc } else if self_inf { q } else { sum }`.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn update_acc(acc: &mut Lanes11, q: &Lanes11, sum: &Lanes11, self_inf: u64, keep: u64) {
    // SAFETY: caller guaranteed AVX2.
    unsafe {
        let m_inf = _mm256_set1_epi64x(self_inf as i64);
        let m_keep = _mm256_set1_epi64x(keep as i64);
        for k in 0..11 {
            let va = ld(acc, k);
            let vq = ld(q, k);
            let vs = ld(sum, k);
            // t = if self_inf { vq } else { vs }
            let t = _mm256_xor_si256(vs, _mm256_and_si256(_mm256_xor_si256(vs, vq), m_inf));
            // next = if keep { va } else { t }
            let next = _mm256_xor_si256(t, _mm256_and_si256(_mm256_xor_si256(t, va), m_keep));
            st(acc, k, next);
        }
    }
}

/// Run `WIDTH` (5) consecutive doublings from `acc` back into `acc`, using
/// `tmp` as ping-pong buffer (zero 352-byte struct copies).
///
/// # Safety
///
/// The CPU and OS must support AVX-512 IFMA (`crate::avx512::ifma()`).
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn double5(acc: &mut Lanes11, tmp: &mut Lanes11, sc: &mut Scratch) {
    // SAFETY: caller guaranteed AVX2 and AVX-512 IFMA.
    unsafe {
        const { assert!(WIDTH == 5) };
        double4(acc, tmp, sc);
        double4(tmp, acc, sc);
        double4(acc, tmp, sc);
        double4(tmp, acc, sc);
        double4(acc, tmp, sc);
        *acc = *tmp;
    }
}

/// Run the full P-521 scalar multiplication inside one `#[inline(never)]`
/// `#[target_feature(enable = "avx2")]` frame so Win64 callee-saved `xmm6..15`
/// are saved/restored once and `vzeroupper` runs once on exit.
///
/// # Safety
///
/// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
/// AVX-512 IFMA (`crate::avx512::ifma()`). `scalar` must encode a canonical
/// P-521 scalar `< n` in big-endian bytes.
#[target_feature(enable = "avx2")]
#[inline(never)]
unsafe fn mul_scalar_impl(p: &Point<P521>, scalar: &[u8; 66], out: &mut Point<P521>) {
    let mut digits = Secret::new([0i8; 106]);
    digits5(scalar, &mut digits);

    let mut sc = Scratch::ZERO;
    let mut base = load_point(p);

    // Build 1..=16 times `base` in Jacobian `Lanes11` (no inversion needed):
    // entry `2k - 1` doubles entry `k - 1`, entry `2k` adds `base` to that.
    let mut w = [Lanes11::ZERO; 16];
    w[0] = base;
    let mut tmp = Lanes11::ZERO;
    // SAFETY: caller guaranteed AVX2 and AVX-512 IFMA.
    unsafe {
        for k in 1..8 {
            double4(&w[k - 1], &mut tmp, &mut sc);
            w[2 * k - 1] = tmp;
            add4(&tmp, &base, &mut w[2 * k], &mut sc);
        }
        double4(&w[7], &mut tmp, &mut sc);
        w[15] = tmp;
    }

    // Track `acc_inf` from the digits: for canonical `0 <= scalar < n`, every
    // partial sum `32 * S_{i+1}` after a nonzero upper digit satisfies
    // `32 <= 32 * S_{i+1} < n - 32` for `i >= 1`, so `acc` is never infinity
    // and never equals `+-digits[i] * P` mid-loop.
    let mut acc = Lanes11::ZERO;
    acc.0[0] = [0, 1, 0, 0]; // projective identity (0 : 1 : 0)
    let mut q = Lanes11::ZERO;
    let mut sum = Lanes11::ZERO;

    // SAFETY: caller guaranteed AVX2 and AVX-512 IFMA.
    let last_zero = unsafe {
        let top_zero = select_window(&w, digits[105], &mut q);
        let top_zero = ic_core::ct::value_barrier(top_zero);
        // When `top_zero` is all ones, keep identity in `acc`; else take `q`.
        update_acc(&mut acc, &q, &q, !0u64, top_zero);
        let mut acc_inf = top_zero;

        for &digit in digits[1..105].iter().rev() {
            double5(&mut acc, &mut tmp, &mut sc);
            let zero = select_window(&w, digit, &mut q);
            add4(&acc, &q, &mut sum, &mut sc);
            let [self_inf, keep] = barrier2([acc_inf, zero]);
            update_acc(&mut acc, &q, &sum, self_inf, keep);
            acc_inf &= zero;
        }

        double5(&mut acc, &mut tmp, &mut sc);
        select_window(&w, digits[0], &mut q)
    };

    // Finish digit 0 with the complete addition on `Point<P521>`, handling
    // `digit == 0` and `p.is_identity()`.
    let acc_pt = store_point(&acc);
    let mut last_pt = store_point(&q);
    let last_zero_choice = ic_core::ct::Choice::from_u8((last_zero & 1) as u8);
    Point::cmov(&mut last_pt, &Point::identity(), last_zero_choice);

    // Wipe all stack buffers before returning.
    for entry in w.iter_mut() {
        entry.0.as_flattened_mut().zeroize();
    }
    base.0.as_flattened_mut().zeroize();
    acc.0.as_flattened_mut().zeroize();
    q.0.as_flattened_mut().zeroize();
    sum.0.as_flattened_mut().zeroize();
    tmp.0.as_flattened_mut().zeroize();
    sc.zeroize_all();

    // Into `out` by `cmov`, not returned or assigned: either way LLVM built
    // the sum on the stack and copied it out with `vmovups`, which is not on
    // Intel's DOIT list, where `cmov` is scalar `xor`/`and` and plain stores.
    let sum = acc_pt.add(&last_pt);
    *out = Point::identity();
    Point::cmov(out, &sum, p.is_identity().not());
}

/// `scalar * p` on four-lane AVX-512 IFMA, or `None` without AVX-512 IFMA.
/// Constant time in `scalar`. `scalar` must be canonical `< n`.
pub(super) fn mul_scalar_bytes(p: &Point<P521>, scalar: &[u8; 66]) -> Option<Point<P521>> {
    if !crate::avx512::ifma() {
        return None;
    }
    // Declared first so `_wipe` drops last on every exit, clearing xmm/ymm/zmm
    // registers; `_mcdt` covers `vpmadd52luq`/`vpmadd52huq` under Intel MCDT.
    let _wipe = ic_core::vregs::Wipe::new();
    let _mcdt = ic_core::mcdt::Guard::enter();
    let mut out = Point::identity();
    // SAFETY: `crate::avx512::ifma()` confirmed AVX2, AVX-512F, -DQ, -VL, IFMA
    // and OS XCR0 state; `scalar` encodes a canonical P-521 scalar `< n`.
    unsafe { mul_scalar_impl(p, scalar, &mut out) };
    Some(out)
}

/// The compiled IFMA P-521 field kernel, window select, and full variable-base
/// scalar multiplication, for `scripts/check-ct.py` through `crate::ct_probes`.
#[cfg(feature = "ct-probes")]
pub mod probes {
    pub use super::Lanes11;
    use crate::nist::point::Point;
    use crate::p521::{Fp, P521};

    /// Four-lane `a * b mod (2^521 - 1)` in 11 limbs of 52 bits (`mul4_asm`).
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`crate::avx512::ifma()`).
    pub unsafe fn mul4(a: &Lanes11, b: &Lanes11, out: &mut Lanes11) {
        // SAFETY: forwards the `# Safety` precondition above.
        unsafe { super::mul4_asm(a, b, out) }
    }

    /// Constant-time 16-entry AVX2 window scan and conditional `Y` negation
    /// (`select_window`).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn select(table: &[Lanes11; 16], digit: i8, out: &mut Lanes11) -> u64 {
        // SAFETY: forwards the `# Safety` precondition above.
        unsafe { super::select_window(table, digit, out) }
    }

    /// Full four-lane AVX-512 IFMA P-521 variable-base scalar multiplication
    /// (`mul_scalar_impl`), Jacobian `Fp` words in and out.
    ///
    /// # Safety
    ///
    /// The CPU and OS must support AVX2, AVX-512F, AVX-512DQ, AVX-512VL and
    /// AVX-512 IFMA (`crate::avx512::ifma()`). `k` must encode a canonical
    /// P-521 scalar `< n` in big-endian bytes.
    pub unsafe fn mul_scalar(p: &[[u64; 9]; 3], k: &[u8; 66]) -> [[u64; 9]; 3] {
        let p = Point::<P521>::from_coordinates(Fp(p[0]), Fp(p[1]), Fp(p[2]));
        let mut r = Point::<P521>::identity();
        // SAFETY: forwards the `# Safety` precondition above.
        unsafe { super::mul_scalar_impl(&p, k, &mut r) };
        [r.x().0, r.y().0, r.z().0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nist::p521_58::{Fe, Jac};
    use crate::nist::point::Curve;
    use crate::p521::Fn;

    fn next(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn rand_fe_words(s: &mut u64) -> [u64; 9] {
        let mut w = [0u64; 9];
        for x in w.iter_mut() {
            *x = next(s);
        }
        w[8] &= 0x1ff;
        adx::canonical(&w)
    }

    #[test]
    fn mul4_agrees_with_fe_on_basis_edges_and_random() {
        if !crate::avx512::ifma() {
            return;
        }
        let mut edges: std::vec::Vec<[u64; 11]> = std::vec![
            [0; 11],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [M52, M52, M52, M52, M52, M52, M52, M52, M52, M52, 0],
            [M52, M52, M52, M52, M52, M52, M52, M52, M52, M52, 1], // p == 0
            [M52, M52, M52, M52, M52, M52, M52, M52, M52, M52, 2], // 3*2^520 - 1
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],                     // 2^521 == 1
            [M52 - 1, M52, M52, M52, M52, M52, M52, M52, M52, M52, 1], // p - 1
        ];
        // Every single-limb basis vector 2^(52*k) and (2^52-1)*2^(52*k): tests
        // all 121 (i, j) pairs individually so any missed or wrong-column term
        // fails immediately.
        for k in 0..11 {
            let mut b1 = [0u64; 11];
            b1[k] = 1;
            edges.push(b1);
            let mut bmax = [0u64; 11];
            bmax[k] = if k < 10 { M52 } else { 2 };
            edges.push(bmax);
        }
        let mut seed = 0x521_1f4a_u64;
        for _ in 0..80 {
            edges.push(words_to_limbs52(&rand_fe_words(&mut seed)));
        }

        let to_fe = |l: &[u64; 11]| Fe::from_words(&limbs52_to_words(l));

        let mut a = Lanes11::ZERO;
        let mut b = Lanes11::ZERO;
        let mut out_mul = Lanes11::ZERO;

        for chunk_a in edges.chunks(4) {
            for k in 0..11 {
                for l in 0..4 {
                    a.0[k][l] = chunk_a[l.min(chunk_a.len() - 1)][k];
                }
            }
            for chunk_b in edges.chunks(4) {
                for k in 0..11 {
                    for l in 0..4 {
                        b.0[k][l] = chunk_b[l.min(chunk_b.len() - 1)][k];
                    }
                }
                // SAFETY: `crate::avx512::ifma()` checked above.
                unsafe { mul4_asm(&a, &b, &mut out_mul) };
                for l in 0..chunk_a.len().min(chunk_b.len()) {
                    let got: [u64; 11] = core::array::from_fn(|k| out_mul.0[k][l]);
                    for &g in got.iter().take(10) {
                        assert!(g <= M52, "mul4 limb out of range: {g:#x}");
                    }
                    assert!(got[10] <= 2, "mul4 top limb out of range: {}", got[10]);
                    assert_eq!(
                        limbs52_to_words(&got),
                        to_fe(&chunk_a[l]).mul(&to_fe(&chunk_b[l])).to_words(),
                        "mul4 mismatch for {:x?} * {:x?}",
                        chunk_a[l],
                        chunk_b[l]
                    );
                }
            }
        }
    }

    /// The asm shuffles against the intrinsics they replace, at every immediate
    /// `double4` and `add4` use. `vzero!` needs its own check: the zero only
    /// fills lane 3, which no result reads, so the point tests pass even when
    /// it is wrong.
    #[test]
    fn asm_shuffles_match_the_intrinsics() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        // SAFETY: AVX2 checked above.
        unsafe { asm_shuffles_match_the_intrinsics_avx2() }
    }

    /// The body of `asm_shuffles_match_the_intrinsics`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    unsafe fn asm_shuffles_match_the_intrinsics_avx2() {
        // Every 32-bit element distinct, so any misplaced element shows.
        let a = _mm256_setr_epi32(1, 2, 3, 4, 5, 6, 7, 8);
        let b = _mm256_setr_epi32(11, 12, 13, 14, 15, 16, 17, 18);
        let eq = |x: __m256i, y: __m256i| {
            let (mut p, mut q) = ([0u64; 4], [0u64; 4]);
            // SAFETY: AVX2 enabled; unaligned stores into 32-byte arrays.
            unsafe {
                _mm256_storeu_si256(p.as_mut_ptr().cast(), x);
                _mm256_storeu_si256(q.as_mut_ptr().cast(), y);
            }
            assert_eq!(p, q);
        };
        // SAFETY: AVX2 enabled.
        unsafe {
            eq(vpermq!(a, 0x00), _mm256_permute4x64_epi64(a, 0x00));
            eq(vpermq!(a, 0x01), _mm256_permute4x64_epi64(a, 0x01));
            eq(vpermq!(a, 0x55), _mm256_permute4x64_epi64(a, 0x55));
            eq(vpermq!(a, 0xaa), _mm256_permute4x64_epi64(a, 0xaa));
            eq(vpermq!(a, 0xff), _mm256_permute4x64_epi64(a, 0xff));
            eq(vpblendd!(a, b, 0x03), _mm256_blend_epi32(a, b, 0x03));
            eq(vpblendd!(a, b, 0x0c), _mm256_blend_epi32(a, b, 0x0c));
            eq(vpblendd!(a, b, 0x30), _mm256_blend_epi32(a, b, 0x30));
            eq(vpblendd!(a, b, 0xc0), _mm256_blend_epi32(a, b, 0xc0));
            eq(vpblendd!(a, b, 0xf0), _mm256_blend_epi32(a, b, 0xf0));
            eq(vzero!(), _mm256_setzero_si256());
            eq(
                pack4(a, b, a, b),
                _mm256_setr_epi32(1, 2, 13, 14, 5, 6, 17, 18),
            );
        }
    }

    #[test]
    fn double4_and_add4_agree_with_portable_formulas() {
        if !crate::avx512::ifma() {
            return;
        }
        let g = Point::<P521>::generator();
        let mut pts = std::vec![g];
        let mut cur = g;
        for _ in 0..8 {
            cur = cur.double().add(&g);
            pts.push(cur);
        }
        let mut sc = Scratch::ZERO;
        for (i, p) in pts.iter().enumerate() {
            let lp = load_point(p);
            let mut d_out = Lanes11::ZERO;
            // SAFETY: `crate::avx512::ifma()` checked above.
            unsafe { double4(&lp, &mut d_out, &mut sc) };
            let got = store_point(&d_out);
            let want = p.double();
            assert!(bool::from(got.ct_eq(&want)), "double4 mismatch at {i}");
            for (j, q) in pts.iter().enumerate() {
                if i == j {
                    continue;
                }
                let lq = load_point(q);
                let mut a_out = Lanes11::ZERO;
                // SAFETY: `crate::avx512::ifma()` checked above.
                unsafe { add4(&lp, &lq, &mut a_out, &mut sc) };
                let got_add = store_point(&a_out);
                let want_add = p.add(q);
                assert!(
                    bool::from(got_add.ct_eq(&want_add)),
                    "add4 mismatch at ({i}, {j})"
                );
            }
            // Opposite points P + (-P) must produce projective identity (Z == 0).
            let neg_p = load_point(&p.neg());
            let mut z_out = Lanes11::ZERO;
            // SAFETY: `crate::avx512::ifma()` checked above.
            unsafe { add4(&lp, &neg_p, &mut z_out, &mut sc) };
            assert!(
                bool::from(store_point(&z_out).is_identity()),
                "add4(P, -P) was not identity at {i}"
            );
        }
    }

    #[test]
    fn mul_scalar_agrees_with_portable_on_edges_and_leaves_no_vector_residue() {
        if !crate::avx512::ifma() {
            return;
        }
        let g = Point::<P521>::generator();
        let mut scalars = std::vec![
            Fn::ZERO,
            Fn::ONE,
            Fn::ONE.add(&Fn::ONE),
            Fn::ZERO.sub(&Fn::ONE),
            Fn::ZERO.sub(&Fn::ONE).sub(&Fn::ONE),
        ];
        // Small multiples 3..=40 and n - 3..=n - 40 exercise window boundaries
        // and carry ripples across digits[0..105].
        let mut cur = Fn::ONE;
        for _ in 0..40 {
            cur = cur.add(&Fn::ONE);
            scalars.push(cur);
            scalars.push(Fn::ZERO.sub(&cur));
        }
        // Powers of 2 and 32^m +/- 1.
        for shift in [5usize, 10, 50, 256, 515, 519, 520] {
            let mut p = Fn::ONE;
            for _ in 0..shift {
                p = p.add(&p);
            }
            scalars.push(p);
            scalars.push(p.sub(&Fn::ONE));
            scalars.push(p.add(&Fn::ONE));
        }
        let mut s = 0x5210_beef_u64;
        for _ in 0..16 {
            let mut b = [0u8; 66];
            for x in b.iter_mut() {
                *x = next(&mut s) as u8;
            }
            scalars.push(P521::scalar_reduce_slice(&b));
        }
        let bases = [g, g.double(), g.double().add(&g)];
        for base in &bases {
            for k in &scalars {
                let kb = k.to_bytes();
                let got = mul_scalar_bytes(base, &kb).unwrap();
                let want = super::super::mul_scalar_bytes_portable(base, &kb);
                assert!(
                    bool::from(got.ct_eq(&want)),
                    "P-521 IFMA mul_scalar disagreed for k={k:?}"
                );
            }
        }
        // Identity base point must return identity.
        assert!(bool::from(
            mul_scalar_bytes(&Point::<P521>::identity(), &scalars[10].to_bytes())
                .unwrap()
                .is_identity()
        ));

        // Vector register residue and MCDT guard check.
        #[cfg(feature = "std")]
        {
            struct Io {
                g: Point<P521>,
                k: [u8; 66],
                out: Point<P521>,
            }
            extern "sysv64" fn run(ctx: *mut ()) {
                // SAFETY: `ctx` points to live `Io` below.
                let io = unsafe { &mut *ctx.cast::<Io>() };
                io.out = mul_scalar_bytes(&io.g, &io.k).unwrap();
            }
            let mut b = [0x5au8; 66];
            b[0] = 0x01;
            let k = P521::scalar_reduce_slice(&b).to_bytes();
            let mut io = Io { g, k, out: g };
            if let Some(regs) = ic_core::vregs::residue_after(run, (&mut io as *mut Io).cast()) {
                // SAFETY: reads the bytes of a live `Point<P521>`, a plain value.
                let out_bytes = unsafe {
                    core::slice::from_raw_parts(
                        (&io.out as *const Point<P521>).cast::<u8>(),
                        core::mem::size_of::<Point<P521>>(),
                    )
                };
                let stray = ic_core::vregs::stray_words(&regs, &[out_bytes]);
                assert!(stray.is_empty(), "left in vector registers: {stray:x?}");
            }
            if cfg!(debug_assertions) {
                let before = ic_core::mcdt::taken();
                let _ = mul_scalar_bytes(&g, &scalars[5].to_bytes()).unwrap();
                assert!(ic_core::mcdt::taken() > before);
            }
        }
    }

    #[test]
    #[ignore = "diagnostic"]
    fn p521_ifma_costs() {
        use std::time::Instant;
        if !crate::avx512::ifma() {
            return;
        }
        let g = Point::<P521>::generator();
        let mut b = [0x5au8; 66];
        b[0] = 0x01;
        let k = P521::scalar_reduce_slice(&b).to_bytes();
        let lp = load_point(&g);
        let lq = load_point(&g.double());
        let mut out = Lanes11::ZERO;
        let mut sc = Scratch::ZERO;

        let time = |label: &str, n: u32, scale: f64, unit: &str, f: &mut dyn FnMut()| {
            let mut best = f64::INFINITY;
            for _ in 0..7 {
                let t = Instant::now();
                for _ in 0..n {
                    f();
                }
                best = best.min(t.elapsed().as_secs_f64() / n as f64 * scale);
            }
            std::println!("{label:<30} {best:>8.2} {unit}");
        };
        time("p521 ifma mul4", 50_000, 1e9, "ns", &mut || {
            // SAFETY: `crate::avx512::ifma()` checked above.
            unsafe {
                mul4_asm(
                    core::hint::black_box(&lp),
                    core::hint::black_box(&lq),
                    &mut out,
                )
            };
            core::hint::black_box(&out);
        });
        time("p521 ifma double4", 20_000, 1e9, "ns", &mut || {
            // SAFETY: `crate::avx512::ifma()` checked above.
            unsafe { double4(core::hint::black_box(&lp), &mut out, &mut sc) };
            core::hint::black_box(&out);
        });
        time("p521 ifma add4", 20_000, 1e9, "ns", &mut || {
            // SAFETY: `crate::avx512::ifma()` checked above.
            unsafe {
                add4(
                    core::hint::black_box(&lp),
                    core::hint::black_box(&lq),
                    &mut out,
                    &mut sc,
                )
            };
            core::hint::black_box(&out);
        });
        time("p521 ifma mul_scalar", 200, 1e6, "us", &mut || {
            core::hint::black_box(mul_scalar_bytes(
                core::hint::black_box(&g),
                core::hint::black_box(&k),
            ));
        });
        let mut w_tab = [lp; 16];
        time("p521 ifma select_window", 20_000, 1e9, "ns", &mut || {
            // SAFETY: `crate::avx512::ifma()` checked above.
            let z = unsafe {
                select_window(
                    core::hint::black_box(&w_tab),
                    core::hint::black_box(-7i8),
                    &mut out,
                )
            };
            core::hint::black_box((z, &out));
        });
        let mut j = Jac::from_point(&g);
        time("p521 portable double", 20_000, 1e9, "ns", &mut || {
            j.double_assign();
            core::hint::black_box(&j);
        });
        w_tab[0] = out;
        core::hint::black_box(&w_tab);
    }
}
