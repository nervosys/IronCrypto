//! SHA-512 over two blocks at once: both message schedules in `ymm`
//! registers, `W + K` stored, and both blocks' rounds scalar with BMI2.
//!
//! # What it changes from the one-block kernel
//!
//! [`super::avx2_512`] builds one block's schedule four words to a register
//! and interleaves it with that block's rounds. Its `sigma1` runs two lanes
//! wide, because `W[t]` reads `W[t-2]`, and its rounds add `K[t]` and `W[t]`
//! as two separate operands.
//!
//! Here each register holds two consecutive words of each of two blocks: the
//! low 128-bit lane the first block's `W[t], W[t+1]`, the high lane the
//! second's. Two words at a time is as many as `W[t-2]` allows, so `sigma1`
//! runs at the register's full width, and every vector instruction serves both
//! blocks. `K[t], K[t+1]` is added in the vector unit before the store, so the
//! rounds of both blocks read one ready-made `W + K` per round. The first
//! block's rounds are interleaved with the schedule of both, as the one-block
//! kernel interleaves its own; the second block's rounds then run with no
//! vector work at all. This is the arrangement of OpenSSL's AVX2 SHA-512,
//! which verified-garbage uses.
//!
//! # The ring of eight
//!
//! Sixteen words of one block are eight pairs, so eight registers hold the
//! window `W[t-16..t]` of both blocks. With `X[k]` the pair `(W[2k],
//! W[2k+1])`, the next pair is
//!
//! ```text
//! X[k] = X[k-8] + sigma0(X[k-8].hi : X[k-7].lo)
//!               + (X[k-4].hi : X[k-3].lo) + sigma1(X[k-1])
//! ```
//!
//! where `a.hi : b.lo` is `vpalignr` by eight bytes, which works within each
//! 128-bit lane and so within each block.
//!
//! # What is stored, and wiped
//!
//! `W + K` for both blocks, 1280 bytes, in a stack array that is overwritten
//! by every pair and wiped with volatile stores once at the end of the call,
//! not once per pair: the next pair overwrites every slot before reading it,
//! and what it was derived from is in the caller's buffer. It is message data,
//! secret when the message is a key, as in HMAC's padded keys.
//!
//! # What the rounds needed
//!
//! The first version read `W + K` at `(t / 2) * 4 + t % 2` with the rounds
//! five to an iteration, so the offset's parity changed from one iteration to
//! the next and the compiler computed it, and spilled for it, in every round:
//! measured, it was no faster than the one-block kernel. Ten rounds to an
//! iteration, five whole slots, make every offset a constant from one base;
//! the second block's loop takes sixteen, eight slots, which also brings the
//! working variables back to their own registers. (Its eighty rounds written
//! out with no loop measured slower, about 0.88 of the one-block kernel's
//! time against 0.80.)
//! `Maj(a, b, c)` is then written as `((a ^ b) & (b ^ c)) ^ b`, with `b ^ c`
//! carried from the round before, where it was that round's `a ^ b`: two
//! instructions fewer a round, which the compiler cannot find because it
//! spans rounds.
//!
//! An AVX-512VL schedule (`vprorq` for the rotations, `vpternlogq` for each
//! sigma's three-way XOR, in `asm!`) was measured against this one, in one
//! process, alternating, and came out about 3% faster with overlapping
//! spreads. That is parity, and it is not here: the schedule is a small part
//! of a pair's instructions, and the rotations it saves are fewer still.
//!
//! # Trusting it
//!
//! It is not an independent implementation. The tests hold it to the
//! portable compression over runs of blocks from varied starting states, and
//! every digest length to 2048 bytes and random lengths to 64 KiB, one-shot
//! and in random pieces, against the portable path. A test reads the `W + K`
//! area back after the wipe.

use core::arch::x86_64::*;

use super::K512;

/// The `W + K` area: forty registers, slot `k` holding `W[2k] + K[2k],
/// W[2k+1] + K[2k+1]` of the first block and then of the second. Each pair
/// writes every slot before it reads it.
type Wk = [__m256i; 40];

/// Rotate each 64-bit lane right by `R`, where `L` is `64 - R`.
///
/// `the_rotations_use_complementary_shifts` checks each pair used here.
///
/// # Safety
///
/// The CPU must have AVX2. Register arithmetic only.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn ror<const R: i32, const L: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_srli_epi64::<R>(x), _mm256_slli_epi64::<L>(x))
}

/// `sigma0(x) = ror(x,1) ^ ror(x,8) ^ (x >> 7)`, four lanes.
///
/// # Safety
///
/// The CPU must have AVX2. Register arithmetic only.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn sigma0(x: __m256i) -> __m256i {
    _mm256_xor_si256(
        _mm256_xor_si256(ror::<1, 63>(x), ror::<8, 56>(x)),
        _mm256_srli_epi64::<7>(x),
    )
}

/// `sigma1(x) = ror(x,19) ^ ror(x,61) ^ (x >> 6)`, four lanes.
///
/// # Safety
///
/// The CPU must have AVX2. Register arithmetic only.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn sigma1(x: __m256i) -> __m256i {
    _mm256_xor_si256(
        _mm256_xor_si256(ror::<19, 45>(x), ror::<61, 3>(x)),
        _mm256_srli_epi64::<6>(x),
    )
}

/// The next pair of both schedules from the ring: `x0 = X[k-8]`, `x1 =
/// X[k-7]`, `x4 = X[k-4]`, `x5 = X[k-3]`, `x7 = X[k-1]`.
///
/// # Safety
///
/// The CPU must have AVX2. Register arithmetic only.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn next_pair(x0: __m256i, x1: __m256i, x4: __m256i, x5: __m256i, x7: __m256i) -> __m256i {
    let w15 = _mm256_alignr_epi8::<8>(x1, x0);
    let w7 = _mm256_alignr_epi8::<8>(x5, x4);
    _mm256_add_epi64(
        _mm256_add_epi64(x0, sigma0(w15)),
        _mm256_add_epi64(w7, sigma1(x7)),
    )
}

/// `K[2k], K[2k+1]` in both lanes.
///
/// # Safety
///
/// The CPU must have AVX2, and `k < 40`: the load reads `K512[2k..2k+2]`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn k_pair(k: usize) -> __m256i {
    _mm256_broadcastsi128_si256(_mm_loadu_si128(K512.as_ptr().add(2 * k) as *const __m128i))
}

/// Store `x + K` into slot `k` of `wk`.
///
/// # Safety
///
/// The CPU must have AVX2, and `k < 40`.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn put(wk: *mut __m256i, k: usize, x: __m256i) {
    _mm256_storeu_si256(wk.add(k), _mm256_add_epi64(x, k_pair(k)));
}

/// Core two-block compression given eight already byte-swapped `__m256i`
/// registers (`x0..x7`), where lane 0..127 is block 0's pair `[W_{2k}, W_{2k+1}]`
/// and lane 128..255 is block 1's pair. Shared by [`two_blocks!`] and
/// [`two_blocks_regs!`].
macro_rules! two_blocks_body {
    ($h:ident, $wk:ident, $x0:ident, $x1:ident, $x2:ident, $x3:ident, $x4:ident, $x5:ident, $x6:ident, $x7:ident) => {{
        let wk: *mut __m256i = $wk;
        let wk64 = wk as *const u64;
        put(wk, 0, $x0);
        put(wk, 1, $x1);
        put(wk, 2, $x2);
        put(wk, 3, $x3);
        put(wk, 4, $x4);
        put(wk, 5, $x5);
        put(wk, 6, $x6);
        put(wk, 7, $x7);

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *$h;
        let mut bc = b ^ c;

        // Round `$r` from `base` of the block whose words sit `$lane` words
        // into each slot: 0 for the first block, 2 for the second. `base` is
        // the slot the iteration starts at, so the offset is a constant: an
        // iteration is a whole number of slots, ten rounds for the first
        // block and sixteen for the second.
        macro_rules! round {
            ($base:ident, $r:literal, $lane:literal) => {{
                let wkt = *$base.add(($r >> 1) * 4 + ($r & 1) + $lane);
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(wkt);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
                // Maj(a, b, c) = ((a ^ b) & (b ^ c)) ^ b, where `b ^ c` is the
                // last round's `a ^ b`: the variables shift down one place a
                // round, so it is carried rather than recomputed.
                let ab = a ^ b;
                let maj = (ab & bc) ^ b;
                bc = ab;
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }};
        }
        // Two steps of both schedules: slots `$k` and `$k + 1`.
        macro_rules! steps {
            ($k:expr) => {{
                let n0 = next_pair($x0, $x1, $x4, $x5, $x7);
                put(wk, $k, n0);
                let n1 = next_pair($x1, $x2, $x5, $x6, n0);
                put(wk, $k + 1, n1);
                $x0 = $x2;
                $x1 = $x3;
                $x2 = $x4;
                $x3 = $x5;
                $x4 = $x6;
                $x5 = $x7;
                $x6 = n0;
                $x7 = n1;
            }};
        }

        // The first block's eighty rounds, ten at a time, each five after two
        // steps of both schedules. Iteration `i` stores slots `8 + 4i ..
        // 12 + 4i`, words `16 + 8i .. 24 + 8i`; round `t` reads word `t`,
        // stored in iteration `(t - 16) / 8`, which is no later than
        // iteration `t / 10` for every `t` below eighty, and within the
        // iteration the steps come before the rounds that read them: the
        // first five rounds read words below `10i + 5`, all stored by the end
        // of the previous iteration's steps or this one's first two.
        let mut i = 0;
        while i < 8 {
            let base = wk64.add(20 * i);
            steps!(8 + 4 * i);
            round!(base, 0, 0);
            round!(base, 1, 0);
            round!(base, 2, 0);
            round!(base, 3, 0);
            round!(base, 4, 0);
            steps!(10 + 4 * i);
            round!(base, 5, 0);
            round!(base, 6, 0);
            round!(base, 7, 0);
            round!(base, 8, 0);
            round!(base, 9, 0);
            i += 1;
        }
        let _ = ($x0, $x1, $x2, $x3, $x4, $x5, $x6, $x7);

        $h[0] = $h[0].wrapping_add(a);
        $h[1] = $h[1].wrapping_add(b);
        $h[2] = $h[2].wrapping_add(c);
        $h[3] = $h[3].wrapping_add(d);
        $h[4] = $h[4].wrapping_add(e);
        $h[5] = $h[5].wrapping_add(f);
        $h[6] = $h[6].wrapping_add(g);
        $h[7] = $h[7].wrapping_add(hh);

        // The second block's, from the stored `W + K` alone. Sixteen rounds
        // to an iteration, eight whole slots, so the working variables are
        // back in their own registers at the end of each and no moves are
        // needed on the way round.
        [a, b, c, d, e, f, g, hh] = *$h;
        bc = b ^ c;
        let mut i = 0;
        while i < 5 {
            let base = wk64.add(32 * i);
            round!(base, 0, 2);
            round!(base, 1, 2);
            round!(base, 2, 2);
            round!(base, 3, 2);
            round!(base, 4, 2);
            round!(base, 5, 2);
            round!(base, 6, 2);
            round!(base, 7, 2);
            round!(base, 8, 2);
            round!(base, 9, 2);
            round!(base, 10, 2);
            round!(base, 11, 2);
            round!(base, 12, 2);
            round!(base, 13, 2);
            round!(base, 14, 2);
            round!(base, 15, 2);
            i += 1;
        }

        $h[0] = $h[0].wrapping_add(a);
        $h[1] = $h[1].wrapping_add(b);
        $h[2] = $h[2].wrapping_add(c);
        $h[3] = $h[3].wrapping_add(d);
        $h[4] = $h[4].wrapping_add(e);
        $h[5] = $h[5].wrapping_add(f);
        $h[6] = $h[6].wrapping_add(g);
        $h[7] = $h[7].wrapping_add(hh);
    }};
}

/// Two blocks' compression from two `(__m256i, __m256i, __m256i, __m256i)`
/// blocks already in native-endian words, using `wk` as the `W + K` area.
///
/// `_mm256_permute2x128_si256::<0x20>` pairs the low 128-bit lanes (words
/// 0..2) of both blocks and `<0x31>` pairs the high 128-bit lanes (words
/// 2..4), keeping all block words in registers without materialising an array.
macro_rules! two_blocks_ymm {
    ($h:ident, $wk:ident, $b0:expr, $b1:expr) => {{
        let (a0, a1, a2, a3): (__m256i, __m256i, __m256i, __m256i) = $b0;
        let (b0, b1, b2, b3): (__m256i, __m256i, __m256i, __m256i) = $b1;
        let mut x0 = _mm256_permute2x128_si256::<0x20>(a0, b0);
        let mut x1 = _mm256_permute2x128_si256::<0x31>(a0, b0);
        let mut x2 = _mm256_permute2x128_si256::<0x20>(a1, b1);
        let mut x3 = _mm256_permute2x128_si256::<0x31>(a1, b1);
        let mut x4 = _mm256_permute2x128_si256::<0x20>(a2, b2);
        let mut x5 = _mm256_permute2x128_si256::<0x31>(a2, b2);
        let mut x6 = _mm256_permute2x128_si256::<0x20>(a3, b3);
        let mut x7 = _mm256_permute2x128_si256::<0x31>(a3, b3);
        two_blocks_body!($h, $wk, x0, x1, x2, x3, x4, x5, x6, x7);
    }};
}

/// Two blocks' compression, block `p[0..128]` and then block `p[128..256]`,
/// using `wk` as the `W + K` area. Shared by [`compress2_bmi2`] and the
/// probe's single pair. A macro, as `avx2_512`'s `compress_body`, so that the
/// copy is compiled under its caller's target features.
macro_rules! two_blocks {
    ($h:ident, $wk:ident, $p:expr) => {{
        let p: *const u8 = $p;
        let bswap = _mm256_set_epi8(
            8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0,
            1, 2, 3, 4, 5, 6, 7,
        );
        // Pair `k` of both blocks: the first block's sixteen bytes in the low
        // lane, the second's in the high.
        macro_rules! load {
            ($k:expr) => {{
                let lo = _mm_loadu_si128(p.add(16 * $k) as *const __m128i);
                let hi = _mm_loadu_si128(p.add(128 + 16 * $k) as *const __m128i);
                _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), bswap)
            }};
        }
        let mut x0 = load!(0);
        let mut x1 = load!(1);
        let mut x2 = load!(2);
        let mut x3 = load!(3);
        let mut x4 = load!(4);
        let mut x5 = load!(5);
        let mut x6 = load!(6);
        let mut x7 = load!(7);
        two_blocks_body!($h, $wk, x0, x1, x2, x3, x4, x5, x6, x7);
    }};
}

/// Zero the `W + K` area with stores the compiler may not drop.
///
/// # Safety
///
/// The CPU must have AVX2, and `wk` must point to a whole [`Wk`] area. The
/// stores write it and nothing reads it, so it need not be initialised.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn wipe(wk: *mut __m256i) {
    for k in 0..40 {
        // SAFETY: `k < 40` slots into the area the caller provides.
        unsafe { core::ptr::write_volatile(wk.add(k), _mm256_setzero_si256()) };
    }
}

/// Compress `data`, a whole number of pairs of blocks, into `h`, two blocks
/// at a time.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2, and `data.len()` must be a multiple
/// of 256: the loads read `data` in 256-byte pairs, and a shorter tail is
/// left unread.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub unsafe fn compress2_bmi2(h: &mut [u64; 8], data: &[u8]) {
    debug_assert!(data.len().is_multiple_of(256));
    let mut area = core::mem::MaybeUninit::<Wk>::uninit();
    let wk = area.as_mut_ptr() as *mut __m256i;
    for pair in data.chunks_exact(256) {
        two_blocks!(h, wk, pair.as_ptr());
    }
    wipe(wk);
    #[cfg(test)]
    tests::record_area(wk, data.len());
}

/// One-shot SHA-384 / SHA-512 / SHA-512-t compression of `data`, padded, into
/// `h`, using AVX2, BMI1 and BMI2.
///
/// Messages shorter than 112 bytes fit in a single block built in registers
/// and run through [`super::avx2_512::compress_regs_bmi2`] with no stack
/// buffer and no `W + K` spill area at all. Longer messages pair every two
/// blocks (including pairing an odd whole block with the first padded tail
/// block, or two padded tail blocks together) through `two_blocks_regs!`,
/// wiping the single `W + K` area once on exit.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2.
/// Single-block SHA-384 / SHA-512 one-shot compression for messages shorter
/// than 112 bytes. Kept in its own function so its register allocation is not
/// constrained by the two-block `Wk` path, keeping the padded tail and
/// sixteen-word schedule ring completely in `ymm` registers with no stack
/// spills.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2, and `data.len() < 112`.
#[inline(never)]
#[target_feature(enable = "avx2,bmi1,bmi2")]
unsafe fn digest_short_bmi2(h: &mut [u64; 8], data: &[u8]) {
    use super::avx2_512::{bswap256_mask, compress_regs_body, tail_block_ymm};

    let bswap = bswap256_mask!();
    let bits = (data.len() as u128).wrapping_mul(8);
    let (mut y0, mut y1, mut y2, mut y3) = tail_block_ymm!(data, bits, bswap);
    compress_regs_body!(h, y0, y1, y2, y3);
}

/// Multi-block SHA-384 / SHA-512 one-shot compression for messages of at
/// least 112 bytes, pairing every two blocks through `two_blocks!` /
/// `two_blocks_ymm!` and wiping the shared `W + K` area once on exit.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2, and `data.len() >= 112`.
#[inline(never)]
#[target_feature(enable = "avx2,bmi1,bmi2")]
unsafe fn digest_long_bmi2(h: &mut [u64; 8], data: &[u8]) {
    use super::avx2_512::{
        bswap256_mask, compress_regs_body, length_block_ymm, load_block_ymm, tail_block_ymm,
    };

    let bswap = bswap256_mask!();
    let bits = (data.len() as u128).wrapping_mul(8);

    let mut area = core::mem::MaybeUninit::<Wk>::uninit();
    let wk = area.as_mut_ptr() as *mut __m256i;

    let whole = data.len() - data.len() % 128;
    let pairs = whole - whole % 256;
    for pair in data[..pairs].chunks_exact(256) {
        two_blocks!(h, wk, pair.as_ptr());
    }
    let odd = &data[pairs..whole];
    let rest = &data[whole..];
    // Build the padded tail only after the pair loop so none of its words are
    // live across the loop.
    let tail1 = tail_block_ymm!(rest, bits, bswap);
    let two_tails = rest.len() >= 112;

    if odd.len() == 128 {
        let odd_b = load_block_ymm!(odd.as_ptr(), bswap);
        two_blocks_ymm!(h, wk, odd_b, tail1);
        if two_tails {
            let (mut l0, mut l1, mut l2, mut l3) = length_block_ymm!(bits);
            compress_regs_body!(h, l0, l1, l2, l3);
        }
    } else if two_tails {
        two_blocks_ymm!(h, wk, tail1, length_block_ymm!(bits));
    } else {
        let (mut t0, mut t1, mut t2, mut t3) = tail1;
        compress_regs_body!(h, t0, t1, t2, t3);
    }

    wipe(wk);
    #[cfg(test)]
    tests::record_area(wk, 256);
}

/// One-shot SHA-512 compression of an entire message (blocks plus FIPS 180-4
/// padding) using AVX2, BMI1 and BMI2.
///
/// # Safety
///
/// Requires AVX2, BMI1 and BMI2.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub unsafe fn digest_bmi2(h: &mut [u64; 8], data: &[u8]) {
    if data.len() < 112 {
        // SAFETY: `avx2,bmi1,bmi2` enabled on this function and `data.len() < 112`.
        unsafe { digest_short_bmi2(h, data) };
    } else {
        // SAFETY: `avx2,bmi1,bmi2` enabled on this function and `data.len() >= 112`.
        unsafe { digest_long_bmi2(h, data) };
    }
}

/// Outer compression of [`hmac_one_shot_bmi2`], kept out of line so the
/// compiler cannot CSE the `ipad` load from the inner phase into the outer
/// phase and spill byte-swapped `ipad` words across the inner loop.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2, and `wk` must point to 32-byte
/// aligned storage for 80 `__m256i` entries (2560 bytes).
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline(never)]
unsafe fn hmac_outer_bmi2<const OUT: usize>(
    outer_h: &mut [u64; 8],
    inner_h: &[u64; 8],
    ipad: &[u8; 128],
    wk: *mut __m256i,
) {
    use super::avx2_512::{bswap256_mask, hmac_outer_block_ymm, load_block_ymm};

    let bswap = bswap256_mask!();
    let flip = _mm256_set1_epi8(0x36 ^ 0x5c);
    let outer1 = hmac_outer_block_ymm!(OUT, inner_h);
    let (i0, i1, i2, i3) = load_block_ymm!(ipad.as_ptr(), bswap);
    let opad_b = (
        _mm256_xor_si256(i0, flip),
        _mm256_xor_si256(i1, flip),
        _mm256_xor_si256(i2, flip),
        _mm256_xor_si256(i3, flip),
    );
    two_blocks_ymm!(outer_h, wk, opad_b, outer1);
}

/// One-shot HMAC over a 64-bit SHA-2 digest (`OUT` in `{28, 32, 48, 64}`)
/// using AVX2, BMI1 and BMI2.
///
/// `ipad` holds the zero-padded key XOR `0x36` (owned inside a wiping guard
/// by the caller). Pairs `(ipad, data[0..128])` (or `(ipad, tail1)` for short
/// messages) and `(opad, outer_block_1)` through `two_blocks_ymm!`, where
/// `opad` is formed in registers from `ipad` XOR `0x36 ^ 0x5c` and
/// `outer_block_1` is formed directly from `inner_h` without byte-swapping or
/// a stack copy of the inner digest. One `W + K` area is reused across all
/// pairs and wiped once before returning.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub unsafe fn hmac_one_shot_bmi2<const OUT: usize>(
    inner_h: &mut [u64; 8],
    outer_h: &mut [u64; 8],
    ipad: &[u8; 128],
    data: &[u8],
) {
    use super::avx2_512::{
        bswap256_mask, compress_regs_body, length_block_ymm, load_block_ymm, tail_block_ymm,
    };

    let bswap = bswap256_mask!();
    let mut area = core::mem::MaybeUninit::<Wk>::uninit();
    let wk = area.as_mut_ptr() as *mut __m256i;

    let whole = data.len() - data.len() % 128;
    let rest = &data[whole..];
    let inner_bits = (128u128 + data.len() as u128).wrapping_mul(8);
    let two_tails = rest.len() >= 112;

    if whole == 0 {
        // Build `tail1` before loading `ipad` so `ipad`'s four `ymm` vectors
        // are not held live across `tail_block_ymm!`'s branches and spilled.
        let tail1 = tail_block_ymm!(rest, inner_bits, bswap);
        let ipad_b = load_block_ymm!(ipad.as_ptr(), bswap);
        two_blocks_ymm!(inner_h, wk, ipad_b, tail1);
        if two_tails {
            let (mut l0, mut l1, mut l2, mut l3) = length_block_ymm!(inner_bits);
            compress_regs_body!(inner_h, l0, l1, l2, l3);
        }
    } else {
        let ipad_b = load_block_ymm!(ipad.as_ptr(), bswap);
        let first = load_block_ymm!(data.as_ptr(), bswap);
        two_blocks_ymm!(inner_h, wk, ipad_b, first);

        let rem = &data[128..whole];
        let rem_pairs = rem.len() - rem.len() % 256;
        for pair in rem[..rem_pairs].chunks_exact(256) {
            two_blocks!(inner_h, wk, pair.as_ptr());
        }
        let odd = &rem[rem_pairs..];
        let tail1 = tail_block_ymm!(rest, inner_bits, bswap);
        if odd.len() == 128 {
            let odd_b = load_block_ymm!(odd.as_ptr(), bswap);
            two_blocks_ymm!(inner_h, wk, odd_b, tail1);
            if two_tails {
                let (mut l0, mut l1, mut l2, mut l3) = length_block_ymm!(inner_bits);
                compress_regs_body!(inner_h, l0, l1, l2, l3);
            }
        } else if two_tails {
            two_blocks_ymm!(inner_h, wk, tail1, length_block_ymm!(inner_bits));
        } else {
            let (mut t0, mut t1, mut t2, mut t3) = tail1;
            compress_regs_body!(inner_h, t0, t1, t2, t3);
        }
    }

    // SAFETY: `avx2,bmi1,bmi2` enabled here and `wk` points to `Wk`.
    unsafe { hmac_outer_bmi2::<OUT>(outer_h, inner_h, ipad, wk) };

    wipe(wk);
    #[cfg(test)]
    tests::record_area(wk, 256);
}

/// Finish an incremental HMAC over a 64-bit SHA-2 digest (`OUT` in
/// `{28, 32, 48, 64}`), where `inner_h` has absorbed all whole blocks and
/// `tail` (`tail.len() < 128`) is the buffered remainder, and `outer_h` has
/// already absorbed the outer pad block.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2, and `tail.len() < 128`.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub unsafe fn hmac_finish_bmi2<const OUT: usize>(
    inner_h: &mut [u64; 8],
    tail: &[u8],
    total_len: u128,
    outer_h: &mut [u64; 8],
) {
    use super::avx2_512::{
        bswap256_mask, compress_regs_body, hmac_outer_block_ymm, length_block_ymm, tail_block_ymm,
    };

    let bswap = bswap256_mask!();
    let bits = total_len.wrapping_mul(8);
    let tail1 = tail_block_ymm!(tail, bits, bswap);
    if tail.len() < 112 {
        let (mut t0, mut t1, mut t2, mut t3) = tail1;
        compress_regs_body!(inner_h, t0, t1, t2, t3);
    } else {
        let mut area = core::mem::MaybeUninit::<Wk>::uninit();
        let wk = area.as_mut_ptr() as *mut __m256i;
        two_blocks_ymm!(inner_h, wk, tail1, length_block_ymm!(bits));
        wipe(wk);
        #[cfg(test)]
        tests::record_area(wk, 256);
    }
    let (mut o0, mut o1, mut o2, mut o3) = hmac_outer_block_ymm!(OUT, inner_h);
    compress_regs_body!(outer_h, o0, o1, o2, o3);
}

/// One pair, for the probe: [`compress2_bmi2`]'s body over exactly two
/// blocks, with its wipe.
///
/// # Safety
///
/// The CPU must have AVX2, BMI1 and BMI2.
#[cfg(feature = "ct-probes")]
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub unsafe fn compress_pair_bmi2(h: &mut [u64; 8], blocks: &[u8; 256]) {
    let mut area = core::mem::MaybeUninit::<Wk>::uninit();
    let wk = area.as_mut_ptr() as *mut __m256i;
    two_blocks!(h, wk, blocks.as_ptr());
    wipe(wk);
}

#[cfg(test)]
mod tests {
    use super::*;

    std::thread_local! {
        /// Whether the last `compress2_bmi2` on this thread over at least one
        /// pair left its `W + K` area all zero, as read just after the wipe.
        static AREA_CLEAR: core::cell::Cell<Option<bool>> = const { core::cell::Cell::new(None) };
    }

    /// Read the area back after the wipe, in the frame that owns it.
    pub(super) fn record_area(wk: *const __m256i, len: usize) {
        if len == 0 {
            return;
        }
        let words = wk as *const u64;
        // SAFETY: the area is `Wk`, 160 words, written whole by the pair
        // that ran and then by the wipe.
        let clear = (0..160).all(|i| unsafe { core::ptr::read_volatile(words.add(i)) } == 0);
        AREA_CLEAR.with(|c| c.set(Some(clear)));
    }

    /// The `W + K` area holds the message's words, which are the key in
    /// HMAC's padded-key blocks: it is zero when the kernel returns.
    #[test]
    fn the_w_plus_k_area_is_wiped() {
        if !(std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("bmi2"))
        {
            return;
        }
        let data = [0x36u8; 512];
        let mut h = [1u64, 2, 3, 4, 5, 6, 7, 8];
        AREA_CLEAR.with(|c| c.set(None));
        // SAFETY: detected above; two pairs.
        unsafe { compress2_bmi2(&mut h, &data) };
        assert_eq!(AREA_CLEAR.with(|c| c.get()), Some(true));
    }

    /// Each rotation's shift pair is a rotation.
    #[test]
    fn the_rotations_use_complementary_shifts() {
        if !std::is_x86_feature_detected!("avx2") {
            return;
        }
        let vals: [u64; 4] = [
            0x0123_4567_89ab_cdef,
            0xffff_ffff_ffff_ffff,
            1,
            0x8000_0000_0000_0000,
        ];
        // SAFETY: AVX2 was just detected.
        unsafe {
            let v = _mm256_loadu_si256(vals.as_ptr() as *const __m256i);
            let mut out = [0u64; 4];
            macro_rules! check {
                ($r:literal, $l:literal) => {{
                    _mm256_storeu_si256(out.as_mut_ptr() as *mut __m256i, ror::<$r, $l>(v));
                    for (o, i) in out.iter().zip(vals.iter()) {
                        assert_eq!(*o, i.rotate_right($r), "ror::<{}, {}>", $r, $l);
                    }
                }};
            }
            check!(1, 63);
            check!(8, 56);
            check!(19, 45);
            check!(61, 3);
        }
    }

    /// The pair kernel against the portable compression, over runs of pairs
    /// from varied starting states (`check_sha512_kernel`'s even counts go
    /// through it whole; its odd ones are left a block over, which is
    /// compressed the portable way here, as the dispatcher would hand it to
    /// the one-block kernel).
    #[test]
    fn the_pair_kernel_agrees_with_the_portable_one() {
        if !(std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("bmi2"))
        {
            println!("no AVX2 with BMI1 and BMI2; compress2_bmi2 was not exercised");
            return;
        }
        super::super::tests::check_sha512_kernel(|h, data| {
            let pairs = data.len() / 256 * 256;
            // SAFETY: detected above; a whole number of pairs.
            unsafe { compress2_bmi2(h, &data[..pairs]) };
            let mut w = [0u64; 80];
            for block in data[pairs..].chunks_exact(128) {
                super::super::Core512::schedule(&mut w, block);
                super::super::Core512::rounds(h, &w);
            }
        });
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use std::time::Instant;

    /// The one-block kernel against the pair kernels, on the same 64 KiB,
    /// in one process, alternating. Ignored: a measurement. `cargo test -p
    /// ic-hash --release -- --ignored --nocapture pair_ab`.
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn pair_ab() {
        if !(std::is_x86_feature_detected!("avx2")
            && std::is_x86_feature_detected!("bmi1")
            && std::is_x86_feature_detected!("bmi2"))
        {
            return;
        }
        let data: std::vec::Vec<u8> = (0..65536u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let blocks = data.len() / 128;
        let mut h = [1u64, 2, 3, 4, 5, 6, 7, 8];
        let mut w = [0u64; 80];
        let mut t = [std::vec::Vec::new(), std::vec::Vec::new()];
        for _ in 0..101 {
            for k in 0..2 {
                let s = Instant::now();
                for _ in 0..20 {
                    let d = core::hint::black_box(&data[..]);
                    // SAFETY: detected above.
                    unsafe {
                        match k {
                            0 => {
                                for b in d.chunks_exact(128) {
                                    super::super::avx2_512::compress_bmi2(&mut h, &mut w, b);
                                }
                            }
                            _ => compress2_bmi2(&mut h, d),
                        }
                    }
                }
                t[k].push(s.elapsed().as_secs_f64() / (20 * blocks) as f64 * 1e9);
            }
        }
        for (k, name) in ["one block", "pair"].iter().enumerate() {
            t[k].sort_by(f64::total_cmp);
            println!(
                "  {name:<10} median {:>7.1} ns/block  [{:.1}..{:.1}]  q1 {:.1} q3 {:.1}",
                t[k][50], t[k][0], t[k][100], t[k][25], t[k][75]
            );
        }
        core::hint::black_box(h);
    }
}
