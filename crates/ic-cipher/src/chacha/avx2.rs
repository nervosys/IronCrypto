//! Eight-block-at-a-time ChaCha20, on AVX2.
//!
//! # The layout, which is the whole idea
//!
//! The obvious way to vectorise ChaCha is to put one block's sixteen state
//! words into four registers and shuffle between rounds, because the column
//! rounds and the diagonal rounds touch different groupings. That works and it
//! spends a good deal of its time shuffling.
//!
//! This does the other thing: sixteen registers, one per *state word*, each
//! holding that word for eight different blocks. Every quarter-round is then
//! elementwise -- add, xor, rotate -- with no shuffle anywhere in the twenty
//! rounds, because lane `i` only ever touches lane `i`. The blocks differ only
//! in their counter, which is the one register that starts with eight distinct
//! values.
//!
//! The cost is moved to the end, where the sixteen by-word registers have to
//! become eight by-block outputs. Each register is stored to a wiped scratch
//! array, read back four rows at a time, and transposed in registers
//! (`xor_transposed`), so the keystream reaches the message 32 bytes at a
//! time. It used to be gathered from that array a word at a time, on the
//! belief that the rounds dominate either way; the compiler made the gather
//! 512 one-byte read-modify-writes per group, about as many instructions as
//! the twenty rounds, and the transpose made the keystream about 1.2 times
//! faster without AVX-512 (`CHANGELOG.md`).
//!
//! # Safety
//!
//! `unsafe` because `#[target_feature]` requires it: the caller must not invoke
//! this without AVX2. [`super::chacha20_xor`] checks once and caches. The
//! intrinsics are safe once the feature is enabled in scope, so only the
//! raw-pointer loads and stores are inside an `unsafe` block.
//!
//! # Constant-time properties
//!
//! Unchanged from the scalar path, and for the same reason: ChaCha has no
//! data-dependent branch and no table. It adds, xors and rotates fixed
//! distances regardless of the key.

use core::arch::x86_64::*;

/// Blocks produced per iteration.
pub const LANES: usize = 8;

/// Bytes produced per iteration.
pub const STRIDE: usize = LANES * 64;

#[inline(always)]
fn rotl(x: __m256i, n: i32) -> __m256i {
    // Two of the four distances are byte permutations, which is one
    // instruction instead of shift-shift-or. The other two are the shifts.
    // `n` is a literal at every call site, so this match disappears.
    match n {
        // SAFETY: `rotl` is private and called only from the round macros, which expand
        // inside `#[target_feature(enable = "avx2")]` kernels reached only after `avx2()`
        // in chacha.rs confirmed AVX2.
        16 => unsafe {
            _mm256_shuffle_epi8(
                x,
                _mm256_set_epi8(
                    13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11,
                    10, 5, 4, 7, 6, 1, 0, 3, 2,
                ),
            )
        },
        // SAFETY: as above, `rotl` runs only in the AVX2 kernels, which need AVX2.
        8 => unsafe {
            _mm256_shuffle_epi8(
                x,
                _mm256_set_epi8(
                    14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3, 14, 13, 12, 15, 10, 9, 8,
                    11, 6, 5, 4, 7, 2, 1, 0, 3,
                ),
            )
        },
        // SAFETY: as above, `rotl` runs only in the AVX2 kernels, which need AVX2.
        12 => unsafe { _mm256_or_si256(_mm256_slli_epi32(x, 12), _mm256_srli_epi32(x, 20)) },
        // SAFETY: as above, `rotl` runs only in the AVX2 kernels, which need AVX2.
        7 => unsafe { _mm256_or_si256(_mm256_slli_epi32(x, 7), _mm256_srli_epi32(x, 25)) },
        _ => unreachable!(),
    }
}

/// [`eight_blocks`]' keystream, word `i` of the eight blocks in row `i`.
/// Wiped by sixteen 32-byte volatile stores, once per message. A first
/// form -- a byte array, gathered from by byte slices and wiped eight bytes
/// at a time -- measured 4 to 7 percent slower on 1 KiB messages without
/// AVX-512; this one, the original layout and gather with a wider wipe,
/// measured at parity. The rows are now read back whole and transposed
/// (`xor_transposed`) rather than gathered.
#[repr(C, align(32))]
pub(crate) struct Words(pub(crate) [[u32; LANES]; 16]);

impl Words {
    pub(crate) const fn new() -> Self {
        Words([[0; LANES]; 16])
    }
}

impl ic_core::Zeroize for Words {
    fn zeroize(&mut self) {
        for row in self.0.iter_mut() {
            // SAFETY: a row is 32 bytes, 32-byte aligned (`repr(align(32))`
            // and a row size of 32), valid and uniquely borrowed, and
            // `[u64; 4]` has the same size and a smaller alignment.
            unsafe { core::ptr::write_volatile(row.as_mut_ptr().cast::<[u64; 4]>(), [0; 4]) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// XOR `data` with the keystream for `LANES` blocks starting at `counter`.
///
/// `words` is where the keystream is stored word by word and read back
/// from to be transposed (see the module note): it is left holding the keystream, and the caller
/// wipes it once its last group is done (`chacha::xor_keystream` holds it
/// in a `Scratch`), rather than every call paying for a wipe.
///
/// # Safety
///
/// The CPU must support AVX2. `data` must be exactly [`STRIDE`] bytes.
#[target_feature(enable = "avx2")]
pub unsafe fn eight_blocks(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: &mut [u8],
    words: &mut Words,
) {
    debug_assert_eq!(data.len(), STRIDE);

    let k = |i: usize| -> u32 {
        u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]])
    };
    let n = |i: usize| -> u32 {
        u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ])
    };

    // The starting state, one register per word. Everything is the same across
    // lanes except word 12, the counter.
    //
    // Each splat is xored with an all-zero register the compiler cannot see
    // through. A broadcast load that only reaches spill slots was left in the
    // float domain, `vbroadcastss` and `vmovups`: instructions on the key that
    // Intel's Data Operand Independent Timing list does not cover. An integer
    // instruction consuming the value pins it, and its spills, to the integer
    // domain. Sixteen `vpxor`s per eight blocks.
    let zero: __m256i;
    // SAFETY: `vpxor` of a register with itself touches no memory and no flags
    // beyond what `preserves_flags` allows; AVX2 is enabled for this function.
    unsafe {
        core::arch::asm!(
            "vpxor {z}, {z}, {z}",
            z = lateout(ymm_reg) zero,
            options(pure, nomem, nostack, preserves_flags),
        )
    };
    let splat = |v: u32| _mm256_xor_si256(_mm256_set1_epi32(v as i32), zero);
    let start: [__m256i; 16] = [
        splat(0x6170_7865),
        splat(0x3320_646e),
        splat(0x7962_2d32),
        splat(0x6b20_6574),
        splat(k(0)),
        splat(k(1)),
        splat(k(2)),
        splat(k(3)),
        splat(k(4)),
        splat(k(5)),
        splat(k(6)),
        splat(k(7)),
        {
            _mm256_setr_epi32(
                counter as i32,
                counter.wrapping_add(1) as i32,
                counter.wrapping_add(2) as i32,
                counter.wrapping_add(3) as i32,
                counter.wrapping_add(4) as i32,
                counter.wrapping_add(5) as i32,
                counter.wrapping_add(6) as i32,
                counter.wrapping_add(7) as i32,
            )
        },
        splat(n(0)),
        splat(n(1)),
        splat(n(2)),
    ];

    // Make each xor happen here, rather than where its value is next used: an
    // empty assembly block that reads it. Without this LLVM spilled a raw
    // broadcast and xored after the reload, and the spill was `vmovups`.
    for x in start.iter() {
        // SAFETY: a comment-only template; it reads a register and does nothing.
        unsafe {
            core::arch::asm!("/* {0} */", in(ymm_reg) *x, options(nomem, nostack, preserves_flags))
        };
    }

    let mut v = start;

    macro_rules! quarter {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            v[$a] = _mm256_add_epi32(v[$a], v[$b]);
            v[$d] = rotl(_mm256_xor_si256(v[$d], v[$a]), 16);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            v[$b] = rotl(_mm256_xor_si256(v[$b], v[$c]), 12);
            v[$a] = _mm256_add_epi32(v[$a], v[$b]);
            v[$d] = rotl(_mm256_xor_si256(v[$d], v[$a]), 8);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            v[$b] = rotl(_mm256_xor_si256(v[$b], v[$c]), 7);
        }};
    }

    for _ in 0..10 {
        // Columns.
        quarter!(0, 4, 8, 12);
        quarter!(1, 5, 9, 13);
        quarter!(2, 6, 10, 14);
        quarter!(3, 7, 11, 15);
        // Diagonals.
        quarter!(0, 5, 10, 15);
        quarter!(1, 6, 11, 12);
        quarter!(2, 7, 8, 13);
        quarter!(3, 4, 9, 14);
    }

    // Feed-forward, then back to block order. See the module note: stored,
    // then read back half a block's words at a time and transposed.
    let words = &mut words.0;
    for i in 0..16 {
        let sum = _mm256_add_epi32(v[i], start[i]);
        // SAFETY: `words[i]` is eight `u32`, which is the width of the store.
        unsafe { _mm256_storeu_si256(words[i].as_mut_ptr() as *mut __m256i, sum) };
    }

    // Every caller passes exactly STRIDE bytes; the raw-pointer accesses
    // below are bounded by this, not by that promise alone.
    let Some(data) = data.first_chunk_mut::<STRIDE>() else {
        return;
    };
    // SAFETY: `data` is STRIDE bytes.
    unsafe { xor_transposed(words, data, 0) };
    // SAFETY: as above.
    unsafe { xor_transposed(words, data, 1) };
}

/// [`eight_blocks`] with Poly1305 stitched into its rounds: XOR the keystream
/// for the `LANES` blocks at `counter` into the [`STRIDE`] bytes at `data`,
/// and absorb the `STRIDE` bytes at `mac`, thirty-two whole blocks, into
/// `poly`, Poly1305 in radix 2^64 ([`super::poly64`]).
///
/// The eight-block rounds keep the vector units busy and leave the scalar
/// multiplier idle; a Poly1305 block in radix 2^64 is the reverse, a chain of
/// `MUL`s and carries on general registers. Written into the same loop --
/// four blocks in each of the first two double rounds, three in each of the
/// other eight -- the CPU runs the two side by side, and the AEAD costs
/// about its keystream rather than the keystream and the MAC added. Sealing
/// passes the previous group's ciphertext as `mac`; opening passes `data`
/// itself, whose every byte the MAC reads before the keystream is XORed in
/// at the end.
///
/// The rounds and the transpose are `eight_blocks`' own, written out again
/// rather than shared, so that the probed kernel's code is untouched.
/// `words` is the same wiped scratch, and also holds the starting rows
/// between the start and the feed-forward (see below).
///
/// # Safety
///
/// The CPU must support AVX2. `data` must be valid for reads and writes of
/// [`STRIDE`] bytes and `mac` for reads of `STRIDE` bytes; they may be the
/// same, but no other reference to either may be live.
#[target_feature(enable = "avx2")]
pub unsafe fn eight_blocks_mac(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: *mut u8,
    mac: *const u8,
    words: &mut Words,
    poly: &mut super::poly64::State,
) {
    let k = |i: usize| -> u32 {
        u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]])
    };
    let n = |i: usize| -> u32 {
        u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ])
    };

    // As in `eight_blocks`: each splat xored with a zero the compiler cannot
    // see through, so that the key stays in the integer domain.
    let zero: __m256i;
    // SAFETY: `vpxor` of a register with itself touches no memory and no flags
    // beyond what `preserves_flags` allows; AVX2 is enabled for this function.
    unsafe {
        core::arch::asm!(
            "vpxor {z}, {z}, {z}",
            z = lateout(ymm_reg) zero,
            options(pure, nomem, nostack, preserves_flags),
        )
    };
    let splat = |v: u32| _mm256_xor_si256(_mm256_set1_epi32(v as i32), zero);
    let start: [__m256i; 16] = [
        splat(0x6170_7865),
        splat(0x3320_646e),
        splat(0x7962_2d32),
        splat(0x6b20_6574),
        splat(k(0)),
        splat(k(1)),
        splat(k(2)),
        splat(k(3)),
        splat(k(4)),
        splat(k(5)),
        splat(k(6)),
        splat(k(7)),
        {
            _mm256_setr_epi32(
                counter as i32,
                counter.wrapping_add(1) as i32,
                counter.wrapping_add(2) as i32,
                counter.wrapping_add(3) as i32,
                counter.wrapping_add(4) as i32,
                counter.wrapping_add(5) as i32,
                counter.wrapping_add(6) as i32,
                counter.wrapping_add(7) as i32,
            )
        },
        splat(n(0)),
        splat(n(1)),
        splat(n(2)),
    ];
    // The starting rows go into the wiped scratch straight away, each by a
    // volatile store of the `vpxor` above, and come back from it by volatile
    // loads for the feed-forward: so the xor happens here, on a register,
    // and the rows are not live across the rounds to be spilled. Written as
    // `eight_blocks` does it -- an empty assembly block reading each row --
    // the compiler moved those blocks past the first rounds here and fed
    // them from spill slots with `vmovups`, the float-domain move of key
    // material the blocks exist to prevent.
    for (row, x) in words.0.iter_mut().zip(start.iter()) {
        // SAFETY: a row is eight `u32`, 32 bytes, 32-byte aligned
        // (`repr(align(32))`), valid and uniquely borrowed.
        unsafe { core::ptr::write_volatile(row.as_mut_ptr().cast::<__m256i>(), *x) };
    }

    let mut v = start;

    macro_rules! quarter {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            v[$a] = _mm256_add_epi32(v[$a], v[$b]);
            v[$d] = rotl(_mm256_xor_si256(v[$d], v[$a]), 16);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            v[$b] = rotl(_mm256_xor_si256(v[$b], v[$c]), 12);
            v[$a] = _mm256_add_epi32(v[$a], v[$b]);
            v[$d] = rotl(_mm256_xor_si256(v[$d], v[$a]), 8);
            v[$c] = _mm256_add_epi32(v[$c], v[$d]);
            v[$b] = rotl(_mm256_xor_si256(v[$b], v[$c]), 7);
        }};
    }
    // Poly1305 block `i` of the group: two little-endian words.
    // SAFETY: `i < 32`, so both 8-byte reads are inside the STRIDE bytes the
    // caller guarantees at `mac`.
    let word = |i: usize, j: usize| unsafe {
        u64::from_le(core::ptr::read_unaligned(
            mac.add(16 * i + 8 * j).cast::<u64>(),
        ))
    };
    let mut b = 0;
    // One block, between quarter rounds. A block is a chain of dependent
    // scalar operations; written a few at a time between the vector ones,
    // rather than all of a double round's together, they never fill the
    // integer scheduler, so the vector instructions behind them in program
    // order keep being dispatched.
    macro_rules! block {
        () => {{
            poly.block(word(b, 0), word(b, 1));
            b += 1;
        }};
    }

    // 2 x 4 + 8 x 3 = 32 blocks, the whole group, over the ten double rounds.
    // The first two double rounds are written out, not looped: as a loop of
    // two the compiler counted it with a flag rather than a counter.
    macro_rules! double_round_with_four {
        () => {{
            quarter!(0, 4, 8, 12);
            quarter!(1, 5, 9, 13);
            block!();
            quarter!(2, 6, 10, 14);
            quarter!(3, 7, 11, 15);
            block!();
            quarter!(0, 5, 10, 15);
            quarter!(1, 6, 11, 12);
            block!();
            quarter!(2, 7, 8, 13);
            quarter!(3, 4, 9, 14);
            block!();
        }};
    }
    double_round_with_four!();
    double_round_with_four!();
    for _ in 0..8 {
        quarter!(0, 4, 8, 12);
        quarter!(1, 5, 9, 13);
        block!();
        quarter!(2, 6, 10, 14);
        quarter!(3, 7, 11, 15);
        quarter!(0, 5, 10, 15);
        block!();
        quarter!(1, 6, 11, 12);
        quarter!(2, 7, 8, 13);
        block!();
        quarter!(3, 4, 9, 14);
    }
    debug_assert_eq!(b, 32);

    let words = &mut words.0;
    for i in 0..16 {
        // SAFETY: as above; the row holds starting row `i`.
        let first = unsafe { core::ptr::read_volatile(words[i].as_ptr().cast::<__m256i>()) };
        let sum = _mm256_add_epi32(v[i], first);
        // SAFETY: `words[i]` is eight `u32`, which is the width of the store.
        unsafe { _mm256_storeu_si256(words[i].as_mut_ptr() as *mut __m256i, sum) };
    }
    // SAFETY: the caller guarantees STRIDE bytes at `data`, readable,
    // writable and otherwise unborrowed; the MAC's reads of `mac`, which may
    // be the same bytes, are all above.
    let data = unsafe { &mut *data.cast::<[u8; STRIDE]>() };
    // SAFETY: `data` is STRIDE bytes.
    unsafe { xor_transposed(words, data, 0) };
    // SAFETY: as above.
    unsafe { xor_transposed(words, data, 1) };
}

/// XOR words `8 * half` to `8 * half + 7` of each of the eight blocks in
/// `words` -- bytes `32 * half` to `32 * half + 31` of each block -- into
/// `data`, which holds the eight blocks in order.
///
/// Row `w` of `words` is word `w` of blocks 0 to 7. A 4x4 transpose of 32-bit
/// words inside each 128-bit lane (`vpunpck[lh]dq`, then `vpunpck[lh]qdq`)
/// turns rows `w..w+4` into four registers, register `j` holding those four
/// words of block `j` in its low lane and of block `j + 4` in its high one;
/// `vperm2i128` then joins the two groups of four, low lanes and high lanes,
/// into the 32 bytes of one block. Fixed shuffles at fixed addresses.
///
/// # Safety
///
/// The CPU must support AVX2, and `half` must be 0 or 1.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn xor_transposed(words: &[[u32; LANES]; 16], data: &mut [u8; STRIDE], half: usize) {
    debug_assert!(half < 2);
    let data = data.as_mut_ptr();
    // SAFETY: each row is 32 bytes, the width of the load.
    let row = |w: usize| unsafe { _mm256_loadu_si256(words[w].as_ptr() as *const __m256i) };
    let quad = |w: usize| -> [__m256i; 4] {
        let (a, b, c, d) = (row(w), row(w + 1), row(w + 2), row(w + 3));
        let ab_lo = _mm256_unpacklo_epi32(a, b);
        let ab_hi = _mm256_unpackhi_epi32(a, b);
        let cd_lo = _mm256_unpacklo_epi32(c, d);
        let cd_hi = _mm256_unpackhi_epi32(c, d);
        [
            _mm256_unpacklo_epi64(ab_lo, cd_lo),
            _mm256_unpackhi_epi64(ab_lo, cd_lo),
            _mm256_unpacklo_epi64(ab_hi, cd_hi),
            _mm256_unpackhi_epi64(ab_hi, cd_hi),
        ]
    };
    let lo = quad(8 * half);
    let hi = quad(8 * half + 4);
    for j in 0..4 {
        // SAFETY: blocks `j` and `j + 4` start at `64 * j` and `64 * j + 256`;
        // with `32 * half` added, each 32-byte access ends inside STRIDE.
        unsafe {
            let p = data.add(64 * j + 32 * half) as *mut __m256i;
            let q = data.add(64 * (j + 4) + 32 * half) as *mut __m256i;
            let kp = _mm256_permute2x128_si256(lo[j], hi[j], 0x20);
            let kq = _mm256_permute2x128_si256(lo[j], hi[j], 0x31);
            _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p), kp));
            _mm256_storeu_si256(q, _mm256_xor_si256(_mm256_loadu_si256(q), kq));
        }
    }
}

/// Constants for the two- and four-block AVX2 short kernels (`pair` and
/// `two_pairs`), grouped so one base pointer addresses all of them.
#[repr(C, align(32))]
struct PairConsts {
    sigma: [u32; 4],
    _pad: [u32; 4],
    rot16: [u8; 32],
    rot8: [u8; 32],
    ctr_add: [u32; 16],
}

static PAIR_CONSTS: PairConsts = PairConsts {
    sigma: [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574],
    _pad: [0; 4],
    rot16: [
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    ],
    rot8: [
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14, 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10,
        15, 12, 13, 14,
    ],
    ctr_add: [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0],
};

/// How many blocks [`short_blocks`] computes: two, or four.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pairs {
    /// Blocks `counter` and `counter + 1`: 128 bytes.
    One,
    /// Blocks `counter` to `counter + 3`: 256 bytes, as two independent
    /// pairs whose rounds the CPU overlaps.
    Two,
}

/// One double round of [`pair`] on `ymm0`..`ymm3`, using `ymm4` as the shift
/// scratch and `vpshufb` memory operands for the 16- and 8-bit rotates.
///
/// Written in assembly rather than intrinsics: LLVM lowered the 16-bit
/// `vpshufb` to `vpshuflw` + `vpshufhw` (two dependent shuffles per round) and
/// spilled callee-saved `xmm6`..`xmm11` on Windows; this fits in the six
/// caller-saved `ymm0`..`ymm5`.
macro_rules! pair_double_round {
    () => {
        concat!(
            // Column round.
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpshufb ymm3, ymm3, ymmword ptr [{c} + 32]\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpsrld ymm4, ymm1, 20\n",
            "vpslld ymm1, ymm1, 12\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpshufb ymm3, ymm3, ymmword ptr [{c} + 64]\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpsrld ymm4, ymm1, 25\n",
            "vpslld ymm1, ymm1, 7\n",
            "vpor ymm1, ymm1, ymm4\n",
            // Diagonal shuffle.
            "vpshufd ymm1, ymm1, 0x39\n",
            "vpshufd ymm2, ymm2, 0x4e\n",
            "vpshufd ymm3, ymm3, 0x93\n",
            // Diagonal round.
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpshufb ymm3, ymm3, ymmword ptr [{c} + 32]\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpsrld ymm4, ymm1, 20\n",
            "vpslld ymm1, ymm1, 12\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpshufb ymm3, ymm3, ymmword ptr [{c} + 64]\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpsrld ymm4, ymm1, 25\n",
            "vpslld ymm1, ymm1, 7\n",
            "vpor ymm1, ymm1, ymm4\n",
            // Unshuffle.
            "vpshufd ymm1, ymm1, 0x93\n",
            "vpshufd ymm2, ymm2, 0x4e\n",
            "vpshufd ymm3, ymm3, 0x39\n",
        )
    };
}

/// One double round of [`two_pairs`]: pair A in `ymm0`..`ymm3` (temp `ymm4`)
/// interleaved instruction by instruction with pair B in `ymm6`..`ymm9` (temp
/// `ymm5`), with `rot16` in `ymm12` and `rot8` in `ymm13`. Interleaving in
/// assembly keeps the compiler from serialising the two pairs.
macro_rules! two_pairs_double_round {
    () => {
        concat!(
            // Column round.
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpxor ymm9, ymm9, ymm6\n",
            "vpshufb ymm3, ymm3, ymm12\n",
            "vpshufb ymm9, ymm9, ymm12\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpaddd ymm8, ymm8, ymm9\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpxor ymm7, ymm7, ymm8\n",
            "vpsrld ymm4, ymm1, 20\n",
            "vpsrld ymm5, ymm7, 20\n",
            "vpslld ymm1, ymm1, 12\n",
            "vpslld ymm7, ymm7, 12\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpor ymm7, ymm7, ymm5\n",
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpxor ymm9, ymm9, ymm6\n",
            "vpshufb ymm3, ymm3, ymm13\n",
            "vpshufb ymm9, ymm9, ymm13\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpaddd ymm8, ymm8, ymm9\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpxor ymm7, ymm7, ymm8\n",
            "vpsrld ymm4, ymm1, 25\n",
            "vpsrld ymm5, ymm7, 25\n",
            "vpslld ymm1, ymm1, 7\n",
            "vpslld ymm7, ymm7, 7\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpor ymm7, ymm7, ymm5\n",
            // Diagonal shuffle.
            "vpshufd ymm1, ymm1, 0x39\n",
            "vpshufd ymm7, ymm7, 0x39\n",
            "vpshufd ymm2, ymm2, 0x4e\n",
            "vpshufd ymm8, ymm8, 0x4e\n",
            "vpshufd ymm3, ymm3, 0x93\n",
            "vpshufd ymm9, ymm9, 0x93\n",
            // Diagonal round.
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpxor ymm9, ymm9, ymm6\n",
            "vpshufb ymm3, ymm3, ymm12\n",
            "vpshufb ymm9, ymm9, ymm12\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpaddd ymm8, ymm8, ymm9\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpxor ymm7, ymm7, ymm8\n",
            "vpsrld ymm4, ymm1, 20\n",
            "vpsrld ymm5, ymm7, 20\n",
            "vpslld ymm1, ymm1, 12\n",
            "vpslld ymm7, ymm7, 12\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpor ymm7, ymm7, ymm5\n",
            "vpaddd ymm0, ymm0, ymm1\n",
            "vpaddd ymm6, ymm6, ymm7\n",
            "vpxor ymm3, ymm3, ymm0\n",
            "vpxor ymm9, ymm9, ymm6\n",
            "vpshufb ymm3, ymm3, ymm13\n",
            "vpshufb ymm9, ymm9, ymm13\n",
            "vpaddd ymm2, ymm2, ymm3\n",
            "vpaddd ymm8, ymm8, ymm9\n",
            "vpxor ymm1, ymm1, ymm2\n",
            "vpxor ymm7, ymm7, ymm8\n",
            "vpsrld ymm4, ymm1, 25\n",
            "vpsrld ymm5, ymm7, 25\n",
            "vpslld ymm1, ymm1, 7\n",
            "vpslld ymm7, ymm7, 7\n",
            "vpor ymm1, ymm1, ymm4\n",
            "vpor ymm7, ymm7, ymm5\n",
            // Unshuffle.
            "vpshufd ymm1, ymm1, 0x93\n",
            "vpshufd ymm7, ymm7, 0x93\n",
            "vpshufd ymm2, ymm2, 0x4e\n",
            "vpshufd ymm8, ymm8, 0x4e\n",
            "vpshufd ymm3, ymm3, 0x39\n",
            "vpshufd ymm9, ymm9, 0x39\n",
        )
    };
}

/// Ten times, written out: the twenty rounds with no loop, so the kernels
/// below are straight-line code with no branch at all.
macro_rules! ten_str {
    ($s:expr) => {
        concat!($s, $s, $s, $s, $s, $s, $s, $s, $s, $s)
    };
}

/// Blocks `counter` and `counter + 1`, in order, into `out`.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn pair(key: &[u8; 32], nonce: &[u8; 12], counter: u32, out: &mut [u8; 128]) {
    // SAFETY: the caller guarantees AVX2. `key` is 32 bytes, `nonce` is 12
    // bytes, `out` is 128 writable bytes, and `PAIR_CONSTS` is 32-byte aligned
    // static data. Only `ymm0`..`ymm5` are written and all six are declared
    // clobbered; no stack is touched.
    unsafe {
        core::arch::asm!(
            "mov {t:e}, dword ptr [{n}]",
            "shl {t}, 32",
            "or {t}, {ctr}",
            "vmovq xmm3, {t}",
            "vpinsrq xmm3, xmm3, qword ptr [{n} + 4], 1",
            "vinserti128 ymm3, ymm3, xmm3, 1",
            "vpaddd ymm3, ymm3, ymmword ptr [{c} + 96]",
            "vmovdqa ymm5, ymm3",
            "vbroadcasti128 ymm0, xmmword ptr [{c}]",
            "vbroadcasti128 ymm1, xmmword ptr [{k}]",
            "vbroadcasti128 ymm2, xmmword ptr [{k} + 16]",
            ten_str!(pair_double_round!()),
            "vbroadcasti128 ymm4, xmmword ptr [{c}]",
            "vpaddd ymm0, ymm0, ymm4",
            "vbroadcasti128 ymm4, xmmword ptr [{k}]",
            "vpaddd ymm1, ymm1, ymm4",
            "vbroadcasti128 ymm4, xmmword ptr [{k} + 16]",
            "vpaddd ymm2, ymm2, ymm4",
            "vpaddd ymm3, ymm3, ymm5",
            "vperm2i128 ymm4, ymm0, ymm1, 0x20",
            "vperm2i128 ymm5, ymm2, ymm3, 0x20",
            "vmovdqu ymmword ptr [{out}], ymm4",
            "vmovdqu ymmword ptr [{out} + 32], ymm5",
            "vperm2i128 ymm4, ymm0, ymm1, 0x31",
            "vperm2i128 ymm5, ymm2, ymm3, 0x31",
            "vmovdqu ymmword ptr [{out} + 64], ymm4",
            "vmovdqu ymmword ptr [{out} + 96], ymm5",
            k = in(reg) key.as_ptr(),
            n = in(reg) nonce.as_ptr(),
            ctr = in(reg) u64::from(counter),
            out = in(reg) out.as_mut_ptr(),
            c = in(reg) &PAIR_CONSTS as *const PairConsts,
            t = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _,
            out("xmm3") _, out("xmm4") _, out("xmm5") _,
            options(nostack),
        );
    }
}

/// Blocks `counter` to `counter + 3`, in order, into `out`: two independent
/// pairs, interleaved instruction by instruction so the CPU overlaps both.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn two_pairs(key: &[u8; 32], nonce: &[u8; 12], counter: u32, out: &mut [u8; 256]) {
    // SAFETY: the caller guarantees AVX2. `key` is 32 bytes, `nonce` is 12
    // bytes, `out` is 256 writable bytes, and `PAIR_CONSTS` is 32-byte aligned
    // static data. Only `ymm0`..`ymm13` are written and all fourteen are
    // declared clobbered; no stack is touched.
    unsafe {
        core::arch::asm!(
            "mov {t:e}, dword ptr [{n}]",
            "shl {t}, 32",
            "or {t}, {ctr}",
            "vmovq xmm3, {t}",
            "vpinsrq xmm3, xmm3, qword ptr [{n} + 4], 1",
            "vinserti128 ymm3, ymm3, xmm3, 1",
            "vpaddd ymm9, ymm3, ymmword ptr [{c} + 128]",
            "vpaddd ymm3, ymm3, ymmword ptr [{c} + 96]",
            "vmovdqa ymm10, ymm3",
            "vmovdqa ymm11, ymm9",
            "vbroadcasti128 ymm0, xmmword ptr [{c}]",
            "vbroadcasti128 ymm1, xmmword ptr [{k}]",
            "vbroadcasti128 ymm2, xmmword ptr [{k} + 16]",
            "vmovdqa ymm6, ymm0",
            "vmovdqa ymm7, ymm1",
            "vmovdqa ymm8, ymm2",
            "vmovdqa ymm12, ymmword ptr [{c} + 32]",
            "vmovdqa ymm13, ymmword ptr [{c} + 64]",
            ten_str!(two_pairs_double_round!()),
            "vbroadcasti128 ymm4, xmmword ptr [{c}]",
            "vpaddd ymm0, ymm0, ymm4",
            "vpaddd ymm6, ymm6, ymm4",
            "vbroadcasti128 ymm4, xmmword ptr [{k}]",
            "vpaddd ymm1, ymm1, ymm4",
            "vpaddd ymm7, ymm7, ymm4",
            "vbroadcasti128 ymm4, xmmword ptr [{k} + 16]",
            "vpaddd ymm2, ymm2, ymm4",
            "vpaddd ymm8, ymm8, ymm4",
            "vpaddd ymm3, ymm3, ymm10",
            "vpaddd ymm9, ymm9, ymm11",
            "vperm2i128 ymm4, ymm0, ymm1, 0x20",
            "vperm2i128 ymm5, ymm2, ymm3, 0x20",
            "vmovdqu ymmword ptr [{out}], ymm4",
            "vmovdqu ymmword ptr [{out} + 32], ymm5",
            "vperm2i128 ymm4, ymm0, ymm1, 0x31",
            "vperm2i128 ymm5, ymm2, ymm3, 0x31",
            "vmovdqu ymmword ptr [{out} + 64], ymm4",
            "vmovdqu ymmword ptr [{out} + 96], ymm5",
            "vperm2i128 ymm4, ymm6, ymm7, 0x20",
            "vperm2i128 ymm5, ymm8, ymm9, 0x20",
            "vmovdqu ymmword ptr [{out} + 128], ymm4",
            "vmovdqu ymmword ptr [{out} + 160], ymm5",
            "vperm2i128 ymm4, ymm6, ymm7, 0x31",
            "vperm2i128 ymm5, ymm8, ymm9, 0x31",
            "vmovdqu ymmword ptr [{out} + 192], ymm4",
            "vmovdqu ymmword ptr [{out} + 224], ymm5",
            k = in(reg) key.as_ptr(),
            n = in(reg) nonce.as_ptr(),
            ctr = in(reg) u64::from(counter),
            out = in(reg) out.as_mut_ptr(),
            c = in(reg) &PAIR_CONSTS as *const PairConsts,
            t = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _,
            options(nostack),
        );
    }
}

/// Blocks 0 and 1 for the short AEAD path on AVX2: writes the 32-byte Poly1305
/// key (first half of block 0) to `poly_key` and either XORs block 1 directly
/// into `data64` (when `xor_data` is true) or writes block 1 to `block1`.
///
/// # Safety
///
/// The CPU must support AVX2. `poly_key` must be valid for 32 writable bytes,
/// and `block1` must be valid for 64 writable (and, when `XOR_IN_PLACE`,
/// readable) bytes.
#[cfg(any(feature = "std", feature = "ct-probes"))]
#[inline(never)]
#[target_feature(enable = "avx2")]
pub unsafe fn short_pair_aead<const XOR_IN_PLACE: bool>(
    key: &[u8; 32],
    nonce: &[u8; 12],
    poly_key: &mut [u8; 32],
    block1: &mut [u8; 64],
) {
    if XOR_IN_PLACE {
        // SAFETY: the caller guarantees AVX2. `key` is 32 bytes, `nonce` is 12
        // bytes, `poly_key` is 32 writable bytes, `block1` is 64 readable and
        // writable bytes, and `PAIR_CONSTS` is 32-byte aligned static data.
        // Only `ymm0`..`ymm5` are written and all six are declared clobbered;
        // no stack is touched.
        unsafe {
            core::arch::asm!(
                "mov {t:e}, dword ptr [{n}]",
                "shl {t}, 32",
                "vmovq xmm3, {t}",
                "vpinsrq xmm3, xmm3, qword ptr [{n} + 4], 1",
                "vinserti128 ymm3, ymm3, xmm3, 1",
                "vpaddd ymm3, ymm3, ymmword ptr [{c} + 96]",
                "vmovdqa ymm5, ymm3",
                "vbroadcasti128 ymm0, xmmword ptr [{c}]",
                "vbroadcasti128 ymm1, xmmword ptr [{k}]",
                "vbroadcasti128 ymm2, xmmword ptr [{k} + 16]",
                "mov {t:e}, 10",
                "2:",
                pair_double_round!(),
                "dec {t:e}",
                "jnz 2b",
                "vbroadcasti128 ymm4, xmmword ptr [{c}]",
                "vpaddd ymm0, ymm0, ymm4",
                "vbroadcasti128 ymm4, xmmword ptr [{k}]",
                "vpaddd ymm1, ymm1, ymm4",
                "vbroadcasti128 ymm4, xmmword ptr [{k} + 16]",
                "vpaddd ymm2, ymm2, ymm4",
                "vpaddd ymm3, ymm3, ymm5",
                "vmovdqu xmmword ptr [{pk}], xmm0",
                "vmovdqu xmmword ptr [{pk} + 16], xmm1",
                "vperm2i128 ymm4, ymm0, ymm1, 0x31",
                "vperm2i128 ymm5, ymm2, ymm3, 0x31",
                "vpxor ymm4, ymm4, ymmword ptr [{b1}]",
                "vpxor ymm5, ymm5, ymmword ptr [{b1} + 32]",
                "vmovdqu ymmword ptr [{b1}], ymm4",
                "vmovdqu ymmword ptr [{b1} + 32], ymm5",
                k = in(reg) key.as_ptr(),
                n = in(reg) nonce.as_ptr(),
                pk = in(reg) poly_key.as_mut_ptr(),
                b1 = in(reg) block1.as_mut_ptr(),
                c = in(reg) &PAIR_CONSTS as *const PairConsts,
                t = out(reg) _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _,
                out("xmm3") _, out("xmm4") _, out("xmm5") _,
                options(nostack),
            );
        }
    } else {
        // SAFETY: as above; `block1` is 64 writable bytes.
        unsafe {
            core::arch::asm!(
                "mov {t:e}, dword ptr [{n}]",
                "shl {t}, 32",
                "vmovq xmm3, {t}",
                "vpinsrq xmm3, xmm3, qword ptr [{n} + 4], 1",
                "vinserti128 ymm3, ymm3, xmm3, 1",
                "vpaddd ymm3, ymm3, ymmword ptr [{c} + 96]",
                "vmovdqa ymm5, ymm3",
                "vbroadcasti128 ymm0, xmmword ptr [{c}]",
                "vbroadcasti128 ymm1, xmmword ptr [{k}]",
                "vbroadcasti128 ymm2, xmmword ptr [{k} + 16]",
                "mov {t:e}, 10",
                "2:",
                pair_double_round!(),
                "dec {t:e}",
                "jnz 2b",
                "vbroadcasti128 ymm4, xmmword ptr [{c}]",
                "vpaddd ymm0, ymm0, ymm4",
                "vbroadcasti128 ymm4, xmmword ptr [{k}]",
                "vpaddd ymm1, ymm1, ymm4",
                "vbroadcasti128 ymm4, xmmword ptr [{k} + 16]",
                "vpaddd ymm2, ymm2, ymm4",
                "vpaddd ymm3, ymm3, ymm5",
                "vmovdqu xmmword ptr [{pk}], xmm0",
                "vmovdqu xmmword ptr [{pk} + 16], xmm1",
                "vperm2i128 ymm4, ymm0, ymm1, 0x31",
                "vperm2i128 ymm5, ymm2, ymm3, 0x31",
                "vmovdqu ymmword ptr [{b1}], ymm4",
                "vmovdqu ymmword ptr [{b1} + 32], ymm5",
                k = in(reg) key.as_ptr(),
                n = in(reg) nonce.as_ptr(),
                pk = in(reg) poly_key.as_mut_ptr(),
                b1 = in(reg) block1.as_mut_ptr(),
                c = in(reg) &PAIR_CONSTS as *const PairConsts,
                t = out(reg) _,
                out("xmm0") _, out("xmm1") _, out("xmm2") _,
                out("xmm3") _, out("xmm4") _, out("xmm5") _,
                options(nostack),
            );
        }
    }
}

/// Keystream blocks from `counter`, in order, into the front of `out`: 128
/// bytes for [`Pairs::One`], all 256 for [`Pairs::Two`]. The counter of each
/// later block wraps rather than stopping, so a caller that uses fewer blocks
/// than this computes must check its own count, as `xor_keystream` does.
///
/// For the short messages the eight-block kernel is too wide for: an AEAD
/// takes its Poly1305 key from block 0 and the first three blocks of message
/// keystream from the same call.
///
/// # Safety
///
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
pub unsafe fn short_blocks(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    pairs: Pairs,
    out: &mut [u8; 256],
) {
    match pairs {
        Pairs::One => {
            if let Some(first) = out.first_chunk_mut::<128>() {
                // SAFETY: AVX2, as the caller guarantees.
                unsafe { pair(key, nonce, counter, first) };
            }
        }
        // SAFETY: AVX2, as the caller guarantees.
        Pairs::Two => unsafe { two_pairs(key, nonce, counter, out) },
    }
}
