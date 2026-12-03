//! Sixteen-block-at-a-time ChaCha20, on AVX-512F.
//!
//! # The layout
//!
//! The AVX2 kernel's, widened: sixteen `zmm` registers, one per state word,
//! each holding that word for sixteen blocks, so every quarter-round is
//! elementwise and no shuffle appears in the twenty rounds. AVX-512 adds two
//! things that matter here. `vprold` rotates in one instruction, where AVX2
//! needs a byte shuffle or two shifts and an or. And the quarter-round needs
//! no temporary at all -- each step is `a += b`, `d ^= a`, `d <<<= n` in
//! place -- so the whole state fits in `zmm0`..`zmm15` with nothing spilled.
//!
//! At the end the by-word registers become by-block output with two
//! transposes in registers: a 4x4 transpose of 32-bit words inside each
//! 128-bit lane (`vpunpck*`), then a 4x4 transpose of 128-bit lanes
//! (`vshufi32x4`). Each transpose needs two registers beyond its inputs, and
//! the state fills all sixteen, so two state words wait in a 192-byte scratch
//! buffer while the first three word groups are transposed, and two finished
//! registers wait there while the last group is. The assembly wipes that
//! buffer itself before it returns. (It used to park all sixteen words in a
//! 1 KiB buffer between the transposes, and wipe it, for every group.)
//!
//! The starting state is read as sixteen words and broadcast on load, rather
//! than kept as sixteen 64-byte rows: the rows would be 1 KiB of key material
//! to build and wipe for every message.
//!
//! # Why `asm!`
//!
//! As in `gcm_x86`: the AVX-512 intrinsics were stabilised in Rust 1.89 and
//! this workspace promises 1.87, which cannot even name a `zmm` register as an
//! operand. So each group is one self-contained `asm!` block that names
//! `zmm0`..`zmm15` itself, declares all of them clobbered, and passes
//! everything through memory, inlined into a function that is never inlined.
//! The twenty rounds are unrolled in the text and the block has no branch;
//! the loop over a message's groups is Rust's, around it.
//!
//! # Trusting it
//!
//! `chacha::tests::the_wide_keystreams_match_the_block_function` compares it
//! with the one-block function, which the RFC 8439 vectors do validate, at
//! every length from 0 to 2100 bytes and at several counters, on unaligned
//! buffers, checking the bytes either side are untouched. The RFC vectors
//! alone are shorter than one group and never reach this code.
//!
//! # Constant-time properties
//!
//! Adds, xors, fixed rotations, broadcasts and fixed shuffles; no branch on a
//! value and no data-dependent address. The loop over groups runs once per
//! kilobyte of message, which is public. `ct_chacha20_zmm_group` (one block)
//! and `ct_chacha20_zmm_groups2` (the loop twice) in `scripts/ct-audit` hold
//! the compiled code to that.
//!
//! # Safety
//!
//! [`groups`] is the only unsafe entry: the CPU must have AVX-512F, which
//! `chacha::zmm_available` establishes, and the slice it is given is a whole
//! number of groups, so every address the assembly forms is inside it, the
//! starting state, or its own scratch.

use core::arch::asm;

use ic_core::Zeroize;

/// Blocks produced per call.
pub const LANES: usize = 16;

/// Bytes produced per call.
pub const STRIDE: usize = LANES * 64;

/// The sixteen words of the starting state, for the block at `counter`.
///
/// The kernel broadcasts each to all sixteen lanes as it loads it, but the
/// counter, which [`groups`] takes as an argument and steps itself, adding
/// each lane's number with wrapping (the caller has already established that
/// the counters it will use fit; see `xor_keystream`). Holds the key, so it
/// is wiped on drop.
#[repr(C, align(64))]
pub struct Start([u32; 16]);

impl Start {
    /// An all-zero state, to be filled in place by [`Start::fill`].
    ///
    /// The state is built where it will live, never returned by value once
    /// it holds the key: a by-value return left a copy of the key words in a
    /// stack temporary of the caller's frame, outside this type's wipe.
    pub fn zeroed() -> Start {
        Start([0u32; 16])
    }

    /// Write the state for sixteen blocks from `counter` into `self`.
    pub fn fill(&mut self, key: &[u8; 32], nonce: &[u8; 12], counter: u32) {
        self.0[..4].copy_from_slice(&super::SIGMA);
        for i in 0..8 {
            self.0[4 + i] =
                u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
        }
        self.0[12] = counter;
        for i in 0..3 {
            self.0[13 + i] = u32::from_le_bytes([
                nonce[i * 4],
                nonce[i * 4 + 1],
                nonce[i * 4 + 2],
                nonce[i * 4 + 3],
            ]);
        }
    }
}

impl Drop for Start {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// What each lane adds to the group's counter: `0, 1, ..., 15` for a run of
/// sixteen consecutive blocks, or any sixteen counters for one group of
/// blocks that are not consecutive (see [`scattered`]). Counters are public.
#[repr(C, align(64))]
pub struct LaneOffsets(pub [u32; 16]);

static LANE_OFFSETS: LaneOffsets =
    LaneOffsets([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);

/// Two parked registers, and the group's counter for the broadcasts: on the
/// stack of [`run`], and wiped by each [`block`] before it ends.
#[repr(C, align(64))]
struct Scratch([u8; 192]);

/// One step of four quarter-rounds, interleaved instruction by instruction so
/// that four independent chains are in flight. Each tuple is `(a, b, c, d)`.
macro_rules! qr4 {
    ($(($a:literal, $b:literal, $c:literal, $d:literal)),*) => {
        concat!(
            $("vpaddd zmm", $a, ", zmm", $a, ", zmm", $b, "\n",)*
            $("vpxord zmm", $d, ", zmm", $d, ", zmm", $a, "\n",)*
            $("vprold zmm", $d, ", zmm", $d, ", 16\n",)*
            $("vpaddd zmm", $c, ", zmm", $c, ", zmm", $d, "\n",)*
            $("vpxord zmm", $b, ", zmm", $b, ", zmm", $c, "\n",)*
            $("vprold zmm", $b, ", zmm", $b, ", 12\n",)*
            $("vpaddd zmm", $a, ", zmm", $a, ", zmm", $b, "\n",)*
            $("vpxord zmm", $d, ", zmm", $d, ", zmm", $a, "\n",)*
            $("vprold zmm", $d, ", zmm", $d, ", 8\n",)*
            $("vpaddd zmm", $c, ", zmm", $c, ", zmm", $d, "\n",)*
            $("vpxord zmm", $b, ", zmm", $b, ", zmm", $c, "\n",)*
            $("vprold zmm", $b, ", zmm", $b, ", 7\n",)*
        )
    };
}

/// A column round and a diagonal round.
macro_rules! double_round {
    () => {
        concat!(
            qr4!((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)),
            qr4!((0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)),
        )
    };
}

/// Load the starting state, word `w` broadcast into `zmm{w}`; the counter
/// word is the group's, from the scratch, with each lane's offset added.
macro_rules! load_start {
    ($($w:literal),*) => {
        concat!(
            $("vpbroadcastd zmm", $w, ", dword ptr [{s} + ", $w, " * 4]\n",)*
            "vpbroadcastd zmm12, dword ptr [{k} + 128]\n",
            "vpbroadcastd zmm13, dword ptr [{s} + 52]\n",
            "vpbroadcastd zmm14, dword ptr [{s} + 56]\n",
            "vpbroadcastd zmm15, dword ptr [{s} + 60]\n",
            "vpaddd zmm12, zmm12, zmmword ptr [{o}]\n",
        )
    };
}

/// Add the starting state back to words `w..`.
macro_rules! feed_forward {
    ($($w:literal),*) => {
        concat!($("vpaddd zmm", $w, ", zmm", $w, ", dword ptr [{s} + ", $w, " * 4] {{1to16}}\n",)*)
    };
}

/// The 4x4 transpose of 32-bit words in each 128-bit lane, of the four word
/// registers `a, b, c, d`, through the free registers `t, u`. Afterwards lane
/// `q` of the register named in position `e` of `a, t, c, d` holds the four
/// words of block `4q + e`, and `b` and `u` are free.
macro_rules! transpose_words {
    ($a:literal, $b:literal, $c:literal, $d:literal, $t:literal, $u:literal) => {
        concat!(
            "vpunpckldq zmm",
            $t,
            ", zmm",
            $a,
            ", zmm",
            $b,
            "\n",
            "vpunpckhdq zmm",
            $b,
            ", zmm",
            $a,
            ", zmm",
            $b,
            "\n",
            "vpunpckldq zmm",
            $u,
            ", zmm",
            $c,
            ", zmm",
            $d,
            "\n",
            "vpunpckhdq zmm",
            $d,
            ", zmm",
            $c,
            ", zmm",
            $d,
            "\n",
            "vpunpcklqdq zmm",
            $a,
            ", zmm",
            $t,
            ", zmm",
            $u,
            "\n",
            "vpunpckhqdq zmm",
            $t,
            ", zmm",
            $t,
            ", zmm",
            $u,
            "\n",
            "vpunpcklqdq zmm",
            $c,
            ", zmm",
            $b,
            ", zmm",
            $d,
            "\n",
            "vpunpckhqdq zmm",
            $d,
            ", zmm",
            $b,
            ", zmm",
            $d,
            "\n",
        )
    };
}

/// Blocks `e`, `4 + e`, `8 + e` and `12 + e`, from the registers holding them
/// for word groups `0..4` (`a, b, c, d`): gather lane `q` of each into block
/// `4q + e`, through the free registers `t, u`, xor them into the data and
/// store. Leaves all six registers free.
macro_rules! transpose_lanes_xor {
    ($e:literal, $a:literal, $b:literal, $c:literal, $d:literal, $t:literal, $u:literal) => {
        concat!(
            // [A0 A1 B0 B1], [A2 A3 B2 B3], [C0 C1 D0 D1], [C2 C3 D2 D3].
            "vshufi32x4 zmm",
            $t,
            ", zmm",
            $a,
            ", zmm",
            $b,
            ", 0x44\n",
            "vshufi32x4 zmm",
            $a,
            ", zmm",
            $a,
            ", zmm",
            $b,
            ", 0xee\n",
            "vshufi32x4 zmm",
            $u,
            ", zmm",
            $c,
            ", zmm",
            $d,
            ", 0x44\n",
            "vshufi32x4 zmm",
            $c,
            ", zmm",
            $c,
            ", zmm",
            $d,
            ", 0xee\n",
            // [Aq Bq Cq Dq]: block 4q + e.
            "vshufi32x4 zmm",
            $b,
            ", zmm",
            $t,
            ", zmm",
            $u,
            ", 0x88\n",
            "vshufi32x4 zmm",
            $d,
            ", zmm",
            $t,
            ", zmm",
            $u,
            ", 0xdd\n",
            "vshufi32x4 zmm",
            $t,
            ", zmm",
            $a,
            ", zmm",
            $c,
            ", 0x88\n",
            "vshufi32x4 zmm",
            $u,
            ", zmm",
            $a,
            ", zmm",
            $c,
            ", 0xdd\n",
            "vpxord zmm",
            $b,
            ", zmm",
            $b,
            ", zmmword ptr [{p} + ",
            $e,
            " * 64]\n",
            "vpxord zmm",
            $d,
            ", zmm",
            $d,
            ", zmmword ptr [{p} + 256 + ",
            $e,
            " * 64]\n",
            "vpxord zmm",
            $t,
            ", zmm",
            $t,
            ", zmmword ptr [{p} + 512 + ",
            $e,
            " * 64]\n",
            "vpxord zmm",
            $u,
            ", zmm",
            $u,
            ", zmmword ptr [{p} + 768 + ",
            $e,
            " * 64]\n",
            "vmovdqu64 zmmword ptr [{p} + ",
            $e,
            " * 64], zmm",
            $b,
            "\n",
            "vmovdqu64 zmmword ptr [{p} + 256 + ",
            $e,
            " * 64], zmm",
            $d,
            "\n",
            "vmovdqu64 zmmword ptr [{p} + 512 + ",
            $e,
            " * 64], zmm",
            $t,
            "\n",
            "vmovdqu64 zmmword ptr [{p} + 768 + ",
            $e,
            " * 64], zmm",
            $u,
            "\n",
        )
    };
}

/// One group: the twenty rounds on the state for the counter at `[{k} +
/// 128]`, then the keystream out through the two transposes into the 1 KiB
/// at `{p}`.
///
/// Register by register: the rounds leave word `w` in `zmm{w}`. Words 14 and
/// 15 are parked, freeing two registers for the transposes of words 0..3,
/// 4..7 and 8..11, each of which frees two more for the next. Then words 14
/// and 15 come back, the first group's results for blocks `4q + 2` and `4q +
/// 3` take their place in the scratch, and words 12..15 are transposed. The
/// comments name, for blocks `4q + e`, the register holding word group `g`.
macro_rules! one_group {
    () => {
        concat!(
            load_start!(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            double_round!(),
            "vmovdqa64 zmmword ptr [{k}], zmm14\n",
            "vmovdqa64 zmmword ptr [{k} + 64], zmm15\n",
            feed_forward!(0, 1, 2, 3),
            // Group 0: e = 0..3 in zmm0, zmm14, zmm2, zmm3; zmm1, zmm15 free.
            transpose_words!(0, 1, 2, 3, 14, 15),
            feed_forward!(4, 5, 6, 7),
            // Group 1: zmm4, zmm1, zmm6, zmm7; zmm5, zmm15 free.
            transpose_words!(4, 5, 6, 7, 1, 15),
            feed_forward!(8, 9, 10, 11),
            // Group 2: zmm8, zmm5, zmm10, zmm11; zmm9, zmm15 free.
            transpose_words!(8, 9, 10, 11, 5, 15),
            // Words 14 and 15 back, group 0's e = 2, 3 parked in their place.
            "vmovdqa64 zmm9, zmmword ptr [{k}]\n",
            "vmovdqa64 zmm15, zmmword ptr [{k} + 64]\n",
            "vmovdqa64 zmmword ptr [{k}], zmm2\n",
            "vmovdqa64 zmmword ptr [{k} + 64], zmm3\n",
            "vpaddd zmm12, zmm12, dword ptr [{k} + 128] {{1to16}}\n",
            "vpaddd zmm12, zmm12, zmmword ptr [{o}]\n",
            "vpaddd zmm13, zmm13, dword ptr [{s} + 52] {{1to16}}\n",
            "vpaddd zmm9, zmm9, dword ptr [{s} + 56] {{1to16}}\n",
            "vpaddd zmm15, zmm15, dword ptr [{s} + 60] {{1to16}}\n",
            // Group 3: zmm12, zmm2, zmm9, zmm15; zmm13, zmm3 free.
            transpose_words!(12, 13, 9, 15, 2, 3),
            transpose_lanes_xor!(0, 0, 4, 8, 12, 3, 13),
            transpose_lanes_xor!(1, 14, 1, 5, 2, 3, 13),
            "vmovdqa64 zmm0, zmmword ptr [{k}]\n",
            "vmovdqa64 zmm4, zmmword ptr [{k} + 64]\n",
            transpose_lanes_xor!(2, 0, 6, 10, 9, 3, 13),
            transpose_lanes_xor!(3, 4, 7, 11, 15, 3, 13),
        )
    };
}

/// XOR `data`, a whole number of groups, with the keystream from the block at
/// `counter` on, `start`'s key and nonce.
///
/// # Safety
///
/// The CPU must support AVX-512F. `data.len()` must be a nonzero multiple of
/// [`STRIDE`].
pub unsafe fn groups(start: &Start, counter: u32, data: &mut [u8]) {
    // SAFETY: as the caller guarantees.
    unsafe { run(start, counter, &LANE_OFFSETS, data) }
}

/// XOR the 1 KiB `data` with sixteen blocks of keystream at the counters
/// `lanes` names, block `i` of `data` with the block at `lanes.0[i]`.
///
/// The AEAD's Poly1305 key (block 0) and its message's last blocks are not
/// consecutive, and this computes them in one group.
///
/// # Safety
///
/// The CPU must support AVX-512F.
pub unsafe fn scattered(start: &Start, lanes: &LaneOffsets, data: &mut [u8; STRIDE]) {
    // SAFETY: as the caller guarantees; `data` is one group.
    unsafe { run(start, 0, lanes, data) }
}

/// [`groups`], with lane `i` of each group at `counter + offsets.0[i]`.
///
/// The loop over groups is here, in Rust, and runs [`block`] once per
/// group: its count is the message's, `data.len() / STRIDE`, which is
/// public. Whatever is not a whole group is left to the caller; nothing
/// here sees a partial one.
///
/// # Safety
///
/// As [`groups`].
#[inline(never)]
unsafe fn run(start: &Start, counter: u32, offsets: &LaneOffsets, data: &mut [u8]) {
    debug_assert!(data.len().is_multiple_of(STRIDE));
    // One scratch buffer for every group. Uninitialised: each block writes
    // every byte of it before it reads one, and zeroes it before it ends.
    let mut scratch = core::mem::MaybeUninit::<Scratch>::uninit();
    let k = scratch.as_mut_ptr() as *mut u8;
    for (i, chunk) in data.chunks_exact_mut(STRIDE).enumerate() {
        let c = counter.wrapping_add((i * LANES) as u32);
        // SAFETY: AVX-512F, as the caller guarantees; `chunk` is one whole
        // group and `k` the 64-byte aligned 192-byte scratch.
        unsafe { block(start, c, offsets, chunk.as_mut_ptr(), k) }
    }
}

/// One group: XOR the 1 KiB at `p` with sixteen blocks of keystream under
/// `start`'s key and nonce, block `i` of the group (bytes `64 i` to
/// `64 i + 63` at `p`) with the block whose counter is
/// `counter + offsets.0[i]` (a 32-bit wrapping add). The offsets select
/// counters only; where each block goes in the data is fixed. The block is
/// straight-line: no branch, no loop, so a proof of it covers every message
/// length, which [`run`]'s loop composes from it.
///
/// # Safety
///
/// - The CPU must support AVX-512F.
/// - `p` must be valid for reads and writes of [`STRIDE`] bytes; it needs no
///   alignment.
/// - `offsets` is read through its pointer, one 64-byte aligned load. It may
///   hold any sixteen `u32`s: they are counters, not addresses, so no value
///   is out of range. They must be public, as every caller's are: the
///   consecutive case is exactly `0, 1, ..., 15` ([`groups`]), and the AEAD's
///   scattered group is `0, b, b + 1, ..., b + 14` with `counter` 0, `b` from
///   the message length. Lanes whose counters repeat produce the same
///   keystream; the callers use distinct ones.
/// - `k` must point to 192 writable bytes, 64-byte aligned, not overlapping
///   `p`'s group, `start` or `offsets`. The block writes it before reading it
///   and leaves it zeroed.
#[inline(always)]
unsafe fn block(start: &Start, counter: u32, offsets: &LaneOffsets, p: *mut u8, k: *mut u8) {
    // SAFETY: the caller has established AVX-512F, that `p` is one group,
    // read and written unaligned, and that `k` is the scratch. The other
    // addresses are `start` (64 bytes) and `offsets`, 64-byte aligned, plus
    // constants below their sizes. The block uses `zmm0`..`zmm15` only and
    // declares all sixteen clobbered (an `xmm` clobber covers the whole
    // register), so on Windows the callee-saved `xmm6`..`xmm15` are saved by
    // the enclosing function's prologue. It ends with `vzeroall`, which
    // clears every register it used, and then overwrites the scratch with
    // zeros, so no keystream or counter is left behind in either. It pushes
    // nothing and has no branch; it writes no flags, but they are declared
    // clobbered all the same by leaving out `preserves_flags`.
    // `zmm16`..`zmm31` and the mask registers are not used, and the
    // enclosing functions ([`run`] and the probes) are never inlined, so no
    // caller value can be live in them across it.
    unsafe {
        asm!(
            "mov dword ptr [{k} + 128], {c:e}",
            one_group!(),
            "vzeroall",
            "vmovdqa64 zmmword ptr [{k}], zmm0",
            "vmovdqa64 zmmword ptr [{k} + 64], zmm0",
            "vmovdqa64 zmmword ptr [{k} + 128], zmm0",
            s = in(reg) start.0.as_ptr(),
            o = in(reg) offsets.0.as_ptr(),
            k = in(reg) k,
            c = in(reg) counter,
            p = in(reg) p,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// XOR one group of `data` with the keystream for the sixteen blocks
/// `start` describes: [`block`] once.
///
/// # Safety
///
/// The CPU must support AVX-512F.
#[cfg(feature = "ct-probes")]
#[inline(always)]
pub unsafe fn group(start: &Start, data: &mut [u8; STRIDE]) {
    let mut scratch = core::mem::MaybeUninit::<Scratch>::uninit();
    // SAFETY: as the caller guarantees; `data` is one group and `scratch`
    // the block's.
    unsafe {
        block(
            start,
            start.0[12],
            &LANE_OFFSETS,
            data.as_mut_ptr(),
            scratch.as_mut_ptr() as *mut u8,
        )
    }
}

/// XOR two groups of `data` with the keystream for the thirty-two blocks
/// from `start`'s counter: [`run`]'s loop, twice -- the counter's step and
/// the pointer's advance between groups, in the compiled Rust around two
/// [`block`]s.
///
/// # Safety
///
/// The CPU must support AVX-512F.
#[cfg(feature = "ct-probes")]
#[inline(always)]
pub unsafe fn groups2(start: &Start, data: &mut [u8; 2 * STRIDE]) {
    let mut scratch = core::mem::MaybeUninit::<Scratch>::uninit();
    let k = scratch.as_mut_ptr() as *mut u8;
    for (i, chunk) in data.chunks_exact_mut(STRIDE).enumerate() {
        let c = start.0[12].wrapping_add((i * LANES) as u32);
        // SAFETY: as the caller guarantees; `chunk` is one group.
        unsafe { block(start, c, &LANE_OFFSETS, chunk.as_mut_ptr(), k) }
    }
}
