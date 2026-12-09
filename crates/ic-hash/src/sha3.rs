//! FIPS 202 SHA-3 and SHAKE, built on the Keccak-f[1600] permutation.

// The infallible traits: the refusing `Digest` and `Xof` are implemented for
// these types by ic-core, over the ones written here.
use ic_core::traits::internal::{Digest, Xof};
use ic_core::traits::{Algorithm, SelfTest};
use ic_core::{ensure, Result, Zeroize};

const ROUNDS: usize = 24;

const RC: [u64; ROUNDS] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rotation amounts for rho, in lane-cycle order.
///
/// Only the tests use these now: `keccak_f1600` has the rotations written out.
/// They are kept because they, with `PI`, are the compact statement of what rho
/// and pi do, and `rho_and_pi_agree_with_the_lane_cycle` checks the written-out
/// form against them rather than against a stored answer.
#[cfg(test)]
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

/// Lane-cycle order for pi. See [`RHO`].
#[cfg(test)]
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// The Keccak-f[1600] permutation over a 25-lane state.
///
/// Straight-line rather than table-driven. The rho and pi steps used to walk
/// the lane cycle one position at a time, carrying a lane through a
/// twenty-four step chain of load, rotate and scattered store -- each
/// iteration waiting on the one before it, for no reason other than that the
/// cycle is a convenient way to write the permutation down. The rotations do
/// not depend on each other, so they are written out and the scheduler is free
/// to overlap them.
///
/// Theta's D is folded into the same expressions. The lanes had been xored
/// with it in a pass of their own, written back to the state, and read out
/// again by rho; applying it where rho reads removes a pass over all
/// twenty-five lanes per round.
///
/// The assignments below were generated from RHO and PI rather than
/// transcribed, and `rho_and_pi_agree_with_the_lane_cycle` checks them against
/// the cycle walk this replaced. Those tables are kept, under `cfg(test)`, so
/// the compact statement of what rho and pi do stays in the file and stays
/// checked against the version that runs.
#[allow(unsafe_code)]
fn keccak_f1600(a: &mut [u64; 25]) {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if bmi() {
        // SAFETY: `bmi()` is exactly the feature test `keccak_f1600_bmi`
        // requires.
        unsafe { keccak_f1600_bmi(a) };
        return;
    }
    keccak_f1600_body(a);
}

/// [`keccak_f1600_body`], compiled for BMI1 and BMI2.
///
/// The same source; only the instructions differ. Baseline x86-64 has no
/// and-not, so chi's `!b & c` is a copy, a not and an and, and every
/// rotation overwrites its input, so one that is still needed is copied
/// first. BMI1's `andn` and BMI2's `rorx` take a separate destination and
/// remove those copies.
///
/// # Safety
///
/// The CPU must support BMI1 and BMI2.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[target_feature(enable = "bmi1,bmi2")]
#[allow(unsafe_code)]
unsafe fn keccak_f1600_bmi(a: &mut [u64; 25]) {
    keccak_f1600_body(a);
}

/// Whether this CPU has BMI1 and BMI2, asked once.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn bmi() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let have =
                std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

///
/// Chi is computed on a state with six lanes held complemented (lane
/// complementing, from the Keccak team's implementation overview). Chi's
/// `!b & c` costs a NOT on every lane on a CPU without an and-not instruction,
/// which baseline x86-64 is; with the six lanes complemented, De Morgan turns
/// four of each plane's five into `b | c` or `b & c` on lanes whose complement
/// is already what the formula wants, and theta, rho, pi and iota are
/// unaffected, since complementing commutes with xor and rotation. The six
/// lanes are flipped on entry and back on exit, twelve NOTs against the 480
/// saved. About 10% on Zen 5, measured A/B in one process with
/// `permutation_ab`; `rho_and_pi_agree_with_the_lane_cycle` checks the result
/// against the textbook chi on 2,000 arbitrary states.
#[inline(always)]
fn keccak_f1600_body(a: &mut [u64; 25]) {
    complement(a);
    for round in RC.iter().take(ROUNDS) {
        // theta
        let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        let d = [
            c4 ^ c1.rotate_left(1),
            c0 ^ c2.rotate_left(1),
            c1 ^ c3.rotate_left(1),
            c2 ^ c4.rotate_left(1),
            c3 ^ c0.rotate_left(1),
        ];

        // rho and pi, with theta's D applied as each lane is read
        let mut b = [0u64; 25];
        b[0] = a[0] ^ d[0];
        b[1] = (a[6] ^ d[1]).rotate_left(44);
        b[2] = (a[12] ^ d[2]).rotate_left(43);
        b[3] = (a[18] ^ d[3]).rotate_left(21);
        b[4] = (a[24] ^ d[4]).rotate_left(14);
        b[5] = (a[3] ^ d[3]).rotate_left(28);
        b[6] = (a[9] ^ d[4]).rotate_left(20);
        b[7] = (a[10] ^ d[0]).rotate_left(3);
        b[8] = (a[16] ^ d[1]).rotate_left(45);
        b[9] = (a[22] ^ d[2]).rotate_left(61);
        b[10] = (a[1] ^ d[1]).rotate_left(1);
        b[11] = (a[7] ^ d[2]).rotate_left(6);
        b[12] = (a[13] ^ d[3]).rotate_left(25);
        b[13] = (a[19] ^ d[4]).rotate_left(8);
        b[14] = (a[20] ^ d[0]).rotate_left(18);
        b[15] = (a[4] ^ d[4]).rotate_left(27);
        b[16] = (a[5] ^ d[0]).rotate_left(36);
        b[17] = (a[11] ^ d[1]).rotate_left(10);
        b[18] = (a[17] ^ d[2]).rotate_left(15);
        b[19] = (a[23] ^ d[3]).rotate_left(56);
        b[20] = (a[2] ^ d[2]).rotate_left(62);
        b[21] = (a[8] ^ d[3]).rotate_left(55);
        b[22] = (a[14] ^ d[4]).rotate_left(39);
        b[23] = (a[15] ^ d[0]).rotate_left(41);
        b[24] = (a[21] ^ d[1]).rotate_left(2);

        // chi, on the complemented lanes: one NOT per plane instead of five.
        a[0] = b[0] ^ (b[1] | b[2]);
        a[1] = b[1] ^ (!b[2] | b[3]);
        a[2] = b[2] ^ (b[3] & b[4]);
        a[3] = b[3] ^ (b[4] | b[0]);
        a[4] = b[4] ^ (b[0] & b[1]);
        a[5] = b[5] ^ (b[6] | b[7]);
        a[6] = b[6] ^ (b[7] & b[8]);
        a[7] = b[7] ^ (b[8] | !b[9]);
        a[8] = b[8] ^ (b[9] | b[5]);
        a[9] = b[9] ^ (b[5] & b[6]);
        a[10] = b[10] ^ (b[11] | b[12]);
        a[11] = b[11] ^ (b[12] & b[13]);
        a[12] = b[12] ^ (!b[13] & b[14]);
        a[13] = !b[13] ^ (b[14] | b[10]);
        a[14] = b[14] ^ (b[10] & b[11]);
        a[15] = b[15] ^ (b[16] & b[17]);
        a[16] = b[16] ^ (b[17] | b[18]);
        a[17] = b[17] ^ (!b[18] | b[19]);
        a[18] = !b[18] ^ (b[19] & b[15]);
        a[19] = b[19] ^ (b[15] | b[16]);
        a[20] = b[20] ^ (!b[21] & b[22]);
        a[21] = !b[21] ^ (b[22] | b[23]);
        a[22] = b[22] ^ (b[23] & b[24]);
        a[23] = b[23] ^ (b[24] | b[20]);
        a[24] = b[24] ^ (b[20] & b[21]);

        // iota
        a[0] ^= *round;
    }
    complement(a);
}

/// The lanes the permutation holds complemented: the "bebigokimisa" pattern
/// of the Keccak team's implementation overview (section 2.2): lanes
/// `(x, y)` = (1,0), (2,0), (3,1), (2,2), (2,3) and (0,4), at index `x + 5y`.
const COMPLEMENTED: [usize; 6] = [1, 2, 8, 12, 17, 20];

/// Flip the [`COMPLEMENTED`] lanes, entering or leaving the permutation.
#[inline(always)]
fn complement(a: &mut [u64; 25]) {
    for i in COMPLEMENTED {
        a[i] = !a[i];
    }
}

/// A sponge over Keccak-f[1600] with a configurable rate and domain separator.
#[derive(Clone)]
pub(crate) struct Sponge {
    state: [u64; 25],
    rate: usize,
    pos: usize,
    pad: u8,
}

impl Sponge {
    pub(crate) const fn new(rate: usize, pad: u8) -> Self {
        Self {
            state: [0u64; 25],
            rate,
            pos: 0,
            pad,
        }
    }

    /// Absorb a whole block at a time where the input allows it.
    ///
    /// This used to walk the input byte by byte, and a byte cost a division, a
    /// remainder, a shift and a read-modify-write of the state. At the SHA3-256
    /// rate that is 136 trips round the loop to feed one permutation -- about
    /// as much work as the permutation itself, so roughly half of hashing was
    /// spent getting the bytes into the state rather than mixing them.
    ///
    /// A block-aligned run is now xored a lane at a time, which is 17 of those
    /// operations instead of 136. A partial path stays for whatever
    /// straddles the ends, since callers may hand over any lengths they like
    /// and the result must not depend on how the input was split up.
    pub(crate) fn absorb(&mut self, mut data: &[u8]) {
        // Every SHA-3 and SHAKE rate is a whole number of lanes, but the
        // sponge takes the rate as a parameter, so the fast path checks rather
        // than assumes. A rate that is not lane-aligned takes the partial-block
        // path below for everything.
        let lane_aligned = self.rate.is_multiple_of(8);

        while !data.is_empty() {
            if lane_aligned && self.pos == 0 && data.len() >= self.rate {
                let (block, rest) = data.split_at(self.rate);
                for (lane, chunk) in self.state.iter_mut().zip(block.chunks_exact(8)) {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(chunk);
                    *lane ^= u64::from_le_bytes(b);
                }
                keccak_f1600(&mut self.state);
                data = rest;
                continue;
            }

            // A partial block: up to the end of the rate or of the input,
            // whichever comes first, xored in through the byte view of the
            // lanes it touches.
            let take = (self.rate - self.pos).min(data.len());
            xor_bytes_into(&mut self.state, self.pos, &data[..take]);
            self.pos += take;
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            data = &data[take..];
        }
    }

    pub(crate) fn finish(&mut self) {
        let lane = self.pos / 8;
        let shift = 8 * (self.pos % 8);
        self.state[lane] ^= (self.pad as u64) << shift;
        let last = self.rate - 1;
        self.state[last / 8] ^= 0x80u64 << (8 * (last % 8));
        keccak_f1600(&mut self.state);
        self.pos = 0;
    }

    /// Squeeze `out.len()` bytes, continuing from wherever the last call
    /// stopped.
    ///
    /// This used to produce one byte per trip round the loop, each costing a
    /// division, a remainder and a shift -- for ML-KEM's matrix sampling,
    /// which squeezes three blocks per polynomial, about as much time as the
    /// permutations that made the bytes. It now copies whole lanes, and the
    /// byte-wise form survives only for the partial lanes at either end.
    pub(crate) fn squeeze(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            let (now, rest) = out.split_at_mut(take);
            copy_bytes_from(&self.state, self.pos, now);
            self.pos += take;
            out = rest;
        }
    }
}

/// Xor `data` into the little-endian byte view of `state`, starting at byte
/// `start`. The caller keeps `start + data.len()` within the state.
///
/// Whole lanes go across as fixed eight-byte loads, with only the partial
/// lanes at either end handled a byte at a time: copying every lane as a
/// variable-length slice turns each partial-block absorb into a chain of
/// `memcpy` calls, which dominates short SHA-3 and SHAKE inputs.
#[inline]
fn xor_bytes_into(state: &mut [u64; 25], start: usize, data: &[u8]) {
    let mut pos = start;
    let mut at = 0;
    while !pos.is_multiple_of(8) && at < data.len() {
        state[pos / 8] ^= (data[at] as u64) << (8 * (pos % 8));
        pos += 1;
        at += 1;
    }
    let mut lane = pos / 8;
    let mut chunks = data[at..].chunks_exact(8);
    for chunk in &mut chunks {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        state[lane] ^= u64::from_le_bytes(b);
        lane += 1;
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (k, &byte) in rem.iter().enumerate() {
            tail |= (byte as u64) << (8 * k);
        }
        state[lane] ^= tail;
    }
}

/// Absorb `data` into a fresh zeroed Keccak state with compile-time `RATE`
/// (a multiple of 8, at most 200) and domain separator `PAD`, apply `pad10*1`,
/// and run the final permutation.
///
/// Shared by the one-shot `Digest::digest` and `Xof::xof_unchecked` paths so
/// they pay neither `Sponge` struct bookkeeping nor a by-value move of the
/// 200-byte state on finalization.
#[inline]
fn sponge_absorb_pad<const RATE: usize, const PAD: u8>(state: &mut [u64; 25], data: &[u8]) {
    const {
        assert!(RATE.is_multiple_of(8) && RATE > 0 && RATE <= 200);
    }
    let rate_lanes = RATE / 8;
    let mut chunks = data.chunks_exact(RATE);
    for block in &mut chunks {
        for (lane, word) in state[..rate_lanes].iter_mut().zip(block.chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(word);
            *lane ^= u64::from_le_bytes(b);
        }
        keccak_f1600(state);
    }

    let rem = chunks.remainder();
    let mut word_chunks = rem.chunks_exact(8);
    let mut lane = 0usize;
    for word in &mut word_chunks {
        let mut b = [0u8; 8];
        b.copy_from_slice(word);
        state[lane] ^= u64::from_le_bytes(b);
        lane += 1;
    }
    let tail = word_chunks.remainder();
    let mut last_word = (PAD as u64) << (8 * tail.len());
    for (k, &byte) in tail.iter().enumerate() {
        last_word |= (byte as u64) << (8 * k);
    }
    state[lane] ^= last_word;
    state[rate_lanes - 1] ^= 0x80u64 << 56;
    keccak_f1600(state);
}

/// Copy `out.len()` little-endian bytes from the start of `state` (`out.len() <= 200`).
#[inline(always)]
fn copy_lanes_from_zero(state: &[u64; 25], out: &mut [u8]) {
    let mut chunks = out.chunks_exact_mut(8);
    let mut lane = 0usize;
    for chunk in &mut chunks {
        chunk.copy_from_slice(&state[lane].to_le_bytes());
        lane += 1;
    }
    for (k, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b = (state[lane] >> (8 * k)) as u8;
    }
}

/// Copy the little-endian byte view of `state`, from byte `start`, into `out`.
fn copy_bytes_from(state: &[u64; 25], start: usize, out: &mut [u8]) {
    copy_words_out(|w| state[w], start, out);
}

/// Copy the little-endian bytes of a run of 64-bit words, from byte `start`,
/// into `out`, where `word(w)` is word `w`.
///
/// Whole words go across as fixed eight-byte copies, and only the partial
/// words at either end a byte at a time. Copying every word as a slice of
/// whatever length remained made each one a call to `memcpy`, which cost as
/// much as the permutation that produced the bytes.
#[inline]
fn copy_words_out(word: impl Fn(usize) -> u64, start: usize, out: &mut [u8]) {
    let mut pos = start;
    let mut at = 0;
    while !pos.is_multiple_of(8) && at < out.len() {
        out[at] = (word(pos / 8) >> (8 * (pos % 8))) as u8;
        pos += 1;
        at += 1;
    }
    let mut chunks = out[at..].chunks_exact_mut(8);
    for chunk in &mut chunks {
        chunk.copy_from_slice(&word(pos / 8).to_le_bytes());
        pos += 8;
    }
    for (k, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b = (word(pos / 8) >> (8 * k)) as u8;
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        self.state.zeroize();
    }
}

macro_rules! sha3_hash {
    ($name:ident, $id:literal, $disp:literal, $out:literal, $kat:literal) => {
        #[doc = concat!("FIPS 202 ", $disp, ".")]
        #[derive(Clone)]
        pub struct $name(Sponge);

        impl Default for $name {
            fn default() -> Self {
                Self(Sponge::new(200 - 2 * $out, 0x06))
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Digest for $name {
            type Output = [u8; $out];
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = 200 - 2 * $out;

            fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            fn finalize(mut self) -> Self::Output {
                self.finalize_in_place()
            }

            fn finalize_in_place(&mut self) -> Self::Output {
                let mut out = [0u8; $out];
                self.0.finish();
                self.0.squeeze(&mut out);
                out
            }

            fn digest(data: &[u8]) -> Self::Output {
                let mut state = ic_core::Zeroizing::new([0u64; 25]);
                sponge_absorb_pad::<{ 200 - 2 * $out }, 0x06>(&mut state, data);
                let mut out = [0u8; $out];
                copy_lanes_from_zero(&state, &mut out);
                out
            }
        }

        impl SelfTest for $name {
            fn self_test() -> Result<()> {
                let got = <Self as Digest>::digest(b"abc");
                let mut want = [0u8; $out];
                ic_core::codec::hex_decode($kat.as_bytes(), &mut want)?;
                ensure!(
                    ic_core::ct::verify(&want, got.as_ref()),
                    SelfTestFailed,
                    $id
                );
                Ok(())
            }
        }
    };
}

/// A finished sponge that can be squeezed repeatedly.
///
/// [`Xof::finalize_xof`] consumes the hasher and produces a fixed number of
/// bytes, which is the right shape for most callers. Rejection sampling is the
/// exception: it cannot know in advance how much output it needs, because that
/// depends on how many candidates it throws away. ML-KEM's `SampleNTT` is
/// exactly this case.
///
/// Reading is continuous — reading 32 bytes twice gives the same stream as
/// reading 64 once — which is what makes the sampler's output independent of
/// the chunk size it happens to ask for.
pub struct XofReader {
    sponge: Sponge,
}

impl XofReader {
    /// Squeeze the next `out.len()` bytes.
    ///
    /// Refuses with `ModuleErrorState` once the module has failed, as
    /// [`ic_core::traits::Digest::finalize`] does.
    pub fn read(&mut self, out: &mut [u8]) -> Result<()> {
        ic_core::module::operational()?;
        self.sponge.squeeze(out);
        Ok(())
    }

    /// [`Self::read`] without the refusal, for the primitives in this library
    /// that sample from an XOF after refusing at their own entry. Not API; see
    /// `ic_core::traits::internal`.
    #[doc(hidden)]
    pub fn read_unchecked(&mut self, out: &mut [u8]) {
        self.sponge.squeeze(out);
    }
}

// Four permutations at once, where the CPU has AVX2. The module needs no
// `std`; its runtime detection, in the dispatcher `keccak_f1600_x4`, does, and
// `ct-probes` reaches the permutations without it. Under `ct-probes` alone only
// `ct_probes::keccak_x4_permute` uses them, so the rest reads as dead code.
#[cfg(all(
    target_arch = "x86_64",
    any(feature = "std", all(feature = "ct-probes", not(ic_approved_only)))
))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
#[allow(unsafe_code)]
mod x86;

// The same permutation as one `asm!` block on thirty-two registers, over eight
// states. Generated by `scripts/gen_keccak_x86.py`.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[allow(unsafe_code)]
mod zmm;

/// The eight-way assembly permutation and the four-way AVX2 one, for
/// `scripts/ct-audit`. Not API.
#[cfg(all(target_arch = "x86_64", feature = "ct-probes"))]
#[doc(hidden)]
pub mod ct_probes {
    /// `zmm::permute_x8`, the eight-way permutation.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F.
    #[allow(unsafe_code)]
    pub unsafe fn keccak_x8_permute(state: &mut [[u64; 8]; 25]) {
        // SAFETY: forwards the precondition above.
        unsafe { super::zmm::permute_x8(state) }
    }

    /// `x86::permute`, the four-way AVX2 permutation.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(not(ic_approved_only))]
    #[allow(unsafe_code)]
    pub unsafe fn keccak_x4_permute(state: &mut [[u64; 4]; 25]) {
        // SAFETY: forwards the precondition above.
        unsafe { super::x86::permute(state) }
    }

    /// `x86::permute_avx512vl`, the four-way permutation the dispatcher takes
    /// where the CPU has AVX-512VL.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, AVX-512F and AVX-512VL.
    #[cfg(not(ic_approved_only))]
    #[allow(unsafe_code)]
    pub unsafe fn keccak_x4_permute_avx512vl(state: &mut [[u64; 4]; 25]) {
        // SAFETY: forwards the precondition above.
        unsafe { super::x86::permute_avx512vl(state) }
    }
}

/// Keccak-f[1600] over four interleaved states: `state[w][s]` is word `w` of
/// state `s`.
#[allow(unsafe_code)]
fn keccak_f1600_x4(state: &mut [[u64; 4]; 25]) {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if avx512vl() {
        // SAFETY: `avx512vl()` checks AVX2, AVX-512F and AVX-512VL, which is
        // what `permute_avx512vl` requires.
        unsafe { x86::permute_avx512vl(state) };
        return;
    }
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if crate::sha2::avx2() {
        // SAFETY: `avx2()` is exactly the feature test `permute` requires.
        unsafe { x86::permute(state) };
        return;
    }
    keccak_f1600_x4_portable(state);
}

/// Whether this CPU has AVX-512F and AVX-512VL as well as AVX2, asked once.
///
/// `is_x86_feature_detected!` also checks that the operating system saves
/// the AVX-512 register state, without which the instructions fault.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn avx512vl() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            // `--cfg ic_no_avx512` reports this false, for measuring the AVX2 paths.
            let have = !cfg!(ic_no_avx512)
                && crate::sha2::avx2()
                && std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512vl");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

/// The fallback: the four states one after another.
fn keccak_f1600_x4_portable(state: &mut [[u64; 4]; 25]) {
    for s in 0..4 {
        let mut one = [0u64; 25];
        for (w, words) in one.iter_mut().zip(state.iter()) {
            *w = words[s];
        }
        keccak_f1600(&mut one);
        for (w, words) in one.iter().zip(state.iter_mut()) {
            words[s] = *w;
        }
        one.zeroize();
    }
}

/// Which FIPS 202 function a lane of a [`KeccakX4`] computes, at the
/// 136-byte rate SHA3-256 and SHAKE256 share.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rate136 {
    /// SHA3-256: domain bits `01`.
    Sha3_256,
    /// SHAKE256: domain bits `1111`.
    Shake256,
}

/// Four Keccak sponges run in step, for callers with four independent
/// streams to compute.
///
/// Not API. It exists for ML-KEM, whose matrix expansion and noise sampling
/// are many independent SHAKE calls, and it is public only because that
/// crate is a different one; it is hidden from the documentation and may
/// change or vanish in any release.
///
/// Each lane computes exactly the function its constructor names, over its
/// own input, and produces the same bytes the single-stream type would:
/// `four_way_sponges_match_the_single_stream_ones` compares them over inputs
/// whose lengths differ between lanes and straddle block boundaries.
///
/// On a CPU with AVX2 the four permutations are one vector permutation; on
/// anything else they are four scalar ones, and [`KeccakX4::is_parallel`]
/// says which, so a caller can keep its sequential form where batching buys
/// nothing.
#[doc(hidden)]
pub struct KeccakX4 {
    state: [[u64; 4]; 25],
    rate: usize,
    pos: usize,
}

impl Drop for KeccakX4 {
    fn drop(&mut self) {
        for words in self.state.iter_mut() {
            words.zeroize();
        }
    }
}

impl KeccakX4 {
    /// Whether the four permutations run as one, on this CPU.
    pub fn is_parallel() -> bool {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            crate::sha2::avx2()
        }
        #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
        {
            false
        }
    }

    /// Four all-zero states, for a caller driving the lanes itself through
    /// [`Self::xor_lane`], [`Self::read_lane`] and [`Self::permute`].
    ///
    /// The raw form exists so that the lanes need not be doing the same
    /// thing: one lane can absorb a long input while the others squeeze, and
    /// a lane that finishes can be reset and given new work while the rest
    /// carry on. Rate, padding and domain separation are then the caller's.
    pub fn zeroed() -> Self {
        Self {
            state: [[0u64; 4]; 25],
            rate: 0,
            pos: 0,
        }
    }

    /// Set lane `s` back to the all-zero state.
    pub fn reset_lane(&mut self, s: usize) {
        if s < 4 {
            for words in self.state.iter_mut() {
                words[s] = 0;
            }
        }
    }

    /// Xor `data` into lane `s`, starting at byte `offset` of its 200-byte
    /// state. Does nothing if the lane or the range is out of bounds.
    pub fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]) {
        xor_lane_words(&mut self.state, s, offset, data);
    }

    /// Copy bytes `offset..offset + out.len()` of lane `s`'s state into
    /// `out`. Does nothing if the lane or the range is out of bounds.
    pub fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]) {
        if s >= 4 || offset.checked_add(out.len()).is_none_or(|end| end > 200) {
            return;
        }
        let state = &self.state;
        copy_words_out(|w| state[w][s], offset, out);
    }

    /// Apply Keccak-f[1600] to all four lanes.
    pub fn permute(&mut self) {
        keccak_f1600_x4(&mut self.state);
    }

    /// Four SHAKE128 instances, lane `s` absorbing the concatenation of
    /// `inputs[s]`.
    pub fn shake128(inputs: [&[&[u8]]; 4]) -> Self {
        Self::absorb(168, [0x1f; 4], inputs)
    }

    /// Four SHAKE256 instances.
    pub fn shake256(inputs: [&[&[u8]]; 4]) -> Self {
        Self::absorb(136, [0x1f; 4], inputs)
    }

    /// Four lanes at the 136-byte rate, each SHA3-256 or SHAKE256. Squeeze 32
    /// bytes from a SHA3-256 lane to read its digest.
    pub fn rate136(functions: [Rate136; 4], inputs: [&[&[u8]]; 4]) -> Self {
        let pads = functions.map(|f| match f {
            Rate136::Sha3_256 => 0x06,
            Rate136::Shake256 => 0x1f,
        });
        Self::absorb(136, pads, inputs)
    }

    /// Absorb and pad every lane, and leave each ready to squeeze.
    ///
    /// The lanes advance in step, a block each per permutation. A lane whose
    /// input runs out sooner than another's has already taken its final
    /// padded block, and must not be permuted again until squeezing starts,
    /// so its state is set aside across the permutations it sits out. The
    /// lengths are the caller's, not secrets, and the branches here are on
    /// nothing else.
    fn absorb(rate: usize, pads: [u8; 4], inputs: [&[&[u8]]; 4]) -> Self {
        let lens = inputs.map(|parts| parts.iter().map(|p| p.len()).sum::<usize>());
        // A lane of `len` bytes absorbs `len / rate` full blocks, then one
        // final block holding the remainder and the padding.
        let blocks = lens.map(|len| len / rate + 1);
        let steps = blocks.iter().copied().max().unwrap_or(1);

        let mut x = Self {
            state: [[0u64; 4]; 25],
            rate,
            pos: 0,
        };
        let mut block = [0u8; 200];
        let mut parked = [[0u64; 25]; 4];
        for step in 0..steps {
            for s in 0..4 {
                if step >= blocks[s] {
                    for (w, words) in parked[s].iter_mut().zip(x.state.iter()) {
                        *w = words[s];
                    }
                    continue;
                }
                let start = step * rate;
                let take = (lens[s] - start).min(rate);
                block[..rate].fill(0);
                gather(inputs[s], start, &mut block[..take]);
                if step + 1 == blocks[s] {
                    block[take] ^= pads[s];
                    block[rate - 1] ^= 0x80;
                }
                for (words, chunk) in x.state.iter_mut().zip(block[..rate].chunks_exact(8)) {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(chunk);
                    words[s] ^= u64::from_le_bytes(b);
                }
            }
            keccak_f1600_x4(&mut x.state);
            for s in 0..4 {
                if step >= blocks[s] {
                    for (w, words) in parked[s].iter().zip(x.state.iter_mut()) {
                        words[s] = *w;
                    }
                }
            }
        }
        block.zeroize();
        for p in parked.iter_mut() {
            p.zeroize();
        }
        x
    }

    /// Squeeze the next `N` bytes of every lane, continuing from wherever
    /// the last call stopped.
    pub fn squeeze<const N: usize>(&mut self, out: &mut [[u8; N]; 4]) {
        let mut produced = 0;
        while produced < N {
            if self.pos == self.rate {
                keccak_f1600_x4(&mut self.state);
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(N - produced);
            for (s, lane) in out.iter_mut().enumerate() {
                let state = &self.state;
                copy_words_out(
                    |w| state[w][s],
                    self.pos,
                    &mut lane[produced..produced + take],
                );
            }
            self.pos += take;
            produced += take;
        }
    }
}

/// Xor `data` into lane `s` of interleaved states, starting at byte `offset`
/// of its 200-byte state. Does nothing if the lane or the range is out of
/// bounds.
fn xor_lane_words<const N: usize>(
    state: &mut [[u64; N]; 25],
    s: usize,
    offset: usize,
    data: &[u8],
) {
    if s >= N || offset.checked_add(data.len()).is_none_or(|end| end > 200) {
        return;
    }
    let mut pos = offset;
    let mut at = 0;
    while !pos.is_multiple_of(8) && at < data.len() {
        state[pos / 8][s] ^= (data[at] as u64) << (8 * (pos % 8));
        pos += 1;
        at += 1;
    }
    let mut chunks = data[at..].chunks_exact(8);
    for chunk in &mut chunks {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        state[pos / 8][s] ^= u64::from_le_bytes(b);
        pos += 8;
    }
    for (k, byte) in chunks.remainder().iter().enumerate() {
        state[pos / 8][s] ^= (*byte as u64) << (8 * k);
    }
}

/// Eight Keccak states, driven lane by lane like [`KeccakX4::zeroed`]'s, and
/// permuted together on AVX-512.
///
/// Not API; see [`KeccakX4`]. There is only the raw form, because the one
/// caller, ML-KEM's lane scheduler, drives the lanes itself. Where
/// [`KeccakX8::is_available`] is false the eight permutations are eight scalar
/// ones, which is correct and slower than four vector ones; a caller should
/// use [`KeccakX4`] there.
///
/// On the Zen 5 part this was measured on, eight states cost what four do
/// (194 ns against 190 ns for the same assembly on `ymm`).
#[doc(hidden)]
pub struct KeccakX8 {
    state: [[u64; 8]; 25],
}

impl Drop for KeccakX8 {
    fn drop(&mut self) {
        for words in self.state.iter_mut() {
            words.zeroize();
        }
    }
}

impl KeccakX8 {
    /// Whether the eight permutations run as one, on this CPU: AVX-512F
    /// present, and not switched off by `--cfg ic_no_avx512`.
    pub fn is_available() -> bool {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            avx512vl()
        }
        #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
        {
            false
        }
    }

    /// Eight all-zero states.
    pub fn zeroed() -> Self {
        Self {
            state: [[0u64; 8]; 25],
        }
    }

    /// Set lane `s` back to the all-zero state.
    pub fn reset_lane(&mut self, s: usize) {
        if s < 8 {
            for words in self.state.iter_mut() {
                words[s] = 0;
            }
        }
    }

    /// Xor `data` into lane `s`, starting at byte `offset` of its 200-byte
    /// state. Does nothing if the lane or the range is out of bounds.
    pub fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]) {
        xor_lane_words(&mut self.state, s, offset, data);
    }

    /// Copy bytes `offset..offset + out.len()` of lane `s`'s state into
    /// `out`. Does nothing if the lane or the range is out of bounds.
    pub fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]) {
        if s >= 8 || offset.checked_add(out.len()).is_none_or(|end| end > 200) {
            return;
        }
        let state = &self.state;
        copy_words_out(|w| state[w][s], offset, out);
    }

    /// Apply Keccak-f[1600] to all eight lanes.
    #[allow(unsafe_code)]
    pub fn permute(&mut self) {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if avx512vl() {
            // SAFETY: `avx512vl()` checks AVX-512F, which `permute_x8`
            // requires.
            unsafe { zmm::permute_x8(&mut self.state) };
            return;
        }
        for s in 0..8 {
            let mut one: [u64; 25] = core::array::from_fn(|w| self.state[w][s]);
            keccak_f1600(&mut one);
            for (w, words) in one.iter().zip(self.state.iter_mut()) {
                words[s] = *w;
            }
            one.zeroize();
        }
    }
}

/// Copy bytes `start..start + out.len()` of the concatenation of `parts`.
fn gather(parts: &[&[u8]], start: usize, out: &mut [u8]) {
    let mut skip = start;
    let mut at = 0;
    for part in parts {
        if at == out.len() {
            break;
        }
        if skip >= part.len() {
            skip -= part.len();
            continue;
        }
        let n = (part.len() - skip).min(out.len() - at);
        out[at..at + n].copy_from_slice(&part[skip..skip + n]);
        at += n;
        skip = 0;
    }
}

macro_rules! shake {
    ($name:ident, $id:literal, $disp:literal, $cap:literal, $kat:literal) => {
        #[doc = concat!("FIPS 202 ", $disp, " extendable-output function.")]
        #[derive(Clone)]
        pub struct $name(Sponge);

        impl Default for $name {
            fn default() -> Self {
                Self(Sponge::new(200 - $cap / 4, 0x1f))
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Xof for $name {
            const BLOCK_LEN: usize = 200 - $cap / 4;

            fn update(&mut self, data: &[u8]) {
                self.0.absorb(data);
            }

            fn finalize_xof(mut self, out: &mut [u8]) {
                self.0.finish();
                self.0.squeeze(out);
            }
        }

        impl $name {
            /// Finish absorbing and squeeze into `out` in place, leaving the
            /// sponge where it sits so its `Drop` wipes it without a by-value
            /// move. Not API; see `ic_core::traits::internal`.
            #[doc(hidden)]
            pub fn finalize_xof_in_place(&mut self, out: &mut [u8]) {
                self.0.finish();
                self.0.squeeze(out);
            }

            /// Finish absorbing and return a reader for an unbounded stream.
            ///
            /// For callers that cannot size their output in advance; see
            /// [`XofReader`].
            pub fn finalize_reader(mut self) -> XofReader {
                self.0.finish();
                XofReader { sponge: self.0 }
            }

            /// One-shot: absorb `data` and squeeze `out.len()` bytes.
            ///
            /// Refuses with `ModuleErrorState` once the module has failed.
            pub fn xof(data: &[u8], out: &mut [u8]) -> Result<()> {
                ic_core::module::operational()?;
                Self::xof_unchecked(data, out);
                Ok(())
            }

            /// [`Self::xof`] without the refusal. Not API; see
            /// `ic_core::traits::internal`.
            #[doc(hidden)]
            pub fn xof_unchecked(data: &[u8], mut out: &mut [u8]) {
                const RATE: usize = 200 - $cap / 4;
                let mut state = ic_core::Zeroizing::new([0u64; 25]);
                sponge_absorb_pad::<RATE, 0x1f>(&mut state, data);
                while !out.is_empty() {
                    let take = RATE.min(out.len());
                    let (now, rest) = out.split_at_mut(take);
                    copy_lanes_from_zero(&state, now);
                    out = rest;
                    if !out.is_empty() {
                        keccak_f1600(&mut state);
                    }
                }
            }
        }

        impl SelfTest for $name {
            fn self_test() -> Result<()> {
                let mut got = [0u8; 32];
                Self::xof_unchecked(b"abc", &mut got);
                let mut want = [0u8; 32];
                ic_core::codec::hex_decode($kat.as_bytes(), &mut want)?;
                ensure!(ic_core::ct::verify(&want, &got), SelfTestFailed, $id);
                Ok(())
            }
        }
    };
}

sha3_hash!(
    Sha3_224,
    "sha3-224",
    "SHA3-224",
    28,
    "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
);
sha3_hash!(
    Sha3_256,
    "sha3-256",
    "SHA3-256",
    32,
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
);
sha3_hash!(
    Sha3_384,
    "sha3-384",
    "SHA3-384",
    48,
    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
);
sha3_hash!(
    Sha3_512,
    "sha3-512",
    "SHA3-512",
    64,
    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
);

shake!(
    Shake128,
    "shake128",
    "SHAKE128",
    128,
    "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
);
shake!(
    Shake256,
    "shake256",
    "SHAKE256",
    256,
    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::hex;
    use std::{println, vec, vec::Vec};

    #[test]
    fn sha3_abc_vectors() {
        assert_eq!(
            hex(Sha3_224::digest(b"abc").as_ref()),
            "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"
        );
        assert_eq!(
            hex(Sha3_256::digest(b"abc").as_ref()),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(Sha3_384::digest(b"abc").as_ref()),
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        );
        assert_eq!(
            hex(Sha3_512::digest(b"abc").as_ref()),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
    }

    #[test]
    fn sha3_empty_vectors() {
        assert_eq!(
            hex(Sha3_256::digest(b"").as_ref()),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(Sha3_512::digest(b"").as_ref()),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
    }

    #[test]
    fn shake_vectors() {
        let mut out = [0u8; 32];
        Shake128::xof(b"", &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
        );
        Shake256::xof(b"", &mut out).unwrap();
        assert_eq!(
            hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    /// A long squeeze must agree with a short one on its prefix, proving the
    /// sponge rate boundary is handled correctly.
    #[test]
    fn shake_long_squeeze_is_prefix_consistent() {
        let mut short = [0u8; 16];
        let mut long = [0u8; 512];
        Shake128::xof(b"agentic", &mut short).unwrap();
        Shake128::xof(b"agentic", &mut long).unwrap();
        assert_eq!(&long[..16], &short[..]);
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: [u8; 400] = core::array::from_fn(|i| (i * 7) as u8);
        for split in [0usize, 1, 135, 136, 137, 200, 400] {
            let mut h = Sha3_256::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), Sha3_256::digest(&data), "split at {split}");
        }
    }

    #[test]
    fn all_self_tests_pass() {
        Sha3_224::self_test().unwrap();
        Sha3_256::self_test().unwrap();
        Sha3_384::self_test().unwrap();
        Sha3_512::self_test().unwrap();
        Shake128::self_test().unwrap();
        Shake256::self_test().unwrap();
    }

    /// The table-driven permutation the straight-line one replaced.
    ///
    /// Transcribed unchanged from the previous revision, and the reason the
    /// rewrite is checkable: it derives rho and pi by walking the lane cycle
    /// out of RHO and PI, so agreeing with it means the twenty-four written-out
    /// assignments say what those tables say.
    fn keccak_f1600_by_lane_cycle(a: &mut [u64; 25]) {
        for round in RC.iter().take(ROUNDS) {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            let mut last = a[1];
            for i in 0..24 {
                let j = PI[i];
                let tmp = a[j];
                a[j] = last.rotate_left(RHO[i]);
                last = tmp;
            }
            for y in 0..5 {
                let row = [
                    a[5 * y],
                    a[5 * y + 1],
                    a[5 * y + 2],
                    a[5 * y + 3],
                    a[5 * y + 4],
                ];
                for x in 0..5 {
                    a[5 * y + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
                }
            }
            a[0] ^= *round;
        }
    }

    /// The straight-line rho and pi say what RHO and PI say.
    ///
    /// Arbitrary states, not just the ones a sponge reaches: a padded sponge
    /// never presents a full-entropy state to the permutation, so testing only
    /// through `Sha3_256` would leave most lane patterns unexercised, and a
    /// misplaced rotation is exactly the kind of error that hides in the lanes
    /// nobody drives.
    #[test]
    fn rho_and_pi_agree_with_the_lane_cycle() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for case in 0..2_000 {
            let mut a = [0u64; 25];
            for lane in a.iter_mut() {
                *lane = next();
            }
            // One lane at a time as well, so a rotation landing on the wrong
            // lane cannot be masked by every other lane also being non-zero.
            if case < 25 {
                a = [0u64; 25];
                a[case] = 0x8000_0000_0000_0001;
            }
            let mut want = a;
            keccak_f1600_by_lane_cycle(&mut want);
            let mut got = a;
            keccak_f1600(&mut got);
            assert_eq!(got, want, "permutations disagree on state {a:?}");
        }
    }

    /// Four states on the intrinsics permutation against eight on the
    /// register-resident assembly one, in one process, alternating.
    ///
    /// Ignored: a measurement, not an assertion. Run it with
    /// `cargo test -p ic-hash --release -- --ignored --nocapture vector_permutation_widths`.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    #[ignore = "diagnostic, not a test"]
    #[allow(unsafe_code)]
    fn vector_permutation_widths() {
        use std::time::Instant;
        if !KeccakX8::is_available() {
            return;
        }
        let n = 20_000;
        let mut best = [f64::INFINITY; 2];
        let mut s4 = four_states();
        let mut s8 = [[0x0123_4567_89ab_cdefu64; 8]; 25];
        for _ in 0..40 {
            let t = Instant::now();
            for _ in 0..n {
                // SAFETY: guarded by `avx512vl()`.
                unsafe { x86::permute_avx512vl(core::hint::black_box(&mut s4)) };
            }
            best[0] = best[0].min(t.elapsed().as_secs_f64() / n as f64 * 1e9);
            let t = Instant::now();
            for _ in 0..n {
                // SAFETY: as above.
                unsafe { zmm::permute_x8(core::hint::black_box(&mut s8)) };
            }
            best[1] = best[1].min(t.elapsed().as_secs_f64() / n as f64 * 1e9);
        }
        println!("\n  4 states, intrinsics {:>8.1} ns", best[0]);
        println!("  8 states, assembly   {:>8.1} ns", best[1]);
    }

    /// Straight-line against lane-cycle, in one process, alternating.
    ///
    /// Ignored: a measurement, not an assertion. Run it with
    /// `cargo test -p ic-hash --release -- --ignored --nocapture permutation_ab`.
    ///
    /// Both forms are called from the same binary in the same loop, taking the
    /// best of many alternating batches, because this machine has other work on
    /// it and two separate benchmark runs minutes apart measure the other work
    /// as much as this code. An earlier attempt to compare across runs had
    /// RustCrypto's own SHA3 moving 616 -> 425 MiB/s between them, untouched.
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn permutation_ab() {
        use std::time::Instant;
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut a = [0u64; 25];
        for lane in a.iter_mut() {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            *lane = seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
        }

        let n = 20_000;
        let (mut best_new, mut best_old) = (f64::INFINITY, f64::INFINITY);
        for _ in 0..40 {
            let mut s1 = a;
            let t = Instant::now();
            for _ in 0..n {
                keccak_f1600(core::hint::black_box(&mut s1));
            }
            let e = t.elapsed().as_secs_f64() / n as f64 * 1e9;
            best_new = best_new.min(e);

            let mut s2 = a;
            let t = Instant::now();
            for _ in 0..n {
                keccak_f1600_by_lane_cycle(core::hint::black_box(&mut s2));
            }
            let e = t.elapsed().as_secs_f64() / n as f64 * 1e9;
            best_old = best_old.min(e);
        }
        println!(
            "
  keccak-f[1600] straight-line   {best_new:>8.1} ns"
        );
        println!("  keccak-f[1600] lane cycle     {best_old:>8.1} ns");
        println!(
            "  ratio                         {:>8.2}x",
            best_old / best_new
        );
    }

    /// The digest does not depend on how the input was handed over.
    ///
    /// `absorb` now has a block-aligned fast path and a byte-wise one, and
    /// which of them runs depends entirely on the caller's chunking: the same
    /// message delivered whole, in single bytes, or in awkward pieces has to
    /// cross between them at different points. Feeding one buffer in every
    /// chunking pattern below and demanding one answer is what holds the two
    /// paths together. Lengths either side of the 136-byte rate, and either
    /// side of two rates, so a block boundary falls inside a chunk as well as
    /// on one.
    #[test]
    fn chunking_the_input_does_not_change_the_digest() {
        for len in [0usize, 1, 7, 8, 9, 135, 136, 137, 271, 272, 273, 400] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let want = Sha3_256::digest(&msg);

            for chunk in [1usize, 2, 3, 7, 8, 17, 64, 135, 136, 137, 200] {
                let mut h = Sha3_256::default();
                for piece in msg.chunks(chunk.max(1)) {
                    h.update(piece);
                }
                assert_eq!(
                    h.finalize().as_ref(),
                    want.as_ref(),
                    "len {len} split into {chunk}-byte pieces"
                );
            }

            // An uneven split, so the boundary is not at a regular stride.
            if len > 3 {
                let mut h = Sha3_256::default();
                h.update(&msg[..1]);
                h.update(&msg[1..len - 2]);
                h.update(&msg[len - 2..]);
                assert_eq!(
                    h.finalize().as_ref(),
                    want.as_ref(),
                    "len {len} split unevenly"
                );
            }
        }
    }

    /// The same, for the extendable-output side and its different rate.
    #[test]
    fn chunking_the_input_does_not_change_the_xof_output() {
        for len in [0usize, 1, 167, 168, 169, 337, 500] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 17 + 3) as u8).collect();
            let mut want = [0u8; 137];
            {
                let mut x = Shake128::default();
                x.update(&msg);
                x.finalize_xof(&mut want);
            }
            for chunk in [1usize, 5, 8, 64, 167, 168, 169] {
                let mut x = Shake128::default();
                for piece in msg.chunks(chunk) {
                    x.update(piece);
                }
                let mut got = [0u8; 137];
                x.finalize_xof(&mut got);
                assert_eq!(got, want, "xof len {len} split into {chunk}-byte pieces");
            }
        }
    }

    /// Squeezing in uneven pieces, across lane and block boundaries, gives
    /// the bytes one long squeeze does.
    #[test]
    fn squeezing_in_pieces_does_not_change_the_stream() {
        let mut want = [0u8; 700];
        Shake128::xof_unchecked(b"pieces", &mut want);
        for pieces in [&[1usize, 7, 8, 9, 160, 168, 347][..], &[3, 165, 1, 531]] {
            let mut x = Shake128::default();
            x.update(b"pieces");
            let mut r = x.finalize_reader();
            let mut got = Vec::new();
            for n in pieces {
                let mut buf = vec![0u8; *n];
                r.read(&mut buf).unwrap();
                got.extend_from_slice(&buf);
            }
            assert_eq!(got[..], want[..got.len()], "pieces {pieces:?}");
        }
    }

    fn lane_input(seed: usize, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| ((i * 131 + seed * 7919) ^ (i >> 3)) as u8)
            .collect()
    }

    /// Every lane of a `KeccakX4` is the function its constructor names. The
    /// lengths differ between lanes, so lanes finish absorbing on different
    /// permutations, and straddle every rate; inputs are split into parts at
    /// uneven places; and the output is squeezed in two pieces, the first
    /// ending inside a block.
    #[test]
    fn four_way_sponges_match_the_single_stream_ones() {
        let lengths = [
            [0usize, 1, 33, 34],
            [135, 136, 137, 0],
            [167, 168, 169, 400],
            [1184, 1120, 33, 1600],
            [34, 34, 34, 34],
        ];
        let mut checked = 0;
        for lens in lengths {
            let inputs: Vec<Vec<u8>> = lens
                .iter()
                .enumerate()
                .map(|(s, len)| lane_input(s, *len))
                .collect();
            // Split each lane's input in three, at places that differ by lane.
            let cut = |v: &Vec<u8>, s: usize| -> Vec<Vec<u8>> {
                let a = (s * 5).min(v.len());
                let b = (a + v.len() / 2).min(v.len());
                vec![v[..a].to_vec(), v[a..b].to_vec(), v[b..].to_vec()]
            };
            let parts: Vec<Vec<Vec<u8>>> = (0..4).map(|s| cut(&inputs[s], s)).collect();
            let refs: Vec<Vec<&[u8]>> = parts
                .iter()
                .map(|p| p.iter().map(|v| v.as_slice()).collect())
                .collect();
            let lanes: [&[&[u8]]; 4] = [&refs[0], &refs[1], &refs[2], &refs[3]];

            // SHAKE128 and SHAKE256: 100 bytes, then 300.
            let mut x128 = KeccakX4::shake128(lanes);
            let mut x256 = KeccakX4::shake256(lanes);
            let mut first = [[0u8; 100]; 4];
            let mut second = [[0u8; 300]; 4];
            let mut first256 = [[0u8; 100]; 4];
            let mut second256 = [[0u8; 300]; 4];
            x128.squeeze(&mut first);
            x128.squeeze(&mut second);
            x256.squeeze(&mut first256);
            x256.squeeze(&mut second256);
            for s in 0..4 {
                let mut want = [0u8; 400];
                Shake128::xof(&inputs[s], &mut want).unwrap();
                assert_eq!(
                    first[s][..],
                    want[..100],
                    "shake128 lane {s}, lens {lens:?}"
                );
                assert_eq!(
                    second[s][..],
                    want[100..],
                    "shake128 lane {s}, lens {lens:?}"
                );
                Shake256::xof(&inputs[s], &mut want).unwrap();
                assert_eq!(
                    first256[s][..],
                    want[..100],
                    "shake256 lane {s}, lens {lens:?}"
                );
                assert_eq!(
                    second256[s][..],
                    want[100..],
                    "shake256 lane {s}, lens {lens:?}"
                );
            }

            // SHA3-256 and SHAKE256 mixed, as ML-KEM's decapsulation uses them.
            use Rate136::{Sha3_256 as H, Shake256 as J};
            let functions = [H, J, J, H];
            let mut mixed = KeccakX4::rate136(functions, lanes);
            let mut out = [[0u8; 32]; 4];
            mixed.squeeze(&mut out);
            for s in 0..4 {
                let want: [u8; 32] = if functions[s] == H {
                    Sha3_256::digest(&inputs[s])
                } else {
                    let mut w = [0u8; 32];
                    Shake256::xof(&inputs[s], &mut w).unwrap();
                    w
                };
                assert_eq!(out[s], want, "{:?} lane {s}, lens {lens:?}", functions[s]);
            }
            checked += 1;
        }
        assert_eq!(checked, lengths.len(), "the comparison did not run");
    }

    /// The raw lane operations, driven the way a scheduler drives them: lane
    /// 0 absorbs a long SHA3-256 input a block per permutation while lane 1
    /// squeezes SHAKE128 output, then is reset and starts a second stream
    /// part-way through; lanes 2 and 3 idle and are permuted regardless.
    #[test]
    fn raw_lanes_run_independent_sponges() {
        let long = lane_input(9, 700);
        let mut x = KeccakX4::zeroed();
        let mut digest = [0u8; 32];
        let mut streams: Vec<Vec<u8>> = vec![Vec::new(), Vec::new()];
        let seeds: [&[u8]; 2] = [b"first stream", b"second, longer stream"];
        let pad = |x: &mut KeccakX4, s: usize, msg: &[u8], domain: u8, rate: usize| {
            x.xor_lane(s, 0, msg);
            x.xor_lane(s, msg.len(), &[domain]);
            x.xor_lane(s, rate - 1, &[0x80]);
        };

        // Lane 0: 700 bytes at rate 136 is five full blocks and a sixth
        // holding the last 20 bytes and the padding.
        // Lane 1: stream 0 for three blocks, then stream 1 for four.
        let mut stream = 0;
        let mut blocks_read = 0;
        pad(&mut x, 1, seeds[0], 0x1f, 168);
        for step in 0..6 {
            if step < 5 {
                x.xor_lane(0, 0, &long[step * 136..(step + 1) * 136]);
            } else {
                pad(&mut x, 0, &long[680..], 0x06, 136);
            }
            x.permute();
            let mut block = [0u8; 168];
            x.read_lane(1, 0, &mut block);
            streams[stream].extend_from_slice(&block);
            blocks_read += 1;
            if stream == 0 && blocks_read == 3 {
                stream = 1;
                x.reset_lane(1);
                pad(&mut x, 1, seeds[1], 0x1f, 168);
            }
        }
        x.read_lane(0, 0, &mut digest);
        assert_eq!(digest, Sha3_256::digest(&long), "lane 0's SHA3-256");

        for (s, got) in streams.iter().enumerate() {
            let mut want = vec![0u8; got.len()];
            Shake128::xof(seeds[s], &mut want).unwrap();
            assert_eq!(*got, want, "lane 1's stream {s}");
        }
        assert_eq!(streams[1].len(), 3 * 168, "the second stream ran");

        // Out-of-range requests are ignored rather than panicking.
        x.xor_lane(4, 0, &[1]);
        x.xor_lane(0, 199, &[1, 2]);
        x.read_lane(0, 190, &mut [0u8; 11]);
        x.reset_lane(7);
    }

    /// Four distinct states, so a lane mixed into its neighbour shows.
    fn four_states() -> [[u64; 4]; 25] {
        let mut st = [[0u64; 4]; 25];
        for (w, words) in st.iter_mut().enumerate() {
            for (s, v) in words.iter_mut().enumerate() {
                *v = ((w as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    .rotate_left(s as u32 * 17 + 3)
                    ^ ((s as u64) << 60);
            }
        }
        st
    }

    /// The four-way fallback is four scalar permutations, lane for lane.
    #[test]
    fn the_portable_four_way_permutation_is_four_scalar_ones() {
        let mut st = four_states();
        let before = st;
        keccak_f1600_x4_portable(&mut st);
        for s in 0..4 {
            let mut one: [u64; 25] = core::array::from_fn(|w| before[w][s]);
            keccak_f1600(&mut one);
            let got: [u64; 25] = core::array::from_fn(|w| st[w][s]);
            assert_eq!(got, one, "lane {s}");
        }
    }

    /// The AVX2 permutation against the scalar one, word for word, chained
    /// over several permutations so that a fault in a rarely-hit rotation
    /// spreads into every word.
    ///
    /// The tests above pass whichever path runs, so on their own they cannot
    /// see the two disagree. This one runs both explicitly, and says so when
    /// the CPU cannot run the vector path rather than passing silently.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_avx2_permutation_agrees_with_the_scalar_one() {
        if !crate::sha2::avx2() {
            println!("no AVX2 on this CPU; the four-way backend was not exercised");
            return;
        }
        assert!(KeccakX4::is_parallel(), "AVX2 is present but not selected");
        let mut vector = four_states();
        let mut scalar = vector;
        for round in 0..8 {
            // SAFETY: guarded by the `avx2()` check above.
            #[allow(unsafe_code)]
            unsafe {
                x86::permute(&mut vector)
            };
            keccak_f1600_x4_portable(&mut scalar);
            assert_eq!(vector, scalar, "after {} permutations", round + 1);
        }
    }

    /// The BMI build of the scalar permutation is the same source compiled
    /// for other instructions; this runs both and compares, chained.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_bmi_permutation_agrees_with_the_baseline_one() {
        if !bmi() {
            println!("no BMI1/BMI2 on this CPU; that build was not exercised");
            return;
        }
        let states = four_states();
        let mut fast: [u64; 25] = core::array::from_fn(|w| states[w][1]);
        let mut base = fast;
        for round in 0..8 {
            // SAFETY: guarded by the `bmi()` check above.
            #[allow(unsafe_code)]
            unsafe {
                keccak_f1600_bmi(&mut fast)
            };
            keccak_f1600_body(&mut base);
            assert_eq!(fast, base, "after {} permutations", round + 1);
        }
    }

    /// The same, for the AVX-512VL permutation.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_avx512vl_permutation_agrees_with_the_scalar_one() {
        if !avx512vl() {
            println!("no AVX-512VL on this CPU; that backend was not exercised");
            return;
        }
        let mut vector = four_states();
        let mut scalar = vector;
        for round in 0..8 {
            // SAFETY: guarded by the `avx512vl()` check above.
            #[allow(unsafe_code)]
            unsafe {
                x86::permute_avx512vl(&mut vector)
            };
            keccak_f1600_x4_portable(&mut scalar);
            assert_eq!(vector, scalar, "after {} permutations", round + 1);
        }
    }

    /// The register-resident assembly permutation, eight states wide, against
    /// the scalar one, word for word and chained.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_eight_way_assembly_permutation_agrees_with_the_scalar_one() {
        if !KeccakX8::is_available() {
            println!("no AVX-512 on this CPU; the eight-way permutation was not exercised");
            return;
        }
        let mut wide = [[0u64; 8]; 25];
        for (w, words) in wide.iter_mut().enumerate() {
            for (s, v) in words.iter_mut().enumerate() {
                *v = ((w as u64 + 7).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    .rotate_left(s as u32 * 7 + 1)
                    ^ ((s as u64 + 1).wrapping_mul(0xd1b5_4a32_d192_ed03));
            }
        }
        let mut expect: [[u64; 25]; 8] =
            core::array::from_fn(|s| core::array::from_fn(|w| wide[w][s]));
        for round in 0..8 {
            // SAFETY: guarded by the `avx512vl()` check above, which includes AVX-512F.
            #[allow(unsafe_code)]
            unsafe {
                zmm::permute_x8(&mut wide)
            };
            for e in expect.iter_mut() {
                keccak_f1600(e);
            }
            for (s, e) in expect.iter().enumerate() {
                let got: [u64; 25] = core::array::from_fn(|w| wide[w][s]);
                assert_eq!(&got, e, "x8, lane {s}, after {} permutations", round + 1);
            }
        }
    }

    /// Say which four-way path this build takes.
    #[test]
    fn the_active_four_way_keccak_path_is_reported() {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let backend = if avx512vl() {
            "AVX-512VL"
        } else if crate::sha2::avx2() {
            "AVX2"
        } else {
            "portable"
        };
        #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
        let backend = "portable";
        assert_eq!(KeccakX4::is_parallel(), backend != "portable");
        println!("keccak x4 backend: {backend}");
    }

    /// One-shot `Digest::digest` and `Xof::xof_unchecked` agree with the
    /// streaming `Sponge` across every SHA-3 and SHAKE variant, at every
    /// input length up to 400 bytes from unaligned slice starts (crossing
    /// every 8-byte lane edge and every rate boundary: 71/72/73, 103/104/105,
    /// 135/136/137, 143/144/145, 167/168/169), plus empty, exact-rate and
    /// multi-rate XOF output lengths.
    #[test]
    fn one_shot_matches_streaming_at_every_boundary() {
        let src: Vec<u8> = (0..410).map(|i| ((i * 53 + 11) ^ (i >> 2)) as u8).collect();
        for len in 0..=400usize {
            let off = len % 7;
            let msg = &src[off..off + len];
            macro_rules! check_digest {
                ($t:ty, $name:literal) => {{
                    let mut h = <$t>::new();
                    h.update(&msg[..len / 3]);
                    h.update(&msg[len / 3..]);
                    assert_eq!(
                        <$t>::digest(msg).as_ref(),
                        h.finalize().as_ref(),
                        "{}, len {len}",
                        $name
                    );
                }};
            }
            check_digest!(Sha3_224, "sha3-224");
            check_digest!(Sha3_256, "sha3-256");
            check_digest!(Sha3_384, "sha3-384");
            check_digest!(Sha3_512, "sha3-512");

            for out_len in [0usize, 1, 7, 32, 64, 136, 168, 340] {
                let mut want128 = vec![0u8; out_len];
                let mut got128 = vec![0u8; out_len];
                let mut x = Shake128::default();
                <Shake128 as Xof>::update(&mut x, &msg[..len / 2]);
                <Shake128 as Xof>::update(&mut x, &msg[len / 2..]);
                x.finalize_xof(&mut want128);
                Shake128::xof(msg, &mut got128).unwrap();
                assert_eq!(got128, want128, "shake128 len {len} out {out_len}");

                let mut want256 = vec![0u8; out_len];
                let mut got256 = vec![0u8; out_len];
                let mut x = Shake256::default();
                <Shake256 as Xof>::update(&mut x, &msg[..len / 2]);
                <Shake256 as Xof>::update(&mut x, &msg[len / 2..]);
                x.finalize_xof(&mut want256);
                Shake256::xof(msg, &mut got256).unwrap();
                assert_eq!(got256, want256, "shake256 len {len} out {out_len}");
            }
        }
    }
}
