//! ML-DSA's independent SHAKE streams, run four or eight at a time.
//!
//! Most of ML-DSA's Keccak work is streams that do not depend on one
//! another: the `k * l` entries of `A`, the `l` polynomials of `y` each
//! attempt draws from ExpandMask, the `l + k` short secrets of key
//! generation. Where the CPU
//! has a vector permutation ([`KeccakX4::is_parallel`]) four of them cost
//! little more than one, and on AVX-512 eight cost what four do.
//!
//! The scheduler is ML-KEM's (`ic_mlkem`'s `lanes` module), for ML-DSA's
//! tasks: each lane takes the next task, absorbs it a block per
//! permutation, squeezes it a block per permutation until the task is
//! satisfied, and then takes the next, so lanes running tasks of different
//! lengths share every permutation. A RejNTTPoly or RejBoundedPoly stream's
//! length is not known in advance, which is why it is a queue and not
//! batches of four.
//!
//! # Trusting it
//!
//! Each task's output is the bytes the single-stream sampler in
//! [`crate::sample`] produces, through the same block functions, and
//! `scheduled_tasks_match_the_single_stream_samplers` checks every task kind
//! at both widths, over lists long enough that lanes are reused and tasks
//! finish on different permutations.
//!
//! # Constant time
//!
//! The schedule depends on the task list, which the parameter set fixes, and
//! on how many candidates RejNTTPoly and RejBoundedPoly reject. For
//! RejNTTPoly that is a function of the public `rho`. For RejBoundedPoly it
//! is the rejection count the single-stream sampler already reveals, which
//! FIPS 204's design accepts (see [`crate::sample`]). ExpandMask reads a
//! fixed number of bytes whatever their value, and decodes them as they
//! arrive, so its secret bits wait only in a block buffer, cleared after
//! each block, and a window of under 28 bits, cleared when the task
//! completes.
//!
//! # Stack
//!
//! A lane holds a few words and no buffer: decoding ExpandMask a block at a
//! time, rather than gathering its 576 or 640 bytes first, keeps eight lanes
//! about 5 KiB smaller, which matters because signing's stack is scrubbed to
//! a fixed depth (`crate::scheme::STACK_SCRUB`).

use crate::encode::{packed_len, z_bits};
use crate::poly::{Poly, N};
use crate::sample::{rej_bounded_block, rej_uniform_block};
use ic_core::Zeroize;
use ic_hash::{KeccakX4, KeccakX8};

/// SHAKE128's rate, for RejNTTPoly.
const RATE_128: usize = 168;
/// SHAKE256's rate, for everything else.
const RATE_256: usize = 136;

/// Whether the four-way permutation is one vector permutation on this CPU.
/// Where it is not, the single-stream samplers are as fast and simpler, and
/// the callers keep them.
pub(crate) fn parallel() -> bool {
    KeccakX4::is_parallel()
}

/// One SHAKE call, and where its result goes.
#[derive(Clone, Copy)]
pub(crate) enum Task<'a> {
    /// `RejNTTPoly(rho || s || r)`, into `polys[slot]`. `index` is
    /// `[s, r]`, column first, as [`crate::sample::rej_ntt_poly`] takes it.
    Uniform {
        rho: &'a [u8; 32],
        index: [u8; 2],
        slot: usize,
    },
    /// `RejBoundedPoly(seed || nonce)`, into `polys[slot]`, with the nonce
    /// little-endian.
    Bounded {
        seed: &'a [u8; 64],
        nonce: [u8; 2],
        eta: i32,
        slot: usize,
    },
    /// One polynomial of ExpandMask, `seed || index` with the index
    /// little-endian, into `polys[slot]`.
    Mask {
        seed: &'a [u8; 64],
        index: [u8; 2],
        gamma1: i32,
        slot: usize,
    },
}

impl Task<'_> {
    fn rate(&self) -> usize {
        match self {
            Task::Uniform { .. } => RATE_128,
            _ => RATE_256,
        }
    }

    /// The input, as up to two pieces.
    fn parts(&self) -> [&[u8]; 2] {
        match self {
            Task::Uniform { rho, index, .. } => [&rho[..], &index[..]],
            Task::Bounded { seed, nonce, .. } => [&seed[..], &nonce[..]],
            Task::Mask { seed, index, .. } => [&seed[..], &index[..]],
        }
    }

    fn input_len(&self) -> usize {
        self.parts().iter().map(|p| p.len()).sum()
    }

    /// Blocks to absorb: every full block, then one holding the remainder
    /// and the padding.
    fn blocks(&self) -> usize {
        self.input_len() / self.rate() + 1
    }

    /// Blocks to squeeze, as usually needed: what [`run`] estimates the
    /// schedule from. A rejection stream can need one more.
    fn squeezes(&self) -> usize {
        match self {
            // 768 bytes for 256 candidates, nearly all accepted.
            Task::Uniform { .. } => 5,
            // 128 bytes at eta = 2, 15/16 accepted; 228 at eta = 4.
            Task::Bounded { eta, .. } => {
                if *eta == 2 {
                    1
                } else {
                    2
                }
            }
            Task::Mask { gamma1, .. } => packed_len(z_bits(*gamma1)).div_ceil(RATE_256),
        }
    }
}

/// A lane's progress through its current task.
struct Lane {
    task: usize,
    /// Blocks absorbed so far.
    absorbed: usize,
    /// Coefficients written so far.
    filled: usize,
    /// ExpandMask bytes consumed so far.
    got: usize,
    /// ExpandMask bits read but not yet decoded, `held` of them: secret,
    /// cleared on drop.
    window: u64,
    held: u32,
}

impl Drop for Lane {
    fn drop(&mut self) {
        core::slice::from_mut(&mut self.window).zeroize();
    }
}

/// What the scheduler needs of a set of interleaved Keccak states.
trait Sponges {
    fn reset_lane(&mut self, s: usize);
    fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]);
    fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]);
    fn permute(&mut self);
}

macro_rules! sponges {
    ($t:ty) => {
        impl Sponges for $t {
            fn reset_lane(&mut self, s: usize) {
                <$t>::reset_lane(self, s)
            }
            fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]) {
                <$t>::xor_lane(self, s, offset, data)
            }
            fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]) {
                <$t>::read_lane(self, s, offset, out)
            }
            fn permute(&mut self) {
                <$t>::permute(self)
            }
        }
    };
}
sponges!(KeccakX4);
sponges!(KeccakX8);

/// Xor block `b` of `task`'s padded input into lane `s`.
fn absorb_block(x: &mut impl Sponges, s: usize, task: &Task<'_>, b: usize) {
    let rate = task.rate();
    let start = b * rate;
    let end = start + rate;
    let mut offset = 0;
    for part in task.parts() {
        // The overlap of this part, at [offset, offset + len), with the block.
        let lo = offset.max(start);
        let hi = (offset + part.len()).min(end);
        if lo < hi {
            x.xor_lane(s, lo - start, &part[lo - offset..hi - offset]);
        }
        offset += part.len();
    }
    if b + 1 == task.blocks() {
        // SHAKE's domain bits and the first padding bit, then the last.
        x.xor_lane(s, task.input_len() - start, &[0x1f]);
        x.xor_lane(s, rate - 1, &[0x80]);
    }
}

/// Take what `lane`'s task needs from the block lane `s` has just produced.
/// Returns whether the task is complete.
fn squeeze_block(
    x: &impl Sponges,
    s: usize,
    task: &Task<'_>,
    lane: &mut Lane,
    polys: &mut [Poly],
) -> bool {
    match *task {
        Task::Uniform { slot, .. } => {
            let mut block = [0u8; RATE_128];
            x.read_lane(s, 0, &mut block);
            match polys.get_mut(slot) {
                Some(out) => {
                    lane.filled = rej_uniform_block(out, lane.filled, &block);
                    lane.filled >= N
                }
                None => true,
            }
        }
        Task::Bounded { eta, slot, .. } => {
            let mut block = [0u8; RATE_256];
            x.read_lane(s, 0, &mut block);
            let done = match polys.get_mut(slot) {
                Some(out) => {
                    lane.filled = rej_bounded_block(out, lane.filled, &block, eta);
                    lane.filled >= N
                }
                None => true,
            };
            block.zeroize();
            done
        }
        Task::Mask { gamma1, slot, .. } => {
            // FIPS 204's BitUnpack with `b = gamma1`, as `encode::bit_unpack`
            // computes it, four bytes at a time: bits are taken least
            // significant first, and each `bits`-bit value `v` becomes
            // `gamma1 - v`. A value is 18 or 20 bits and fewer than that are
            // held between words, so a word completes at most two, and the
            // window never holds more than 51 bits. How many a word
            // completes depends on the counts alone, never on the bits.
            let bits = z_bits(gamma1);
            let need = packed_len(bits);
            let take = need.saturating_sub(lane.got).min(RATE_256);
            let mut block = [0u8; RATE_256];
            x.read_lane(s, 0, &mut block[..take]);
            lane.got += take;
            let mask = (1u64 << bits) - 1;
            if let Some(out) = polys.get_mut(slot) {
                // Every block is a whole number of words: 136 bytes, and
                // the last of 640 or 576 takes 96 or 32. A tail of bytes,
                // which no parameter set has, would be taken one at a time.
                let words = block[..take].chunks_exact(4);
                let tail = words.remainder();
                let words = words
                    .map(|w| (u32::from_le_bytes([w[0], w[1], w[2], w[3]]), 32))
                    .chain(tail.iter().map(|&b| (u32::from(b), 8)));
                for (w, n) in words {
                    lane.window |= u64::from(w) << lane.held;
                    lane.held += n;
                    while lane.held >= bits {
                        if let Some(c) = out.c.get_mut(lane.filled) {
                            *c = gamma1 - (lane.window & mask) as i32;
                        }
                        lane.window >>= bits;
                        lane.held -= bits;
                        lane.filled += 1;
                    }
                }
            }
            block.zeroize();
            if lane.got < need {
                return false;
            }
            core::slice::from_mut(&mut lane.window).zeroize();
            true
        }
    }
}

/// Run every task, writing each result to its slot: eight lanes at a time
/// where the eight-way permutation is one vector permutation and saves
/// permutations, four otherwise.
///
/// A slot outside `polys` discards the result rather than panicking; every
/// caller here passes slots it sized the array for.
pub(crate) fn run(tasks: &[Task<'_>], polys: &mut [Poly]) {
    #[cfg(test)]
    match WIDTH.with(|w| w.get()) {
        4 => return schedule::<_, 4>(KeccakX4::zeroed(), tasks, polys),
        8 => return schedule::<_, 8>(KeccakX8::zeroed(), tasks, polys),
        _ => {}
    }
    if KeccakX8::is_available() && eight_lanes_save_permutations(tasks) {
        schedule::<_, 8>(KeccakX8::zeroed(), tasks, polys);
    } else {
        schedule::<_, 4>(KeccakX4::zeroed(), tasks, polys);
    }
}

/// Whether eight lanes need fewer permutations than four for `tasks`,
/// estimated: no fewer than the longest task, and no fewer than the work
/// shared out evenly. The eight-way permutation costs about what the
/// four-way one does, so it is worth taking only when it saves some.
fn eight_lanes_save_permutations(tasks: &[Task<'_>]) -> bool {
    let (mut longest, mut total) = (0, 0);
    for task in tasks {
        let blocks = task.blocks() + task.squeezes();
        longest = longest.max(blocks);
        total += blocks;
    }
    longest.max(total.div_ceil(8)) < longest.max(total.div_ceil(4))
}

#[cfg(test)]
std::thread_local! {
    /// Set to 4 or 8 to make `run` use that width on this thread, so both
    /// schedules are tested whatever the CPU would choose.
    static WIDTH: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// [`run`] over `x`, whatever its width: each lane takes the next task when
/// it is free.
#[inline(never)]
fn schedule<X: Sponges, const W: usize>(mut x: X, tasks: &[Task<'_>], polys: &mut [Poly]) {
    let mut lanes: [Option<Lane>; W] = core::array::from_fn(|_| None);
    let mut next = 0;
    loop {
        for (s, slot) in lanes.iter_mut().enumerate() {
            loop {
                match slot {
                    None => {
                        let Some(task) = tasks.get(next) else {
                            break;
                        };
                        x.reset_lane(s);
                        absorb_block(&mut x, s, task, 0);
                        *slot = Some(Lane {
                            task: next,
                            absorbed: 1,
                            filled: 0,
                            got: 0,
                            window: 0,
                            held: 0,
                        });
                        next += 1;
                        break;
                    }
                    Some(lane) => {
                        let task = &tasks[lane.task];
                        if lane.absorbed < task.blocks() {
                            absorb_block(&mut x, s, task, lane.absorbed);
                            lane.absorbed += 1;
                            break;
                        }
                        // The permutation since the last visit produced a
                        // block of output.
                        if squeeze_block(&x, s, task, lane, polys) {
                            // Done: the lane takes the next task in this
                            // same step.
                            *slot = None;
                            continue;
                        }
                        break;
                    }
                }
            }
        }
        if lanes.iter().all(Option::is_none) {
            break;
        }
        x.permute();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::{expand_mask_poly, rej_bounded_poly, rej_ntt_poly};

    fn check_at(width: usize) {
        WIDTH.with(|w| w.set(width));
        let rho: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
        let seed: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(11) ^ 0x3c);
        let mut tasks = std::vec::Vec::new();
        let mut slot = 0;
        for r in 0..5u8 {
            for s in 0..7u8 {
                tasks.push(Task::Uniform {
                    rho: &rho,
                    index: [s, r],
                    slot,
                });
                slot += 1;
                if (r + s) % 3 == 0 {
                    for eta in [2, 4] {
                        tasks.push(Task::Bounded {
                            seed: &seed,
                            nonce: (u16::from(r) * 300 + u16::from(s)).to_le_bytes(),
                            eta,
                            slot,
                        });
                        slot += 1;
                    }
                }
                if (r + s) % 4 == 1 {
                    for gamma1 in [1 << 17, 1 << 19] {
                        tasks.push(Task::Mask {
                            seed: &seed,
                            index: (u16::from(r) * 7 + u16::from(s)).to_le_bytes(),
                            gamma1,
                            slot,
                        });
                        slot += 1;
                    }
                }
            }
        }
        let mut polys = std::vec![Poly::ZERO; slot];
        run(&tasks, &mut polys);
        WIDTH.with(|w| w.set(0));

        let mut checked = 0;
        for task in &tasks {
            match *task {
                Task::Uniform { rho, index, slot } => {
                    assert_eq!(
                        polys[slot],
                        rej_ntt_poly(rho, index[0], index[1]),
                        "uniform {index:?}"
                    );
                }
                Task::Bounded {
                    seed,
                    nonce,
                    eta,
                    slot,
                } => {
                    let nonce = u16::from_le_bytes(nonce);
                    assert_eq!(
                        polys[slot],
                        rej_bounded_poly(seed, nonce, eta),
                        "bounded {nonce} {eta}"
                    );
                }
                Task::Mask {
                    seed,
                    index,
                    gamma1,
                    slot,
                } => {
                    let index = u16::from_le_bytes(index);
                    assert_eq!(
                        polys[slot],
                        expand_mask_poly(seed, index, gamma1),
                        "mask {index} {gamma1}"
                    );
                }
            }
            checked += 1;
        }
        assert!(checked > 55, "the comparison did not run");
    }

    /// Every task kind, mixed, at four lanes: the same bytes as the
    /// single-stream samplers.
    #[test]
    fn scheduled_tasks_match_the_single_stream_samplers() {
        check_at(4);
    }

    /// The same at eight lanes, whatever the CPU (on one without AVX-512
    /// the eight permutations are scalar, and still correct).
    #[test]
    fn eight_lane_schedule_matches_the_single_stream_samplers() {
        check_at(8);
    }
}
