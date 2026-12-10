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

#[cfg(feature = "std")]
use crate::encode::{bit_pack, packed_len, simple_bit_pack, T0_BITS, T1_BITS};
use crate::poly::{Poly, N};
#[cfg(feature = "std")]
use crate::rounding::{power2round_normalized_poly, reduce_sum, D};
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
}

impl Task<'_> {
    /// Blocks to absorb: every ML-DSA task input (`34` bytes for `Uniform`,
    /// `66` for `Bounded`) fits in one sponge block.
    fn blocks(&self) -> usize {
        1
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
        }
    }
}

/// A lane's progress through its current task.
#[derive(Clone, Copy)]
struct Lane {
    task: usize,
    /// Blocks absorbed so far.
    absorbed: usize,
    /// Coefficients written so far.
    filled: usize,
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
///
/// Every task in ML-DSA has an input shorter than its rate (`34 < 168` for
/// `Uniform`, `66 < 136` for `Bounded`), so all inputs absorb in a single
/// block.
fn absorb_block(x: &mut impl Sponges, s: usize, task: &Task<'_>, b: usize) {
    debug_assert_eq!(b, 0);
    let _ = b;
    match *task {
        Task::Uniform { rho, index, .. } => {
            x.xor_lane(s, 0, rho);
            x.xor_lane(s, 32, &[index[0], index[1], 0x1f]);
            x.xor_lane(s, RATE_128 - 1, &[0x80]);
        }
        Task::Bounded { seed, nonce, .. } => {
            x.xor_lane(s, 0, seed);
            x.xor_lane(s, 64, &[nonce[0], nonce[1], 0x1f]);
            x.xor_lane(s, RATE_256 - 1, &[0x80]);
        }
    }
}

/// Take what `lane`'s task needs from the block lane `s` has just produced.
/// Returns whether the task is complete. `block` is a shared scratch buffer
/// owned by [`schedule`] and wiped once when the schedule finishes if any
/// secret task ran.
fn squeeze_block(
    x: &impl Sponges,
    s: usize,
    task: &Task<'_>,
    lane: &mut Lane,
    block: &mut [u8; RATE_128],
    polys: &mut [Poly],
) -> bool {
    match *task {
        Task::Uniform { slot, .. } => {
            x.read_lane(s, 0, block);
            match polys.get_mut(slot) {
                Some(out) => {
                    lane.filled = rej_uniform_block(out, lane.filled, block);
                    lane.filled >= N
                }
                None => true,
            }
        }
        Task::Bounded { eta, slot, .. } => {
            x.read_lane(s, 0, &mut block[..RATE_256]);
            match polys.get_mut(slot) {
                Some(out) => {
                    lane.filled = rej_bounded_block(out, lane.filled, &block[..RATE_256], eta);
                    lane.filled >= N
                }
                None => true,
            }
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
    pub(crate) static WIDTH: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// [`run`] over `x`, whatever its width: each lane takes the next task when
/// it is free.
#[inline(never)]
fn schedule<X: Sponges, const W: usize>(mut x: X, tasks: &[Task<'_>], polys: &mut [Poly]) {
    let mut lanes: [Option<Lane>; W] = [None; W];
    let mut block = [0u8; RATE_128];
    let has_secrets = tasks.iter().any(|t| matches!(t, Task::Bounded { .. }));
    let mut next = 0;
    loop {
        for (s, slot) in lanes.iter_mut().enumerate() {
            loop {
                match slot {
                    None => {
                        let Some(task) = tasks.get(next) else {
                            break;
                        };
                        if next >= W {
                            x.reset_lane(s);
                        }
                        absorb_block(&mut x, s, task, 0);
                        *slot = Some(Lane {
                            task: next,
                            absorbed: 1,
                            filled: 0,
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
                        if squeeze_block(&x, s, task, lane, &mut block, polys) {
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
    if has_secrets {
        block.zeroize();
    }
}

/// `ExpandMask(rho', kappa)` for `y.len()` polynomials in lockstep, four or
/// eight lanes at a time.
///
/// Every polynomial of `ExpandMask` has the exact same length (576 bytes at
/// `gamma1 = 2^17`, 640 at `gamma1 = 2^19`, five SHAKE-256 blocks either way)
/// and no rejection sampling, so all lanes start and finish together without a
/// dynamic task queue, unpacking directly in 9-byte (18-bit) or 5-byte
/// (20-bit) groups using one 144-byte scratch buffer and a single wipe at the
/// end. Constant time: every loop bound and carry length is fixed by `gamma1`
/// and the block index.
pub(crate) fn expand_mask(rho_prime: &[u8; 64], kappa: u16, gamma1: i32, y: &mut [Poly]) {
    #[cfg(test)]
    match WIDTH.with(|w| w.get()) {
        4 => {
            return expand_mask_chunks::<KeccakX4, 4>(
                KeccakX4::zeroed,
                rho_prime,
                kappa,
                gamma1,
                y,
            );
        }
        8 => {
            return expand_mask_chunks::<KeccakX8, 8>(
                KeccakX8::zeroed,
                rho_prime,
                kappa,
                gamma1,
                y,
            );
        }
        _ => {}
    }
    if y.len() > 4 && KeccakX8::is_available() {
        expand_mask_chunks::<KeccakX8, 8>(KeccakX8::zeroed, rho_prime, kappa, gamma1, y);
    } else {
        expand_mask_chunks::<KeccakX4, 4>(KeccakX4::zeroed, rho_prime, kappa, gamma1, y);
    }
}

fn expand_mask_chunks<X: Sponges, const W: usize>(
    new_x: fn() -> X,
    rho_prime: &[u8; 64],
    mut kappa: u16,
    gamma1: i32,
    y: &mut [Poly],
) {
    for chunk in y.chunks_mut(W) {
        expand_mask_batch::<X, W>(new_x(), rho_prime, kappa, gamma1, chunk);
        kappa = kappa.wrapping_add(chunk.len() as u16);
    }
}

#[inline(never)]
fn expand_mask_batch<X: Sponges, const W: usize>(
    mut x: X,
    rho_prime: &[u8; 64],
    kappa: u16,
    gamma1: i32,
    y: &mut [Poly],
) {
    let count = y.len();
    for s in 0..count {
        let idx = kappa.wrapping_add(s as u16).to_le_bytes();
        x.xor_lane(s, 0, rho_prime);
        x.xor_lane(s, 64, &[idx[0], idx[1], 0x1f]);
        x.xor_lane(s, RATE_256 - 1, &[0x80]);
    }
    let mut buf = [0u8; RATE_256 + 8];
    let mut carry = [[0u8; 4]; W];

    if gamma1 == (1 << 17) {
        // 18 bits per coefficient -> 9 bytes = 4 coefficients, 576 bytes total
        // = 4 * 136 + 32. Carry length on block `blk` is `blk` bytes (`0..=4`).
        for blk in 0..5usize {
            x.permute();
            let carry_len = blk;
            let take = if blk < 4 { RATE_256 } else { 32 };
            let total = carry_len + take;
            let groups = total / 9;
            let used = groups * 9;
            let next_carry = total - used;
            let out_start = blk * 60;
            for (s, out) in y.iter_mut().enumerate() {
                buf[..carry_len].copy_from_slice(&carry[s][..carry_len]);
                x.read_lane(s, 0, &mut buf[carry_len..total]);
                for (c, d) in out.c[out_start..out_start + groups * 4]
                    .chunks_exact_mut(4)
                    .zip(buf[..used].chunks_exact(9))
                {
                    let lo = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
                    let hi = u64::from(d[8]);
                    c[0] = gamma1 - (lo & 0x0003_ffff) as i32;
                    c[1] = gamma1 - ((lo >> 18) & 0x0003_ffff) as i32;
                    c[2] = gamma1 - ((lo >> 36) & 0x0003_ffff) as i32;
                    c[3] = gamma1 - (((lo >> 54) | (hi << 10)) & 0x0003_ffff) as i32;
                }
                carry[s][..next_carry].copy_from_slice(&buf[used..total]);
            }
        }
    } else {
        debug_assert_eq!(gamma1, 1 << 19);
        // 20 bits per coefficient -> 5 bytes = 2 coefficients, 640 bytes total
        // = 4 * 136 + 96. Carry length on block `blk` is `blk` bytes (`0..=4`).
        for blk in 0..5usize {
            x.permute();
            let carry_len = blk;
            let take = if blk < 4 { RATE_256 } else { 96 };
            let total = carry_len + take;
            let groups = total / 5;
            let used = groups * 5;
            let next_carry = total - used;
            let out_start = blk * 54;
            for (s, out) in y.iter_mut().enumerate() {
                buf[..carry_len].copy_from_slice(&carry[s][..carry_len]);
                x.read_lane(s, 0, &mut buf[carry_len..total]);
                for (c, d) in out.c[out_start..out_start + groups * 2]
                    .chunks_exact_mut(2)
                    .zip(buf[..used].chunks_exact(5))
                {
                    let w = u64::from(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
                        | (u64::from(d[4]) << 32);
                    c[0] = gamma1 - (w & 0x000f_ffff) as i32;
                    c[1] = gamma1 - ((w >> 20) & 0x000f_ffff) as i32;
                }
                carry[s][..next_carry].copy_from_slice(&buf[used..total]);
            }
        }
    }
    buf.zeroize();
    for c in carry.iter_mut() {
        c.zeroize();
    }
}

/// One sampling task in [`keygen_with_hash`].
#[cfg(feature = "std")]
#[derive(Clone, Copy)]
enum KeygenWork {
    /// `A[row][col] = RejNTTPoly(rho || col || row)`.
    Matrix { row: usize, col: usize },
    /// `s1[col] = RejBoundedPoly(rho', col)`.
    S1 { col: usize },
    /// `s2[row] = RejBoundedPoly(rho', L + row)`.
    S2 { row: usize },
}

/// What a lane is currently executing inside [`keygen_schedule`].
#[cfg(feature = "std")]
#[derive(Clone, Copy)]
enum KeygenLane {
    Free,
    Matrix {
        row: usize,
        col: usize,
        filled: usize,
    },
    S1 {
        col: usize,
        filled: usize,
    },
    S2 {
        row: usize,
        filled: usize,
    },
    Hash,
}

/// Progress of the overlapped `tr = SHAKE256(pk, 64)` lane inside
/// [`keygen_schedule`].
#[cfg(feature = "std")]
#[derive(Clone, Copy)]
enum HashState {
    /// Waiting for the first 136-byte block of `pk` to be encoded.
    Pending,
    /// Running in `lane`, having absorbed `absorbed` blocks so far.
    Running { lane: usize, absorbed: usize },
    /// Parked in `saved_hash` while waiting for the next row of `pk` to finish.
    Paused { absorbed: usize },
    /// 64-byte `tr` written to `tr_out`.
    Done,
}

/// Task `idx` of key generation, ordered so row 0 of `A`, all of `s1`, and
/// `s2[0]` finish on the earliest possible permutation and unlock `H(pk, 64)`
/// while rows `1..K` of `A` are still squeezing.
///
/// Order: `A[0][0..L]`, `s1[0..L]`, `s2[0]`, then for each `r` in `1..K`:
/// `s2[r]` followed by `A[r][0..L]`.
#[cfg(feature = "std")]
#[inline]
fn keygen_work<const K: usize, const L: usize>(idx: usize) -> Option<KeygenWork> {
    if idx < L {
        Some(KeygenWork::Matrix { row: 0, col: idx })
    } else if idx < 2 * L {
        Some(KeygenWork::S1 { col: idx - L })
    } else if idx == 2 * L {
        Some(KeygenWork::S2 { row: 0 })
    } else {
        let rem = idx - (2 * L + 1);
        let row = 1 + rem / (L + 1);
        if row >= K {
            return None;
        }
        let off = rem % (L + 1);
        if off == 0 {
            Some(KeygenWork::S2 { row })
        } else {
            Some(KeygenWork::Matrix { row, col: off - 1 })
        }
    }
}

/// Xor block `block` of `pk` (with SHAKE-256 `0x1f`/`0x80` padding on the
/// final block) into `lane`.
#[cfg(feature = "std")]
#[inline]
fn absorb_shake256_block(
    x: &mut impl Sponges,
    lane: usize,
    data: &[u8],
    block: usize,
    total_blocks: usize,
) {
    let start = block * RATE_256;
    let end = (start + RATE_256).min(data.len());
    if start < end {
        x.xor_lane(lane, 0, &data[start..end]);
    }
    if block + 1 == total_blocks {
        x.xor_lane(lane, data.len() - start, &[0x1f]);
        x.xor_lane(lane, RATE_256 - 1, &[0x80]);
    }
}

/// Key generation's Keccak schedule with `tr = H(pk, 64)` overlapped against
/// `ExpandA` and `ExpandS`.
///
/// Populates `a` (`K * L` polynomials, kept on the caller's heap so keygen's
/// FIPS 140-3 pairwise consistency test can reuse the verified public matrix),
/// encodes `pk[32..]` (`t1`), `sk[SK_S1_AT..]` (`s1`, `s2`, `t0`), and writes
/// `tr = SHAKE256(pk, 64)` to `tr_out`. Uses `s_buf` (`L + K` polynomials on
/// the caller's heap) for `NTT(s1)` and `s2`, and wipes all secret temporaries
/// (including `s_buf`) before returning.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn keygen_with_hash<const K: usize, const L: usize>(
    rho: &[u8; 32],
    rho_prime: &[u8; 64],
    eta: i32,
    eta_bits: u32,
    a: &mut [Poly],
    s_buf: &mut [Poly],
    pk: &mut [u8],
    sk_s1_s2_t0: &mut [u8],
    tr_out: &mut [u8; 64],
) {
    #[cfg(test)]
    match WIDTH.with(|w| w.get()) {
        4 => {
            return keygen_schedule::<_, 4, K, L>(
                KeccakX4::zeroed(),
                rho,
                rho_prime,
                eta,
                eta_bits,
                a,
                s_buf,
                pk,
                sk_s1_s2_t0,
                tr_out,
            );
        }
        8 => {
            return keygen_schedule::<_, 8, K, L>(
                KeccakX8::zeroed(),
                rho,
                rho_prime,
                eta,
                eta_bits,
                a,
                s_buf,
                pk,
                sk_s1_s2_t0,
                tr_out,
            );
        }
        _ => {}
    }
    if KeccakX8::is_available() {
        keygen_schedule::<_, 8, K, L>(
            KeccakX8::zeroed(),
            rho,
            rho_prime,
            eta,
            eta_bits,
            a,
            s_buf,
            pk,
            sk_s1_s2_t0,
            tr_out,
        );
    } else {
        keygen_schedule::<_, 4, K, L>(
            KeccakX4::zeroed(),
            rho,
            rho_prime,
            eta,
            eta_bits,
            a,
            s_buf,
            pk,
            sk_s1_s2_t0,
            tr_out,
        );
    }
}

#[cfg(feature = "std")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn keygen_schedule<X: Sponges, const W: usize, const K: usize, const L: usize>(
    mut x: X,
    rho: &[u8; 32],
    rho_prime: &[u8; 64],
    eta: i32,
    eta_bits: u32,
    a: &mut [Poly],
    s_buf: &mut [Poly],
    pk: &mut [u8],
    sk_s1_s2_t0: &mut [u8],
    tr_out: &mut [u8; 64],
) {
    let s_len = packed_len(eta_bits);
    let t1_len = packed_len(T1_BITS);
    let t0_len = packed_len(T0_BITS);
    let s2_off = L * s_len;
    let t0_off = s2_off + K * s_len;
    let hash_blocks = pk.len() / RATE_256 + 1;

    debug_assert_eq!(a.len(), K * L);
    debug_assert_eq!(s_buf.len(), L + K);
    debug_assert_eq!(pk.len(), 32 + K * t1_len);
    debug_assert_eq!(sk_s1_s2_t0.len(), t0_off + K * t0_len);

    let (s1_hat, s2_vec) = s_buf.split_at_mut(L);

    let mut lanes = [KeygenLane::Free; W];
    let mut block = [0u8; RATE_128];
    let mut s1_done = 0usize;
    let mut row_s2_done = [false; K];
    let mut row_a_done = [0usize; K];
    let mut next_row = 0usize;
    let mut pk_ready = 32usize;
    let mut next_work = 0usize;
    let mut hash_state = HashState::Pending;
    let mut saved_hash = [0u8; 200];

    let mut t = Poly::ZERO;
    let mut t1 = Poly::ZERO;
    let mut t0 = Poly::ZERO;

    loop {
        // 1. Collect output from the permutation that just completed.
        for (lane, slot) in lanes.iter_mut().enumerate() {
            match *slot {
                KeygenLane::Free => {}
                KeygenLane::Matrix {
                    row,
                    col,
                    mut filled,
                } => {
                    x.read_lane(lane, 0, &mut block);
                    filled = rej_uniform_block(&mut a[row * L + col], filled, &block);
                    if filled >= N {
                        row_a_done[row] += 1;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::Matrix { row, col, filled };
                    }
                }
                KeygenLane::S1 { col, mut filled } => {
                    x.read_lane(lane, 0, &mut block[..RATE_256]);
                    filled = rej_bounded_block(&mut s1_hat[col], filled, &block[..RATE_256], eta);
                    if filled >= N {
                        bit_pack(
                            &s1_hat[col],
                            eta,
                            eta_bits,
                            &mut sk_s1_s2_t0[col * s_len..(col + 1) * s_len],
                        );
                        s1_hat[col].ntt();
                        s1_done += 1;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::S1 { col, filled };
                    }
                }
                KeygenLane::S2 { row, mut filled } => {
                    x.read_lane(lane, 0, &mut block[..RATE_256]);
                    filled = rej_bounded_block(&mut s2_vec[row], filled, &block[..RATE_256], eta);
                    if filled >= N {
                        bit_pack(
                            &s2_vec[row],
                            eta,
                            eta_bits,
                            &mut sk_s1_s2_t0[s2_off + row * s_len..][..s_len],
                        );
                        row_s2_done[row] = true;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::S2 { row, filled };
                    }
                }
                KeygenLane::Hash => {
                    if let HashState::Running { absorbed, .. } = hash_state {
                        if absorbed == hash_blocks {
                            x.read_lane(lane, 0, tr_out);
                            hash_state = HashState::Done;
                            *slot = KeygenLane::Free;
                        }
                    }
                }
            }
        }

        // 2. Encode any newly completed rows of `t = A*s1 + s2` into `pk` and `sk`.
        if s1_done == L {
            while next_row < K && row_s2_done[next_row] && row_a_done[next_row] == L {
                let r = next_row;
                t = Poly::ZERO;
                for (s, sh) in s1_hat.iter().enumerate() {
                    t.pointwise_acc(&a[r * L + s], sh);
                }
                reduce_sum(&mut t);
                t.inv_ntt();
                t.add_assign(&s2_vec[r]);
                t.normalize();
                power2round_normalized_poly(&t, &mut t1, &mut t0);
                simple_bit_pack(&t1, T1_BITS, &mut pk[32 + r * t1_len..][..t1_len]);
                bit_pack(
                    &t0,
                    1 << (D - 1),
                    T0_BITS,
                    &mut sk_s1_s2_t0[t0_off + r * t0_len..][..t0_len],
                );
                s2_vec[r].zeroize();
                pk_ready = 32 + (r + 1) * t1_len;
                next_row += 1;
            }
        }

        // 3. Advance, park, or start the `H(pk, 64)` lane.
        match hash_state {
            HashState::Running { lane, absorbed } => {
                let block_end = ((absorbed + 1) * RATE_256).min(pk.len());
                if pk_ready >= block_end {
                    absorb_shake256_block(&mut x, lane, pk, absorbed, hash_blocks);
                    hash_state = HashState::Running {
                        lane,
                        absorbed: absorbed + 1,
                    };
                } else {
                    x.read_lane(lane, 0, &mut saved_hash);
                    lanes[lane] = KeygenLane::Free;
                    hash_state = HashState::Paused { absorbed };
                }
            }
            HashState::Pending => {
                let block_end = RATE_256.min(pk.len());
                if pk_ready >= block_end {
                    if let Some(lane) = lanes.iter().position(|l| matches!(l, KeygenLane::Free)) {
                        x.reset_lane(lane);
                        absorb_shake256_block(&mut x, lane, pk, 0, hash_blocks);
                        lanes[lane] = KeygenLane::Hash;
                        hash_state = HashState::Running { lane, absorbed: 1 };
                    }
                }
            }
            HashState::Paused { absorbed } => {
                let block_end = ((absorbed + 1) * RATE_256).min(pk.len());
                if pk_ready >= block_end {
                    if let Some(lane) = lanes.iter().position(|l| matches!(l, KeygenLane::Free)) {
                        x.reset_lane(lane);
                        x.xor_lane(lane, 0, &saved_hash);
                        absorb_shake256_block(&mut x, lane, pk, absorbed, hash_blocks);
                        lanes[lane] = KeygenLane::Hash;
                        hash_state = HashState::Running {
                            lane,
                            absorbed: absorbed + 1,
                        };
                    }
                }
            }
            HashState::Done => {}
        }

        // 4. Fill remaining free lanes with the next sampling tasks.
        for (lane, slot) in lanes.iter_mut().enumerate() {
            if !matches!(slot, KeygenLane::Free) {
                continue;
            }
            let Some(work) = keygen_work::<K, L>(next_work) else {
                break;
            };
            if next_work >= W {
                x.reset_lane(lane);
            }
            next_work += 1;
            match work {
                KeygenWork::Matrix { row, col } => {
                    x.xor_lane(lane, 0, rho);
                    x.xor_lane(lane, 32, &[col as u8, row as u8, 0x1f]);
                    x.xor_lane(lane, RATE_128 - 1, &[0x80]);
                    *slot = KeygenLane::Matrix {
                        row,
                        col,
                        filled: 0,
                    };
                }
                KeygenWork::S1 { col } => {
                    let nonce = (col as u16).to_le_bytes();
                    x.xor_lane(lane, 0, rho_prime);
                    x.xor_lane(lane, 64, &[nonce[0], nonce[1], 0x1f]);
                    x.xor_lane(lane, RATE_256 - 1, &[0x80]);
                    *slot = KeygenLane::S1 { col, filled: 0 };
                }
                KeygenWork::S2 { row } => {
                    let nonce = ((L + row) as u16).to_le_bytes();
                    x.xor_lane(lane, 0, rho_prime);
                    x.xor_lane(lane, 64, &[nonce[0], nonce[1], 0x1f]);
                    x.xor_lane(lane, RATE_256 - 1, &[0x80]);
                    *slot = KeygenLane::S2 { row, filled: 0 };
                }
            }
        }

        if lanes.iter().all(|l| matches!(l, KeygenLane::Free)) {
            break;
        }
        x.permute();
    }

    for p in s1_hat.iter_mut() {
        p.zeroize();
    }
    for p in s2_vec.iter_mut() {
        p.zeroize();
    }
    t.zeroize();
    t0.zeroize();
    block.zeroize();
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

    /// Lockstep `expand_mask` agrees with `expand_mask_poly` across both
    /// `gamma1` widths, all parameter-set lengths (`4, 5, 7`), edge `kappa`
    /// values, and both four-lane and eight-lane schedules.
    #[test]
    fn expand_mask_matches_single_stream_at_both_widths() {
        let seed: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(23) ^ 0x6a);
        for width in [4usize, 8] {
            WIDTH.with(|w| w.set(width));
            for (l, gamma1) in [(4usize, 1 << 17), (5, 1 << 19), (7, 1 << 19)] {
                for kappa in [0u16, l as u16, 3 * l as u16, u16::MAX - l as u16] {
                    let mut got = std::vec![Poly::ZERO; l];
                    expand_mask(&seed, kappa, gamma1, &mut got);
                    for (s, p) in got.iter().enumerate() {
                        assert_eq!(
                            *p,
                            expand_mask_poly(&seed, kappa + s as u16, gamma1),
                            "width {width}, l {l}, gamma1 {gamma1}, kappa {kappa}, s {s}"
                        );
                    }
                }
            }
            WIDTH.with(|w| w.set(0));
        }
    }
}
