//! ML-KEM's Keccak calls, run four at a time over a four-way permutation.
//!
//! # Why a scheduler rather than batches of four
//!
//! Almost all of ML-KEM's time is Keccak, and almost all of its Keccak calls
//! are independent of one another: the `k * k` SampleNTT streams that expand
//! the matrix, the noise PRFs, and in decapsulation the hash check `H(ek)` and
//! the rejection key `J(z || c)`. A four-way permutation runs four of them
//! for little more than the price of one.
//!
//! Grouping the calls in fours fits them badly. ML-KEM-768 has nine matrix
//! entries, which is two full groups and one with three lanes idle, and
//! `H(ek)` is one stream nine permutations long that a group of four would
//! run beside three idle lanes. The calls are different lengths, and a
//! SampleNTT stream's length is not even known in advance: it squeezes until
//! it has accepted 256 candidates.
//!
//! So each lane runs a queue instead. A lane takes the next task, absorbs it
//! a block per permutation, squeezes it a block per permutation until the
//! task is satisfied, and then takes the next, while the other three lanes do
//! the same with their own tasks. Every permutation is shared by whatever
//! four tasks are in flight. In encapsulation `H(ek)` occupies one lane for
//! nine permutations while the other three expand all nine matrix entries
//! in the same nine.
//!
//! # Four lanes or eight
//!
//! Where the CPU has AVX-512 the lanes are eight, on `ic_hash::KeccakX8`:
//! one permutation of eight states costs what one of four does (194 ns
//! against 181 ns on the Zen 5 part this was measured on), because the
//! register-resident assembly kernel is bound by the dependent rounds rather
//! than by the vector pipes. [`run`] takes eight only when that saves
//! permutations; see [`eight_lanes_save_permutations`]. A schedule bound by one long hash,
//! as encapsulation's is, takes the same number of permutations on either,
//! and then four lanes do less scalar work around each. Key generation's
//! Keccak schedule went from 2.6-2.9 us to 2.3-2.4 us, decapsulation's
//! shorter.
//!
//! # Trusting it
//!
//! Each task's output is the same bytes the single-stream code produces;
//! `scheduled_tasks_match_the_single_stream_functions` checks every task
//! kind, over task lists long enough that lanes are reused and tasks of
//! different lengths finish on different permutations.
//!
//! # Constant time
//!
//! The schedule depends on the lengths of the inputs, which are fixed by the
//! parameter set, and on how many SampleNTT candidates are rejected, which
//! depends only on the public seed `rho`. The noise tasks read a fixed number
//! of bytes whatever their value, and the secret bytes they read pass
//! through a per-lane buffer that is cleared before the schedule returns.

use crate::encode::byte_encode;
use crate::poly::{Poly, N};
use crate::sample::{rej_uniform, sample_poly_cbd};
use ic_core::Zeroize;
use ic_hash::{KeccakX4, KeccakX8};

/// SHAKE128's rate, for SampleNTT.
const RATE_128: usize = 168;
/// The rate SHA3-256 and SHAKE256 share.
const RATE_256: usize = 136;

/// One Keccak call, and where its result goes.
#[derive(Clone, Copy)]
pub(crate) enum Task<'a> {
    /// 32 bytes of SHA3-256 (`domain = 0x06`) or SHAKE256 (`0x1f`) over the
    /// concatenation of `parts`, into `hashes[slot]`.
    Hash {
        parts: [&'a [u8]; 2],
        domain: u8,
        slot: usize,
    },
    /// `SampleNTT(rho || index)`, into `polys[slot]`.
    Uniform {
        rho: &'a [u8; 32],
        index: [u8; 2],
        slot: usize,
    },
    /// `SamplePolyCBD_eta(PRF_eta(seed, nonce))`, into `polys[slot]`. `eta` is
    /// 2 or 3.
    Noise {
        seed: &'a [u8; 32],
        nonce: u8,
        eta: usize,
        slot: usize,
    },
}

impl Task<'_> {
    /// Blocks to absorb: every full block, then one holding the remainder
    /// and the padding.
    fn blocks(&self) -> usize {
        match self {
            Task::Uniform { .. } | Task::Noise { .. } => 1,
            Task::Hash { parts, .. } => (parts[0].len() + parts[1].len()) / RATE_256 + 1,
        }
    }
}

/// A lane's progress through its current task.
#[derive(Clone, Copy)]
struct Lane {
    task: usize,
    /// Blocks absorbed so far.
    absorbed: usize,
    /// Blocks the task absorbs in all, [`Task::blocks`].
    blocks: usize,
    /// Coefficients accepted so far, for SampleNTT.
    filled: usize,
    /// Noise PRF output gathered so far, in the lane's PRF buffer.
    got: usize,
}

/// Xor block `b` of `task`'s padded input into lane `s`.
fn absorb_block(x: &mut impl Sponges, s: usize, task: &Task<'_>, b: usize, blocks: usize) {
    match *task {
        Task::Uniform { rho, index, .. } => {
            x.xor_lane(s, 0, rho);
            x.xor_lane(s, 32, &[index[0], index[1], 0x1f]);
            x.xor_lane(s, RATE_128 - 1, &[0x80]);
        }
        Task::Noise { seed, nonce, .. } => {
            x.xor_lane(s, 0, seed);
            x.xor_lane(s, 32, &[nonce, 0x1f]);
            x.xor_lane(s, RATE_256 - 1, &[0x80]);
        }
        Task::Hash { parts, domain, .. } => {
            let start = b * RATE_256;
            let end = start + RATE_256;
            let mut offset = 0;
            for part in parts {
                // The overlap of this part, at [offset, offset + len), with the block.
                let lo = offset.max(start);
                let hi = (offset + part.len()).min(end);
                if lo < hi {
                    x.xor_lane(s, lo - start, &part[lo - offset..hi - offset]);
                }
                offset += part.len();
            }
            if b + 1 == blocks {
                x.xor_lane(s, offset - start, &[domain]);
                x.xor_lane(s, RATE_256 - 1, &[0x80]);
            }
        }
    }
}

/// Take what `lane`'s task needs from the block lane `s` has just produced.
/// Returns whether the task is complete.
#[allow(clippy::too_many_arguments)]
fn squeeze_block(
    x: &impl Sponges,
    s: usize,
    task: &Task<'_>,
    lane: &mut Lane,
    block: &mut [u8; RATE_128],
    prf: &mut [u8; 192],
    polys: &mut [Poly],
    hashes: &mut [[u8; 32]],
) -> bool {
    match *task {
        Task::Hash { slot, .. } => {
            if let Some(out) = hashes.get_mut(slot) {
                x.read_lane(s, 0, out);
            }
            true
        }
        Task::Uniform { slot, .. } => {
            x.read_lane(s, 0, block);
            match polys.get_mut(slot) {
                Some(out) => {
                    lane.filled = rej_uniform(out, lane.filled, block);
                    lane.filled >= N
                }
                None => true,
            }
        }
        Task::Noise { eta, slot, .. } => {
            let need = 64 * eta.clamp(2, 3);
            let take = (need - lane.got).min(RATE_256);
            x.read_lane(s, 0, &mut prf[lane.got..lane.got + take]);
            lane.got += take;
            if lane.got < need {
                return false;
            }
            if let Some(out) = polys.get_mut(slot) {
                sample_poly_cbd(need / 64, &prf[..need], out);
            }
            true
        }
    }
}

/// What the scheduler needs of a set of interleaved Keccak states: the
/// lane-by-lane interface of [`KeccakX4`] and [`KeccakX8`].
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

/// Run every task, writing each result to its slot: eight lanes at a time
/// where the eight-way permutation is one vector permutation, four where the
/// four-way one is.
///
/// A slot outside `polys` or `hashes` discards the result rather than
/// panicking; every caller here passes slots it sized the arrays for.
pub(crate) fn run(tasks: &[Task<'_>], polys: &mut [Poly], hashes: &mut [[u8; 32]]) {
    #[cfg(test)]
    if WIDTH_FOUR.with(|w| w.get()) {
        schedule::<_, 4>(KeccakX4::zeroed(), tasks, polys, hashes);
        return;
    }
    if KeccakX8::is_available() && eight_lanes_save_permutations(tasks) {
        schedule::<_, 8>(KeccakX8::zeroed(), tasks, polys, hashes);
    } else {
        schedule::<_, 4>(KeccakX4::zeroed(), tasks, polys, hashes);
    }
}

/// Whether eight lanes need fewer permutations than four for `tasks`, estimated:
/// no fewer than the longest task, and no fewer than the work shared out
/// evenly. A SampleNTT stream is counted at three blocks, which is what
/// 256 accepted candidates usually take.
///
/// The wider permutation costs about what the narrower one does, so wider is
/// better only when it saves permutations; a schedule bound by one long hash,
/// as encapsulation's is, takes the same number either way and pays more in
/// the scalar work around each.
fn eight_lanes_save_permutations(tasks: &[Task<'_>]) -> bool {
    let (mut longest, mut total) = (0, 0);
    for task in tasks {
        let blocks = match task {
            Task::Uniform { .. } => 3,
            Task::Noise { .. } => 1,
            // Both hashes the scheduler runs are at the 136-byte rate.
            Task::Hash { parts, .. } => (parts[0].len() + parts[1].len()) / RATE_256 + 1,
        };
        longest = longest.max(blocks);
        total += blocks;
    }
    longest.max(total.div_ceil(8)) < longest.max(total.div_ceil(4))
}

#[cfg(test)]
std::thread_local! {
    /// Set to make `run` use four lanes on this thread, so the narrower
    /// schedule is tested on a CPU that would take the wider one.
    pub(crate) static WIDTH_FOUR: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// [`run`] over `x`, whatever its width: each lane takes the next task when
/// it is free.
#[inline(never)]
fn schedule<X: Sponges, const W: usize>(
    mut x: X,
    tasks: &[Task<'_>],
    polys: &mut [Poly],
    hashes: &mut [[u8; 32]],
) {
    let mut lanes: [Option<Lane>; W] = [None; W];
    // Each lane's noise PRF output, gathered across blocks; cleared before
    // returning when any noise task ran, since it is the secret the noise is
    // sampled from.
    let has_noise = tasks.iter().any(|t| matches!(t, Task::Noise { .. }));
    let mut prf = [[0u8; 192]; W];
    let mut block = [0u8; RATE_128];
    let mut next = 0;
    loop {
        for (s, slot) in lanes.iter_mut().enumerate() {
            loop {
                match slot {
                    None => {
                        let Some(task) = tasks.get(next) else {
                            break;
                        };
                        let blocks = task.blocks();
                        if next >= W {
                            x.reset_lane(s);
                        }
                        absorb_block(&mut x, s, task, 0, blocks);
                        *slot = Some(Lane {
                            task: next,
                            absorbed: 1,
                            blocks,
                            filled: 0,
                            got: 0,
                        });
                        next += 1;
                        break;
                    }
                    Some(lane) => {
                        let task = &tasks[lane.task];
                        if lane.absorbed < lane.blocks {
                            absorb_block(&mut x, s, task, lane.absorbed, lane.blocks);
                            lane.absorbed += 1;
                            break;
                        }
                        // The permutation since the last visit produced a
                        // block of output.
                        if squeeze_block(&x, s, task, lane, &mut block, &mut prf[s], polys, hashes)
                        {
                            // Done: the lane is free for the next task now,
                            // in this same step.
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
    if has_noise {
        for p in prf.iter_mut() {
            p.zeroize();
        }
    }
}

/// Xor `PRF(seed, nonce)` padded for SHAKE256 into `lane`.
#[inline]
fn absorb_prf(x: &mut impl Sponges, lane: usize, seed: &[u8; 32], nonce: u8) {
    x.xor_lane(lane, 0, seed);
    x.xor_lane(lane, 32, &[nonce, 0x1f]);
    x.xor_lane(lane, RATE_256 - 1, &[0x80]);
}

/// Xor `SampleNTT(rho || i || j)` (transposed `A^T[i][j]`) padded for SHAKE128
/// into `lane`.
#[inline]
fn absorb_uniform_transposed<const K: usize>(
    x: &mut impl Sponges,
    lane: usize,
    rho: &[u8; 32],
    entry: usize,
) {
    x.xor_lane(lane, 0, rho);
    x.xor_lane(lane, 32, &[(entry / K) as u8, (entry % K) as u8, 0x1f]);
    x.xor_lane(lane, RATE_128 - 1, &[0x80]);
}

/// Expand `A^T` (`K * K` polynomials) and compute `H(ek) = SHA3-256(ek)` in
/// one specialised Keccak schedule without secret PRF buffers or generic task
/// dispatch.
///
/// Everything processed here (`ek`, `rho`, `A^T`, `H(ek)`) is public.
pub(crate) fn transposed_matrix_and_hash<const K: usize>(
    ek: &[u8],
    rho: &[u8; 32],
    at: &mut [Poly],
    hash_out: &mut [u8; 32],
) {
    debug_assert_eq!(at.len(), K * K);
    #[cfg(test)]
    if WIDTH_FOUR.with(|w| w.get()) {
        transposed_matrix_and_hash_with::<_, 4, K>(KeccakX4::zeroed(), ek, rho, at, hash_out);
        return;
    }
    // For K = 4 (16 entries + 12-block H(ek)), 8 lanes finish in 12 permutations
    // instead of ~16 on 4 lanes. For K = 2, 3, 4 lanes already finish in H(ek)'s
    // 6 or 9 permutations with lower per-permutation latency.
    if K == 4 && KeccakX8::is_available() {
        transposed_matrix_and_hash_with::<_, 8, K>(KeccakX8::zeroed(), ek, rho, at, hash_out);
    } else {
        transposed_matrix_and_hash_with::<_, 4, K>(KeccakX4::zeroed(), ek, rho, at, hash_out);
    }
}

#[inline(never)]
fn transposed_matrix_and_hash_with<X: Sponges, const W: usize, const K: usize>(
    mut x: X,
    ek: &[u8],
    rho: &[u8; 32],
    at: &mut [Poly],
    hash_out: &mut [u8; 32],
) {
    let kk = K * K;
    let hash_blocks = ek.len() / RATE_256 + 1;
    let mut block = [0u8; RATE_128];

    // Lane 0 absorbs `H(ek)` first; lanes 1..W start the first `W - 1` entries
    // of `A^T`. Every lane begins zeroed, so no `reset_lane` is needed here.
    absorb_hash_block(&mut x, 0, ek, 0, hash_blocks);
    let mut hash_absorbed = 1usize;

    let mut entry = [usize::MAX; W];
    let mut filled = [0usize; W];
    let mut next = 0usize;
    let mut active = 0usize;
    for (lane, slot) in entry.iter_mut().enumerate().skip(1) {
        if next < kk {
            absorb_uniform_transposed::<K>(&mut x, lane, rho, next);
            *slot = next;
            next += 1;
            active += 1;
        }
    }

    loop {
        x.permute();

        // Advance lane 0 (`H(ek)`, then any leftover matrix entry if `H(ek)`
        // finished first, as on K = 4 with 4 lanes).
        if hash_absorbed < hash_blocks {
            absorb_hash_block(&mut x, 0, ek, hash_absorbed, hash_blocks);
            hash_absorbed += 1;
        } else if hash_absorbed == hash_blocks {
            x.read_lane(0, 0, hash_out);
            hash_absorbed = usize::MAX;
            if next < kk {
                x.reset_lane(0);
                absorb_uniform_transposed::<K>(&mut x, 0, rho, next);
                entry[0] = next;
                filled[0] = 0;
                next += 1;
                active += 1;
            }
        } else if entry[0] != usize::MAX {
            x.read_lane(0, 0, &mut block);
            let f = rej_uniform(&mut at[entry[0]], filled[0], &block);
            if f >= N {
                if next < kk {
                    x.reset_lane(0);
                    absorb_uniform_transposed::<K>(&mut x, 0, rho, next);
                    entry[0] = next;
                    filled[0] = 0;
                    next += 1;
                } else {
                    entry[0] = usize::MAX;
                    active -= 1;
                }
            } else {
                filled[0] = f;
            }
        }

        // Advance the matrix-sampling lanes `1..W`.
        for lane in 1..W {
            let slot = entry[lane];
            if slot == usize::MAX {
                continue;
            }
            x.read_lane(lane, 0, &mut block);
            let f = rej_uniform(&mut at[slot], filled[lane], &block);
            if f >= N {
                if next < kk {
                    x.reset_lane(lane);
                    absorb_uniform_transposed::<K>(&mut x, lane, rho, next);
                    entry[lane] = next;
                    filled[lane] = 0;
                    next += 1;
                } else {
                    entry[lane] = usize::MAX;
                    active -= 1;
                }
            } else {
                filled[lane] = f;
            }
        }

        if hash_absorbed == usize::MAX && active == 0 {
            break;
        }
    }
}

/// Lockstep constant-time sampling of the `2 * K + 1` encryption noise
/// polynomials for coins `r`: `y` (`0..K`, width `eta1`), `e1` (`K..2*K`,
/// width `eta2`), and `e2` (`2*K`, width `eta2`).
///
/// Uses a single 128-byte PRF scratch buffer for `(eta1, eta2) = (2, 2)`
/// (ML-KEM-768 and ML-KEM-1024), wiped before returning, with zero dynamic
/// scheduling overhead.
pub(crate) fn encryption_noise<const K: usize>(
    r: &[u8; 32],
    eta1: usize,
    eta2: usize,
    noise: &mut [Poly],
) {
    debug_assert_eq!(noise.len(), 2 * K + 1);
    #[cfg(test)]
    let force_four = WIDTH_FOUR.with(|w| w.get());
    #[cfg(not(test))]
    let force_four = false;

    if !force_four && KeccakX8::is_available() {
        encryption_noise_with::<_, 8, K>(KeccakX8::zeroed(), r, eta1, eta2, noise);
    } else {
        encryption_noise_with::<_, 4, K>(KeccakX4::zeroed(), r, eta1, eta2, noise);
    }
}

#[inline(never)]
fn encryption_noise_with<X: Sponges, const W: usize, const K: usize>(
    mut x: X,
    r: &[u8; 32],
    eta1: usize,
    eta2: usize,
    noise: &mut [Poly],
) {
    if eta1 == 2 && eta2 == 2 {
        let total = 2 * K + 1;
        let mut buf = [0u8; 128];
        let mut base = 0usize;
        while base < total {
            let count = (total - base).min(W);
            for lane in 0..count {
                if base > 0 {
                    x.reset_lane(lane);
                }
                absorb_prf(&mut x, lane, r, (base + lane) as u8);
            }
            x.permute();
            for lane in 0..count {
                x.read_lane(lane, 0, &mut buf);
                sample_poly_cbd(2, &buf, &mut noise[base + lane]);
            }
            base += count;
        }
        buf.zeroize();
        return;
    }

    if K == 2 && eta1 == 3 && eta2 == 2 {
        let mut prf3 = [[0u8; 192]; 2];
        let mut buf = [0u8; 128];
        if W >= 5 {
            // ML-KEM-512 on 8 lanes: all 5 streams fit in one wave, 2 perms total.
            for lane in 0..5 {
                absorb_prf(&mut x, lane, r, lane as u8);
            }
            x.permute();
            x.read_lane(0, 0, &mut prf3[0][..RATE_256]);
            x.read_lane(1, 0, &mut prf3[1][..RATE_256]);
            for (lane, dst) in noise.iter_mut().enumerate().take(5).skip(2) {
                x.read_lane(lane, 0, &mut buf);
                sample_poly_cbd(2, &buf, dst);
            }
            x.permute();
            x.read_lane(0, 0, &mut prf3[0][RATE_256..]);
            x.read_lane(1, 0, &mut prf3[1][RATE_256..]);
            sample_poly_cbd(3, &prf3[0], &mut noise[0]);
            sample_poly_cbd(3, &prf3[1], &mut noise[1]);
        } else {
            // ML-KEM-512 on 4 lanes: nonces 0..4 in perm 0, nonce 4 joins
            // nonces 0, 1's second squeeze in perm 1 (2 perms total).
            for lane in 0..4 {
                absorb_prf(&mut x, lane, r, lane as u8);
            }
            x.permute();
            x.read_lane(0, 0, &mut prf3[0][..RATE_256]);
            x.read_lane(1, 0, &mut prf3[1][..RATE_256]);
            for (lane, dst) in noise.iter_mut().enumerate().take(4).skip(2) {
                x.read_lane(lane, 0, &mut buf);
                sample_poly_cbd(2, &buf, dst);
            }
            x.reset_lane(2);
            absorb_prf(&mut x, 2, r, 4);
            x.permute();
            x.read_lane(0, 0, &mut prf3[0][RATE_256..]);
            x.read_lane(1, 0, &mut prf3[1][RATE_256..]);
            sample_poly_cbd(3, &prf3[0], &mut noise[0]);
            sample_poly_cbd(3, &prf3[1], &mut noise[1]);
            x.read_lane(2, 0, &mut buf);
            sample_poly_cbd(2, &buf, &mut noise[4]);
        }
        buf.zeroize();
        prf3[0].zeroize();
        prf3[1].zeroize();
        return;
    }

    // Generic fallback (unused by ML-KEM-512/768/1024).
    let mut tasks = [Task::Noise {
        seed: r,
        nonce: 0,
        eta: eta2,
        slot: 0,
    }; 9];
    for (n, t) in tasks.iter_mut().enumerate().take(2 * K + 1) {
        *t = Task::Noise {
            seed: r,
            nonce: n as u8,
            eta: if n < K { eta1 } else { eta2 },
            slot: n,
        };
    }
    schedule::<_, W>(x, &tasks[..2 * K + 1], noise, &mut []);
}

/// Xor block `block` of `z || ct` padded for SHAKE256 (`0x1f` / `0x80`) into
/// lane 0 of `x`. Requires `ct.len() >= RATE_256 - 32` (every ML-KEM ciphertext
/// is at least 768 bytes).
#[inline]
fn absorb_j_block(x: &mut KeccakX4, block: usize, z: &[u8; 32], ct: &[u8], total_blocks: usize) {
    if block == 0 {
        x.xor_lane(0, 0, z);
        x.xor_lane(0, 32, &ct[..RATE_256 - 32]);
    } else {
        let ct_start = block * RATE_256 - 32;
        let ct_end = (ct_start + RATE_256).min(ct.len());
        if ct_start < ct_end {
            x.xor_lane(0, 0, &ct[ct_start..ct_end]);
        }
        if block + 1 == total_blocks {
            x.xor_lane(0, ct.len() - ct_start, &[0x1f]);
            x.xor_lane(0, RATE_256 - 1, &[0x80]);
        }
    }
}

/// Lockstep constant-time schedule for prepared decapsulation: computes
/// `J(z || ct)` on lane 0 of [`KeccakX4`] while lanes 1..4 sample all
/// `2 * K + 1` re-encryption noise polynomials during the first three
/// permutations.
///
/// Every ML-KEM parameter set has `J(z || ct)` spanning 6, 9, or 12
/// permutations while all `2 * K + 1` noise streams finish in 3 permutations
/// on lanes 1..4, so four lanes always match the minimum permutation count
/// with lower per-permutation latency than eight lanes.
#[inline(never)]
pub(crate) fn noise_and_j<const K: usize>(
    r: &[u8; 32],
    eta1: usize,
    eta2: usize,
    z: &[u8; 32],
    ct: &[u8],
    noise: &mut [Poly],
    reject_out: &mut [u8; 32],
) {
    debug_assert_eq!(noise.len(), 2 * K + 1);
    debug_assert!(ct.len() >= RATE_256 - 32);
    let total_blocks = (32 + ct.len()) / RATE_256 + 1;
    let mut x = KeccakX4::zeroed();

    if eta1 == 2 && eta2 == 2 && (2 * K + 1) <= 9 {
        let total_noise = 2 * K + 1;
        let mut buf = [0u8; 128];

        // Wave 0 (J block 0 + noise 0..3).
        absorb_j_block(&mut x, 0, z, ct, total_blocks);
        for s in 0..3 {
            absorb_prf(&mut x, s + 1, r, s as u8);
        }
        x.permute();
        for (s, dst) in noise.iter_mut().enumerate().take(3) {
            x.read_lane(s + 1, 0, &mut buf);
            sample_poly_cbd(2, &buf, dst);
        }

        // Wave 1 (J block 1 + noise 3..6).
        absorb_j_block(&mut x, 1, z, ct, total_blocks);
        for s in 0..3 {
            x.reset_lane(s + 1);
            absorb_prf(&mut x, s + 1, r, (3 + s) as u8);
        }
        x.permute();
        for s in 0..3 {
            x.read_lane(s + 1, 0, &mut buf);
            sample_poly_cbd(2, &buf, &mut noise[3 + s]);
        }

        // Wave 2 (J block 2 + remaining noise 6..total_noise).
        let rem = total_noise - 6;
        absorb_j_block(&mut x, 2, z, ct, total_blocks);
        for s in 0..rem {
            x.reset_lane(s + 1);
            absorb_prf(&mut x, s + 1, r, (6 + s) as u8);
        }
        x.permute();
        for s in 0..rem {
            x.read_lane(s + 1, 0, &mut buf);
            sample_poly_cbd(2, &buf, &mut noise[6 + s]);
        }

        // Remaining J(z || ct) blocks on lane 0 alone.
        for b in 3..total_blocks {
            absorb_j_block(&mut x, b, z, ct, total_blocks);
            x.permute();
        }
        x.read_lane(0, 0, reject_out);
        buf.zeroize();
        return;
    }

    if K == 2 && eta1 == 3 && eta2 == 2 {
        let mut prf3 = [[0u8; 192]; 2];
        let mut buf = [0u8; 128];

        // Perm 0: J block 0 on lane 0; nonces 0, 1 (eta=3) on lanes 1, 2;
        // nonce 2 (eta=2) on lane 3.
        absorb_j_block(&mut x, 0, z, ct, total_blocks);
        absorb_prf(&mut x, 1, r, 0);
        absorb_prf(&mut x, 2, r, 1);
        absorb_prf(&mut x, 3, r, 2);
        x.permute();
        x.read_lane(1, 0, &mut prf3[0][..RATE_256]);
        x.read_lane(2, 0, &mut prf3[1][..RATE_256]);
        x.read_lane(3, 0, &mut buf);
        sample_poly_cbd(2, &buf, &mut noise[2]);

        // Perm 1: J block 1; nonces 0, 1 second squeeze; nonce 3 on lane 3.
        absorb_j_block(&mut x, 1, z, ct, total_blocks);
        x.reset_lane(3);
        absorb_prf(&mut x, 3, r, 3);
        x.permute();
        x.read_lane(1, 0, &mut prf3[0][RATE_256..]);
        x.read_lane(2, 0, &mut prf3[1][RATE_256..]);
        sample_poly_cbd(3, &prf3[0], &mut noise[0]);
        sample_poly_cbd(3, &prf3[1], &mut noise[1]);
        x.read_lane(3, 0, &mut buf);
        sample_poly_cbd(2, &buf, &mut noise[3]);

        // Perm 2: J block 2; nonce 4 on lane 3.
        absorb_j_block(&mut x, 2, z, ct, total_blocks);
        x.reset_lane(3);
        absorb_prf(&mut x, 3, r, 4);
        x.permute();
        x.read_lane(3, 0, &mut buf);
        sample_poly_cbd(2, &buf, &mut noise[4]);

        for b in 3..total_blocks {
            absorb_j_block(&mut x, b, z, ct, total_blocks);
            x.permute();
        }
        x.read_lane(0, 0, reject_out);
        buf.zeroize();
        prf3[0].zeroize();
        prf3[1].zeroize();
        return;
    }

    // Generic fallback.
    let mut hashes = [[0u8; 32]];
    let mut tasks = [Task::Hash {
        parts: [&[], &[]],
        domain: 0,
        slot: usize::MAX,
    }; 10];
    tasks[0] = Task::Hash {
        parts: [&z[..], ct],
        domain: 0x1f,
        slot: 0,
    };
    for e in 0..2 * K + 1 {
        tasks[1 + e] = Task::Noise {
            seed: r,
            nonce: e as u8,
            eta: if e < K { eta1 } else { eta2 },
            slot: e,
        };
    }
    schedule::<_, 4>(x, &tasks[..1 + 2 * K + 1], noise, &mut hashes);
    *reject_out = hashes[0];
}

/// One sampling task in [`keygen_with_hash`].
#[derive(Clone, Copy)]
enum KeygenWork {
    /// `A[row][col] = SampleNTT(rho || col || row)`.
    Matrix { row: usize, col: usize },
    /// `s[idx] = SamplePolyCBD_eta1(PRF(sigma, idx))`.
    Secret { idx: usize },
    /// `e[row] = SamplePolyCBD_eta1(PRF(sigma, K + row))`.
    Error { row: usize },
}

/// What a lane is currently executing inside [`keygen_schedule`].
#[derive(Clone, Copy)]
enum KeygenLane {
    Free,
    Matrix {
        row: usize,
        col: usize,
        filled: usize,
    },
    Secret {
        idx: usize,
        got: usize,
    },
    Error {
        row: usize,
        got: usize,
    },
    Hash,
}

/// Progress of the overlapped `H(ek) = SHA3-256(ek)` lane inside
/// [`keygen_schedule`].
#[derive(Clone, Copy)]
enum HashState {
    /// Waiting for the first 136-byte block of `ek` to be encoded.
    Pending,
    /// Running in `lane`, having absorbed `absorbed` blocks so far.
    Running { lane: usize, absorbed: usize },
    /// Temporarily parked in `saved_hash` while waiting for the next row of
    /// `ek` to finish encoding; the lane is free for matrix work meanwhile.
    Paused { absorbed: usize },
    /// Digest written to `hash_out`.
    Done,
}

/// Task `idx` of key generation, ordered so row 0 of `A`, all of `s`, and
/// `e[0]` finish on the earliest possible permutation and unlock `H(ek)`
/// before the remaining rows of `A` are sampled.
///
/// Order: `A[0][0..K]`, `s[0..K]`, `e[0]`, then for each `r` in `1..K`:
/// `e[r]` followed by `A[r][0..K]`.
#[inline]
fn keygen_work<const K: usize>(idx: usize) -> Option<KeygenWork> {
    if idx < K {
        Some(KeygenWork::Matrix { row: 0, col: idx })
    } else if idx < 2 * K {
        Some(KeygenWork::Secret { idx: idx - K })
    } else if idx == 2 * K {
        Some(KeygenWork::Error { row: 0 })
    } else {
        let rem = idx - (2 * K + 1);
        let row = 1 + rem / (K + 1);
        if row >= K {
            return None;
        }
        let off = rem % (K + 1);
        if off == 0 {
            Some(KeygenWork::Error { row })
        } else {
            Some(KeygenWork::Matrix { row, col: off - 1 })
        }
    }
}

/// Xor block `block` of `ek` (with SHA3-256 `0x06`/`0x80` padding on the final
/// block) into `lane`.
#[inline]
fn absorb_hash_block(
    x: &mut impl Sponges,
    lane: usize,
    ek: &[u8],
    block: usize,
    total_blocks: usize,
) {
    let start = block * RATE_256;
    let end = (start + RATE_256).min(ek.len());
    if start < end {
        x.xor_lane(lane, 0, &ek[start..end]);
    }
    if block + 1 == total_blocks {
        x.xor_lane(lane, ek.len() - start, &[0x06]);
        x.xor_lane(lane, RATE_256 - 1, &[0x80]);
    }
}

/// Key generation's Keccak schedule with `H(ek)` overlapped against matrix and
/// noise sampling.
///
/// As soon as `s` and row `r` of `(A, e)` finish, row `r` of `t = A o s + e`
/// is computed and encoded into `ek[r * 384..(r + 1) * 384]`, feeding a
/// SHA3-256 lane for `H(ek)` while later rows of `A` are still squeezing.
///
/// Every branch depends only on `K`, `eta1`, and the public `SampleNTT`
/// rejection counts from `rho`, never on `sigma`, `s`, or `e`. Writes
/// `ByteEncode_12(t) || rho` to `ek`, `ByteEncode_12(s)` to `dk_pke`, and
/// `H(ek)` to `hash_out`, and clears all secret temporaries before returning.
pub(crate) fn keygen_with_hash<const K: usize>(
    rho: &[u8; 32],
    sigma: &[u8; 32],
    eta1: usize,
    a: &mut [Poly],
    ek: &mut [u8],
    dk_pke: &mut [u8],
    hash_out: &mut [u8; 32],
) {
    debug_assert_eq!(a.len(), K * K);
    debug_assert_eq!(ek.len(), 384 * K + 32);
    debug_assert_eq!(dk_pke.len(), 384 * K);
    #[cfg(test)]
    if WIDTH_FOUR.with(|w| w.get()) {
        keygen_schedule::<_, 4, K>(
            KeccakX4::zeroed(),
            rho,
            sigma,
            eta1,
            a,
            ek,
            dk_pke,
            hash_out,
        );
        return;
    }
    if KeccakX8::is_available() {
        keygen_schedule::<_, 8, K>(
            KeccakX8::zeroed(),
            rho,
            sigma,
            eta1,
            a,
            ek,
            dk_pke,
            hash_out,
        );
    } else {
        keygen_schedule::<_, 4, K>(
            KeccakX4::zeroed(),
            rho,
            sigma,
            eta1,
            a,
            ek,
            dk_pke,
            hash_out,
        );
    }
}

/// [`keygen_with_hash`] over `x`, at lane width `W` and module rank `K`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn keygen_schedule<X: Sponges, const W: usize, const K: usize>(
    mut x: X,
    rho: &[u8; 32],
    sigma: &[u8; 32],
    eta1: usize,
    a: &mut [Poly],
    ek: &mut [u8],
    dk_pke: &mut [u8],
    hash_out: &mut [u8; 32],
) {
    let eta = eta1.clamp(2, 3);
    let need = 64 * eta;
    let hash_blocks = ek.len() / RATE_256 + 1;

    let mut lanes = [KeygenLane::Free; W];
    let mut prf = [[0u8; 192]; W];
    let mut s_vec = [Poly::ZERO; K];
    let mut e_vec = [Poly::ZERO; K];
    let mut s_done = 0usize;
    let mut row_e_done = [false; K];
    let mut row_a_done = [0usize; K];
    let mut next_row = 0usize;
    let mut ek_ready = 0usize;
    let mut next_work = 0usize;
    let mut hash_state = HashState::Pending;
    let mut saved_hash = [0u8; 200];
    let mut block = [0u8; RATE_128];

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
                    filled = rej_uniform(&mut a[row * K + col], filled, &block);
                    if filled >= N {
                        row_a_done[row] += 1;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::Matrix { row, col, filled };
                    }
                }
                KeygenLane::Secret { idx, mut got } => {
                    let take = (need - got).min(RATE_256);
                    x.read_lane(lane, 0, &mut prf[lane][got..got + take]);
                    got += take;
                    if got >= need {
                        sample_poly_cbd(eta, &prf[lane][..need], &mut s_vec[idx]);
                        s_vec[idx].ntt();
                        s_done += 1;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::Secret { idx, got };
                    }
                }
                KeygenLane::Error { row, mut got } => {
                    let take = (need - got).min(RATE_256);
                    x.read_lane(lane, 0, &mut prf[lane][got..got + take]);
                    got += take;
                    if got >= need {
                        sample_poly_cbd(eta, &prf[lane][..need], &mut e_vec[row]);
                        e_vec[row].ntt();
                        row_e_done[row] = true;
                        *slot = KeygenLane::Free;
                    } else {
                        *slot = KeygenLane::Error { row, got };
                    }
                }
                KeygenLane::Hash => {
                    if let HashState::Running { absorbed, .. } = hash_state {
                        if absorbed == hash_blocks {
                            x.read_lane(lane, 0, hash_out);
                            hash_state = HashState::Done;
                            *slot = KeygenLane::Free;
                        }
                    }
                }
            }
        }

        // 2. Encode any newly completed rows of `t = A o s + e` into `ek`.
        if s_done == K {
            while next_row < K && row_e_done[next_row] && row_a_done[next_row] == K {
                let r = next_row;
                let mut t = Poly::ZERO;
                for (jj, sj) in s_vec.iter().enumerate() {
                    t.basemul_add(&a[r * K + jj], sj);
                }
                t.reduce();
                t.to_mont();
                t.add_assign(&e_vec[r]);
                t.normalize();
                byte_encode(&t, 12, &mut ek[r * 384..(r + 1) * 384]);
                ek_ready = (r + 1) * 384;
                next_row += 1;
                if next_row == K {
                    ek[384 * K..].copy_from_slice(rho);
                    ek_ready = ek.len();
                }
            }
        }

        // 3. Advance, park, or start the `H(ek)` lane.
        match hash_state {
            HashState::Running { lane, absorbed } => {
                let block_end = ((absorbed + 1) * RATE_256).min(ek.len());
                if ek_ready >= block_end {
                    absorb_hash_block(&mut x, lane, ek, absorbed, hash_blocks);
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
                let block_end = RATE_256.min(ek.len());
                if ek_ready >= block_end {
                    if let Some(lane) = lanes.iter().position(|l| matches!(l, KeygenLane::Free)) {
                        x.reset_lane(lane);
                        absorb_hash_block(&mut x, lane, ek, 0, hash_blocks);
                        lanes[lane] = KeygenLane::Hash;
                        hash_state = HashState::Running { lane, absorbed: 1 };
                    }
                }
            }
            HashState::Paused { absorbed } => {
                let block_end = ((absorbed + 1) * RATE_256).min(ek.len());
                if ek_ready >= block_end {
                    if let Some(lane) = lanes.iter().position(|l| matches!(l, KeygenLane::Free)) {
                        x.reset_lane(lane);
                        x.xor_lane(lane, 0, &saved_hash);
                        absorb_hash_block(&mut x, lane, ek, absorbed, hash_blocks);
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
            let Some(work) = keygen_work::<K>(next_work) else {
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
                KeygenWork::Secret { idx } => {
                    x.xor_lane(lane, 0, sigma);
                    x.xor_lane(lane, 32, &[idx as u8, 0x1f]);
                    x.xor_lane(lane, RATE_256 - 1, &[0x80]);
                    *slot = KeygenLane::Secret { idx, got: 0 };
                }
                KeygenWork::Error { row } => {
                    x.xor_lane(lane, 0, sigma);
                    x.xor_lane(lane, 32, &[(K + row) as u8, 0x1f]);
                    x.xor_lane(lane, RATE_256 - 1, &[0x80]);
                    *slot = KeygenLane::Error { row, got: 0 };
                }
            }
        }

        if lanes.iter().all(|l| matches!(l, KeygenLane::Free)) {
            break;
        }
        x.permute();
    }

    for (i, p) in s_vec.iter_mut().enumerate() {
        p.normalize();
        byte_encode(p, 12, &mut dk_pke[i * 384..(i + 1) * 384]);
        p.zeroize();
    }
    for p in e_vec.iter_mut() {
        p.zeroize();
    }
    for p in prf.iter_mut() {
        p.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::{sample_noise, sample_ntt};
    use ic_core::traits::{Digest, Xof};

    /// Every task kind, mixed, in a list long enough that every lane is
    /// reused several times and tasks finish on different permutations:
    /// two long hashes of different lengths first, as decapsulation has
    /// them, then matrix entries and noise at both widths interleaved.
    #[test]
    fn scheduled_tasks_match_the_single_stream_functions() {
        check_scheduled_tasks();
    }

    /// The same on four lanes, which a CPU with the eight-way permutation
    /// would not otherwise run.
    #[test]
    fn four_lane_schedule_matches_the_single_stream_functions() {
        WIDTH_FOUR.with(|w| w.set(true));
        check_scheduled_tasks();
        WIDTH_FOUR.with(|w| w.set(false));
    }

    /// Eight lanes explicitly, whatever the CPU: on one without AVX-512 the
    /// eight permutations are eight scalar ones, which is the same function.
    #[test]
    fn eight_lane_schedule_matches_the_single_stream_functions() {
        let rho = [0x42u8; 32];
        let mut tasks = Vec::new();
        let mut want = Vec::new();
        for n in 0..23u8 {
            tasks.push(Task::Uniform {
                rho: &rho,
                index: [n % 5, n / 5],
                slot: n as usize,
            });
            want.push(sample_ntt(&rho, n % 5, n / 5));
        }
        let mut polys = vec![Poly::ZERO; want.len()];
        schedule::<_, 8>(KeccakX8::zeroed(), &tasks, &mut polys, &mut []);
        assert!(polys == want);
    }

    /// The cost of ML-KEM-768 key generation's Keccak schedule alone, at each
    /// lane width. A measurement, not an assertion.
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn keygen_schedule_cost() {
        use std::time::Instant;
        let rho = [0x42u8; 32];
        let sigma = [0x43u8; 32];
        let tasks: Vec<Task<'_>> = (0..15usize)
            .map(|n| {
                if n < 9 {
                    Task::Uniform {
                        rho: &rho,
                        index: [(n / 3) as u8, (n % 3) as u8],
                        slot: n,
                    }
                } else {
                    Task::Noise {
                        seed: &sigma,
                        nonce: (n - 9) as u8,
                        eta: 2,
                        slot: n,
                    }
                }
            })
            .collect();
        let mut polys = vec![Poly::ZERO; 15];
        let n = 5000;
        let mut best = [f64::INFINITY; 2];
        for _ in 0..20 {
            let t = Instant::now();
            for _ in 0..n {
                schedule::<_, 4>(KeccakX4::zeroed(), &tasks, &mut polys, &mut []);
            }
            best[0] = best[0].min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
            let t = Instant::now();
            for _ in 0..n {
                schedule::<_, 8>(KeccakX8::zeroed(), &tasks, &mut polys, &mut []);
            }
            best[1] = best[1].min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
        }
        println!(
            "\n  keygen: 4 lanes {:.3} us, 8 lanes {:.3} us",
            best[0], best[1]
        );

        // Encapsulation's: H(ek) first, then the nine matrix entries.
        let ek = vec![0x11u8; 1184];
        let mut tasks = vec![Task::Hash {
            parts: [&ek, &[]],
            domain: 0x06,
            slot: 0,
        }];
        for n in 0..9usize {
            tasks.push(Task::Uniform {
                rho: &rho,
                index: [(n / 3) as u8, (n % 3) as u8],
                slot: n,
            });
        }
        let mut hashes = [[0u8; 32]];
        let mut best = [f64::INFINITY; 2];
        for _ in 0..20 {
            let t = Instant::now();
            for _ in 0..n {
                schedule::<_, 4>(KeccakX4::zeroed(), &tasks, &mut polys, &mut hashes);
            }
            best[0] = best[0].min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
            let t = Instant::now();
            for _ in 0..n {
                schedule::<_, 8>(KeccakX8::zeroed(), &tasks, &mut polys, &mut hashes);
            }
            best[1] = best[1].min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
        }
        println!(
            "  encaps: 4 lanes {:.3} us, 8 lanes {:.3} us",
            best[0], best[1]
        );
    }

    #[test]
    #[ignore = "diagnostic, not a test"]
    fn prepared_decapsulation_width() {
        use crate::kem as m;
        use std::time::Instant;
        let mut ek = Box::new([0u8; m::ENCAPS_KEY_LEN]);
        let mut dk = Box::new([0u8; m::DECAPS_KEY_LEN]);
        let mut ct = Box::new([0u8; m::CIPHERTEXT_LEN]);
        let mut ss = [0u8; 32];
        crate::MlKem768::keygen_deterministic(&[1; 32], &[2; 32], &mut ek, &mut dk).unwrap();
        crate::MlKem768::encapsulate_deterministic(&[3; 32], &ek, &mut ct, &mut ss).unwrap();
        let p = m::PreparedDecapsulationKey::new(&dk).unwrap();
        let n = 3000;
        let mut best = [f64::INFINITY; 2];
        for _ in 0..30 {
            for (i, four) in [false, true].into_iter().enumerate() {
                WIDTH_FOUR.with(|w| w.set(four));
                let t = Instant::now();
                for _ in 0..n {
                    p.decapsulate(&ct, &mut ss).unwrap();
                }
                best[i] = best[i].min(t.elapsed().as_secs_f64() / n as f64 * 1e6);
            }
        }
        WIDTH_FOUR.with(|w| w.set(false));
        println!(
            "\n  prepared decaps: chosen {:.3} us, four lanes {:.3} us",
            best[0], best[1]
        );

        // As the bench runs it: a batch of key generations and prepared
        // encapsulations, then the decapsulations.
        let pe = m::PreparedEncapsulationKey::new(&ek).unwrap();
        let mut after = f64::INFINITY;
        for _ in 0..5 {
            for _ in 0..2000 {
                crate::MlKem768::keygen_deterministic(&[1; 32], &[2; 32], &mut ek, &mut dk)
                    .unwrap();
            }
            for _ in 0..2000 {
                pe.encapsulate_deterministic(&[3; 32], &mut ct, &mut ss)
                    .unwrap();
            }
            let t = Instant::now();
            for _ in 0..2000 {
                p.decapsulate(&ct, &mut ss).unwrap();
            }
            after = after.min(t.elapsed().as_secs_f64() / 2000.0 * 1e6);
        }
        println!("  prepared decaps after keygen and encaps batches: {after:.3} us");
    }

    fn check_scheduled_tasks() {
        let ek: Vec<u8> = (0..1184u32).map(|i| (i * 7 + 1) as u8).collect();
        let z = [0x5au8; 32];
        let ct: Vec<u8> = (0..1088u32).map(|i| (i * 13 + 5) as u8).collect();
        let rho = [0x31u8; 32];
        let sigma = [0x77u8; 32];

        let mut tasks = vec![
            Task::Hash {
                parts: [&ek, &[]],
                domain: 0x06,
                slot: 0,
            },
            Task::Hash {
                parts: [&z, &ct],
                domain: 0x1f,
                slot: 1,
            },
        ];
        let mut want_polys = Vec::new();
        for n in 0..20u8 {
            let slot = want_polys.len();
            if n % 3 == 2 {
                let eta = 2 + (n as usize % 2);
                tasks.push(Task::Noise {
                    seed: &sigma,
                    nonce: n,
                    eta,
                    slot,
                });
                want_polys.push(sample_noise(eta, &sigma, n));
            } else {
                let index = [n % 4, n / 4];
                tasks.push(Task::Uniform {
                    rho: &rho,
                    index,
                    slot,
                });
                want_polys.push(sample_ntt(&rho, index[0], index[1]));
            }
        }

        let mut polys = vec![Poly::ZERO; want_polys.len()];
        let mut hashes = [[0u8; 32]; 2];
        run(&tasks, &mut polys, &mut hashes);

        assert_eq!(hashes[0], ic_hash::Sha3_256::digest(&ek).unwrap(), "H(ek)");
        let mut j = ic_hash::Shake256::default();
        Xof::update(&mut j, &z);
        Xof::update(&mut j, &ct);
        let mut want_j = [0u8; 32];
        j.finalize_xof(&mut want_j).unwrap();
        assert_eq!(hashes[1], want_j, "J(z || c)");
        for (i, (got, want)) in polys.iter().zip(want_polys.iter()).enumerate() {
            assert_eq!(got, want, "task {i}");
        }
    }

    /// An empty list finishes, and a single task on a lone lane is right.
    #[test]
    fn short_task_lists_complete() {
        run(&[], &mut [], &mut []);
        let rho = [9u8; 32];
        let mut polys = [Poly::ZERO];
        run(
            &[Task::Uniform {
                rho: &rho,
                index: [2, 1],
                slot: 0,
            }],
            &mut polys,
            &mut [],
        );
        assert_eq!(polys[0], sample_ntt(&rho, 2, 1));
    }

    /// Specialised `transposed_matrix_and_hash`, `encryption_noise`, and
    /// `noise_and_j` match the single-stream functions at every ML-KEM
    /// parameter set and both 4- and 8-lane widths.
    #[test]
    fn specialised_schedules_match_single_stream_at_every_parameter_set() {
        fn check_set<const K: usize>(ek_len: usize, ct_len: usize, eta1: usize, eta2: usize) {
            let ek: Vec<u8> = (0..ek_len).map(|i| (i * 19 + 3) as u8).collect();
            let ct: Vec<u8> = (0..ct_len).map(|i| (i * 23 + 7) as u8).collect();
            let rho = [0x41u8; 32];
            let r = [0x52u8; 32];
            let z = [0x63u8; 32];

            let want_h = ic_hash::Sha3_256::digest(&ek).unwrap();
            let mut want_j = [0u8; 32];
            {
                let mut x = ic_hash::Shake256::default();
                Xof::update(&mut x, &z);
                Xof::update(&mut x, &ct);
                x.finalize_xof(&mut want_j).unwrap();
            }
            let want_at: Vec<Poly> = (0..K * K)
                .map(|f| sample_ntt(&rho, (f / K) as u8, (f % K) as u8))
                .collect();
            let want_noise: Vec<Poly> = (0..2 * K + 1)
                .map(|n| sample_noise(if n < K { eta1 } else { eta2 }, &r, n as u8))
                .collect();

            for four in [false, true] {
                WIDTH_FOUR.with(|w| w.set(four));
                let mut at = vec![Poly::ZERO; K * K];
                let mut got_h = [0u8; 32];
                transposed_matrix_and_hash::<K>(&ek, &rho, &mut at, &mut got_h);
                assert_eq!(got_h, want_h, "H(ek), K={K}, four={four}");
                assert_eq!(at, want_at, "A^T, K={K}, four={four}");

                let mut noise = vec![Poly::ZERO; 2 * K + 1];
                encryption_noise::<K>(&r, eta1, eta2, &mut noise);
                assert_eq!(noise, want_noise, "encryption_noise, K={K}, four={four}");

                let mut noise2 = vec![Poly::ZERO; 2 * K + 1];
                let mut got_j = [0u8; 32];
                noise_and_j::<K>(&r, eta1, eta2, &z, &ct, &mut noise2, &mut got_j);
                assert_eq!(got_j, want_j, "J(z||ct), K={K}, four={four}");
                assert_eq!(noise2, want_noise, "noise_and_j noise, K={K}, four={four}");
                WIDTH_FOUR.with(|w| w.set(false));
            }
        }
        check_set::<2>(800, 768, 3, 2);
        check_set::<3>(1184, 1088, 2, 2);
        check_set::<4>(1568, 1568, 2, 2);
    }
}
