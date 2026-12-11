//! Batched SHAKE256 kernels for SLH-DSA-SHAKE over [`KeccakX8`] (AVX-512) and
//! [`KeccakX4`] (AVX2 / AVX-512VL).
//!
//! Every `PRF`, `F` and `H` call in SLH-DSA-SHAKE hashes `PK.seed || ADRS || M`
//! with at most `32 + 32 + 64 = 128` bytes, strictly under SHAKE256's 136-byte
//! rate, so every call is a single Keccak-f[1600] permutation. Running four or
//! eight independent chains, leaves or FORS paths in step keeps the exact
//! FIPS 205 transcript while dividing the permutation count by up to eight.
//!
//! Nothing here allocates, no `unsafe` is used, and every buffer that holds
//! secret-derived material is wrapped in [`Zeroizing`] (while `KeccakX4` and
//! `KeccakX8` wipe their states on `Drop`).

use super::{
    Adrs, Ctx, FORS_PRF, FORS_ROOTS, MAX_HEIGHT, MAX_K, MAX_LEN, MAX_N, TREE, W, WOTS_HASH,
    WOTS_PK, WOTS_PRF,
};
use ic_core::ct::{cmov, Choice};
use ic_core::{Zeroize, Zeroizing};
use ic_hash::{KeccakX4, KeccakX8};

/// Fixed array of `K` `MAX_N`-byte node slots implementing [`Zeroize`], so it
/// can be wrapped in [`Zeroizing`].
struct NodeBuf<const K: usize>([[u8; MAX_N]; K]);

impl<const K: usize> NodeBuf<K> {
    #[inline]
    const fn zeroizing() -> Zeroizing<Self> {
        Zeroizing::new(Self([[0u8; MAX_N]; K]))
    }
}

impl<const K: usize> Zeroize for NodeBuf<K> {
    fn zeroize(&mut self) {
        for slot in self.0.iter_mut() {
            slot.zeroize();
        }
    }
}

impl<const K: usize> core::ops::Deref for NodeBuf<K> {
    type Target = [[u8; MAX_N]; K];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const K: usize> core::ops::DerefMut for NodeBuf<K> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// SHAKE256 sponge rate in bytes (`200 - 2 * 256 / 8`).
const RATE_256: usize = 136;

/// Which SHAKE256 execution width to use on this CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Single-stream `Shake256`.
    Scalar,
    /// Four-way batched [`KeccakX4`].
    X4,
    /// Eight-way batched [`KeccakX8`] (using [`KeccakX4`] for <= 4-lane tails).
    X8,
}

#[cfg(test)]
std::thread_local! {
    /// Optional per-thread override so unit tests and interleaved A/B
    /// measurements can exercise `Scalar`, `X4`, and `X8` explicitly.
    pub(crate) static FORCE_MODE: core::cell::Cell<Option<Mode>> =
        const { core::cell::Cell::new(None) };
}

/// Select the widest accelerated Keccak backend available on this CPU.
#[inline]
pub(crate) fn mode() -> Mode {
    #[cfg(test)]
    if let Some(forced) = FORCE_MODE.with(core::cell::Cell::get) {
        return forced;
    }
    if KeccakX8::is_available() {
        Mode::X8
    } else if KeccakX4::is_parallel() {
        Mode::X4
    } else {
        Mode::Scalar
    }
}

/// Unified lane-by-lane interface over [`KeccakX4`] and [`KeccakX8`].
trait Lanes {
    fn zeroed() -> Self;
    fn reset_lane(&mut self, s: usize);
    fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]);
    fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]);
    fn permute(&mut self);
}

impl Lanes for KeccakX4 {
    #[inline]
    fn zeroed() -> Self {
        Self::zeroed()
    }
    #[inline]
    fn reset_lane(&mut self, s: usize) {
        Self::reset_lane(self, s);
    }
    #[inline]
    fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]) {
        Self::xor_lane(self, s, offset, data);
    }
    #[inline]
    fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]) {
        Self::read_lane(self, s, offset, out);
    }
    #[inline]
    fn permute(&mut self) {
        Self::permute(self);
    }
}

impl Lanes for KeccakX8 {
    #[inline]
    fn zeroed() -> Self {
        Self::zeroed()
    }
    #[inline]
    fn reset_lane(&mut self, s: usize) {
        Self::reset_lane(self, s);
    }
    #[inline]
    fn xor_lane(&mut self, s: usize, offset: usize, data: &[u8]) {
        Self::xor_lane(self, s, offset, data);
    }
    #[inline]
    fn read_lane(&self, s: usize, offset: usize, out: &mut [u8]) {
        Self::read_lane(self, s, offset, out);
    }
    #[inline]
    fn permute(&mut self) {
        Self::permute(self);
    }
}

/// A padded single-block SHAKE256 input (`PK.seed || ADRS || payload || 0x1f || ... || 0x80`).
///
/// Always 136 bytes (17 whole 64-bit lanes), so each lane absorbs with one
/// aligned `xor_lane` call. Wrapped in [`Zeroizing`] so any secret seed or
/// preimage copied into `payload` is wiped on drop.
struct SingleBlock {
    buf: Zeroizing<[u8; RATE_256]>,
    n: usize,
}

impl SingleBlock {
    /// Prepare a block for `F` or `PRF` (`2n + 32` message bytes, `<= 96 < 136`).
    #[inline]
    fn new_f(pk_seed: &[u8], adrs: &Adrs) -> Self {
        let n = pk_seed.len();
        let mut buf = Zeroizing::new([0u8; RATE_256]);
        let b = buf.get_mut();
        b[..n].copy_from_slice(pk_seed);
        b[n..n + 32].copy_from_slice(&adrs.0);
        b[2 * n + 32] = 0x1f;
        b[RATE_256 - 1] = 0x80;
        Self { buf, n }
    }

    /// Prepare a block for `H` (`3n + 32` message bytes, `<= 128 < 136`).
    #[inline]
    fn new_h(pk_seed: &[u8], adrs: &Adrs) -> Self {
        let n = pk_seed.len();
        let mut buf = Zeroizing::new([0u8; RATE_256]);
        let b = buf.get_mut();
        b[..n].copy_from_slice(pk_seed);
        b[n..n + 32].copy_from_slice(&adrs.0);
        b[3 * n + 32] = 0x1f;
        b[RATE_256 - 1] = 0x80;
        Self { buf, n }
    }

    #[inline]
    fn set_adrs(&mut self, adrs: &Adrs) {
        self.buf.get_mut()[self.n..self.n + 32].copy_from_slice(&adrs.0);
    }

    #[inline]
    fn set_key_pair(&mut self, index: u32) {
        let off = self.n + 20;
        self.buf.get_mut()[off..off + 4].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    fn set_chain(&mut self, index: u32) {
        let off = self.n + 24;
        self.buf.get_mut()[off..off + 4].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        self.set_chain(height);
    }

    #[inline]
    fn set_hash(&mut self, index: u32) {
        let off = self.n + 28;
        self.buf.get_mut()[off..off + 4].copy_from_slice(&index.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, index: u32) {
        self.set_hash(index);
    }

    #[inline]
    fn m1(&self) -> &[u8] {
        &self.buf.get()[self.n + 32..2 * self.n + 32]
    }

    #[inline]
    fn m1_mut(&mut self) -> &mut [u8] {
        let n = self.n;
        &mut self.buf.get_mut()[n + 32..2 * n + 32]
    }

    #[inline]
    fn right_mut(&mut self) -> &mut [u8] {
        let n = self.n;
        &mut self.buf.get_mut()[2 * n + 32..3 * n + 32]
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        self.buf.get()
    }
}

/// Run `count` WOTS+ chains (`start..start + count`, `count <= LANES`) from
/// `PRF` through all `W - 1` `F` steps, feeding their completed endpoints into
/// `compress` in chain order.
#[allow(clippy::too_many_arguments)]
fn wots_pk_gen_chunk<X: Lanes>(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    sk_adrs: &Adrs,
    hash_adrs: &Adrs,
    start: u32,
    count: usize,
    x: &mut X,
    compress: &mut super::Tweaked,
) {
    let mut blk = SingleBlock::new_f(ctx.pk_seed, sk_adrs);
    blk.m1_mut().copy_from_slice(sk_seed);
    for s in 0..count {
        x.reset_lane(s);
        blk.set_chain(start + s as u32);
        x.xor_lane(s, 0, blk.as_bytes());
    }
    x.permute();

    blk.set_adrs(hash_adrs);
    for j in 0..W - 1 {
        blk.set_hash(j);
        for s in 0..count {
            x.read_lane(s, 0, blk.m1_mut());
            x.reset_lane(s);
            blk.set_chain(start + s as u32);
            x.xor_lane(s, 0, blk.as_bytes());
        }
        x.permute();
    }

    for s in 0..count {
        x.read_lane(s, 0, blk.m1_mut());
        compress.update(blk.m1());
    }
}

/// Batched `wots_pkGen` (FIPS 205 algorithm 6) for SLH-DSA-SHAKE.
pub(crate) fn wots_pk_gen(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
    mode: Mode,
) {
    let n = ctx.p.n;
    let len = ctx.p.len();
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair(adrs.key_pair());
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair(adrs.key_pair());
    let mut compress = ctx.tweak(&pk_adrs, true);

    let mut start = 0usize;
    match mode {
        Mode::X8 => {
            let mut x8 = KeccakX8::zeroed();
            while start + 8 <= len {
                wots_pk_gen_chunk(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start as u32,
                    8,
                    &mut x8,
                    &mut compress,
                );
                start += 8;
            }
            if start < len {
                // `len` is 35, 51, or 67: the remainder is always 3 <= 4.
                let mut x4 = KeccakX4::zeroed();
                wots_pk_gen_chunk(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start as u32,
                    len - start,
                    &mut x4,
                    &mut compress,
                );
            }
        }
        Mode::X4 => {
            let mut x4 = KeccakX4::zeroed();
            while start < len {
                let count = (len - start).min(4);
                wots_pk_gen_chunk(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start as u32,
                    count,
                    &mut x4,
                    &mut compress,
                );
                start += count;
            }
        }
        Mode::Scalar => unreachable!(),
    }

    adrs.set_chain(len as u32 - 1);
    adrs.set_hash(W - 2);
    compress.finish(&mut out[..n]);
}

/// Run `count` WOTS+ signing chains (`start..start + count`, `count <= LANES`)
/// in lockstep over all `0..W - 1` `F` steps, selecting each lane's output at
/// `step == digits[start + s]` via branch-free constant-time [`cmov`].
#[allow(clippy::too_many_arguments)]
fn wots_sign_chunk<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    sk_adrs: &Adrs,
    hash_adrs: &Adrs,
    start: usize,
    count: usize,
    digits: &[u32],
    out_slice: &mut [u8],
    x: &mut X,
) {
    let n = ctx.p.n;
    let mut saved = NodeBuf::<LANES>::zeroizing();
    let mut blk = SingleBlock::new_f(ctx.pk_seed, sk_adrs);
    blk.m1_mut().copy_from_slice(sk_seed);
    for s in 0..count {
        x.reset_lane(s);
        blk.set_chain((start + s) as u32);
        x.xor_lane(s, 0, blk.as_bytes());
    }
    x.permute();

    // Capture step-0 (`PRF`) outputs in `saved` and queue `F` at `hash = 0`.
    blk.set_adrs(hash_adrs);
    blk.set_hash(0);
    for s in 0..count {
        x.read_lane(s, 0, blk.m1_mut());
        saved.get_mut()[s][..n].copy_from_slice(blk.m1());
        x.reset_lane(s);
        blk.set_chain((start + s) as u32);
        x.xor_lane(s, 0, blk.as_bytes());
    }

    for j in 0..W - 1 {
        x.permute();
        let step = j + 1;
        let more = j + 1 < W - 1;
        if more {
            blk.set_hash(j + 1);
        }
        for s in 0..count {
            x.read_lane(s, 0, blk.m1_mut());
            let hit = Choice::from_u8((step ^ digits[start + s]) as u8).not();
            cmov(hit, &mut saved.get_mut()[s][..n], blk.m1());
            if more {
                x.reset_lane(s);
                blk.set_chain((start + s) as u32);
                x.xor_lane(s, 0, blk.as_bytes());
            }
        }
    }

    for (s, chunk) in out_slice[..count * n].chunks_exact_mut(n).enumerate() {
        chunk.copy_from_slice(&saved.get()[s][..n]);
    }
}

/// Batched `wots_sign` (FIPS 205 algorithm 7) for SLH-DSA-SHAKE.
pub(crate) fn wots_sign(
    ctx: &Ctx<'_>,
    message: &[u8],
    sk_seed: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
    mode: Mode,
) {
    let n = ctx.p.n;
    let len = ctx.p.len();
    let mut digits = [0u32; MAX_LEN];
    ctx.wots_digits(message, &mut digits);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair(adrs.key_pair());

    let mut start = 0usize;
    match mode {
        Mode::X8 => {
            let mut x8 = KeccakX8::zeroed();
            while start + 8 <= len {
                wots_sign_chunk::<KeccakX8, 8>(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start,
                    8,
                    &digits,
                    &mut out[start * n..(start + 8) * n],
                    &mut x8,
                );
                start += 8;
            }
            if start < len {
                let mut x4 = KeccakX4::zeroed();
                wots_sign_chunk::<KeccakX4, 4>(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start,
                    len - start,
                    &digits,
                    &mut out[start * n..len * n],
                    &mut x4,
                );
            }
        }
        Mode::X4 => {
            let mut x4 = KeccakX4::zeroed();
            while start < len {
                let count = (len - start).min(4);
                wots_sign_chunk::<KeccakX4, 4>(
                    ctx,
                    sk_seed,
                    &sk_adrs,
                    adrs,
                    start,
                    count,
                    &digits,
                    &mut out[start * n..(start + count) * n],
                    &mut x4,
                );
                start += count;
            }
        }
        Mode::Scalar => unreachable!(),
    }

    adrs.set_chain(len as u32 - 1);
    if digits[len - 1] > 0 {
        adrs.set_hash(digits[len - 1] - 1);
    }
}

/// Batched `wots_pkFromSig` (FIPS 205 algorithm 8) over a `LANES`-wide dynamic
/// lane queue.
///
/// All inputs (`sig`, `message`, `digits`) are public. Chains are dispatched
/// longest-remaining-first (smallest `digits[i]` first) so all lanes finish
/// within one permutation of each other, achieving near-100% SIMD utilization.
fn wots_pk_from_sig_lanes<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    sig: &[u8],
    message: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
) {
    let n = ctx.p.n;
    let len = ctx.p.len();
    let mut digits = [0u32; MAX_LEN];
    ctx.wots_digits(message, &mut digits);

    let mut end = [[0u8; MAX_N]; MAX_LEN];
    let mut counts = [0u8; W as usize];
    for &d in &digits[..len] {
        counts[(d & 0x0f) as usize] += 1;
    }
    let mut offsets = [0u8; W as usize];
    let mut sum = 0u8;
    for d in 0..(W - 1) as usize {
        offsets[d] = sum;
        sum += counts[d];
    }
    let active_count = sum as usize;
    let mut order = [0u8; MAX_LEN];
    for (i, &d) in digits[..len].iter().enumerate() {
        if d == W - 1 {
            end[i][..n].copy_from_slice(&sig[i * n..(i + 1) * n]);
        } else {
            let b = (d & 0x0f) as usize;
            let slot = offsets[b] as usize;
            offsets[b] += 1;
            order[slot] = i as u8;
        }
    }

    let mut x = X::zeroed();
    let mut blk = SingleBlock::new_f(ctx.pk_seed, adrs);
    let mut lanes: [Option<(usize, u32)>; LANES] = [None; LANES];
    let mut next = 0usize;

    for (s, slot) in lanes.iter_mut().enumerate() {
        if next < active_count {
            let ci = order[next] as usize;
            next += 1;
            let j = digits[ci];
            blk.set_chain(ci as u32);
            blk.set_hash(j);
            blk.m1_mut().copy_from_slice(&sig[ci * n..(ci + 1) * n]);
            x.xor_lane(s, 0, blk.as_bytes());
            *slot = Some((ci, j));
        }
    }

    while lanes.iter().any(Option::is_some) {
        x.permute();
        for (s, slot) in lanes.iter_mut().enumerate() {
            if let Some((ci, j)) = *slot {
                x.read_lane(s, 0, blk.m1_mut());
                if j + 1 == W - 1 {
                    end[ci][..n].copy_from_slice(blk.m1());
                    if next < active_count {
                        let nci = order[next] as usize;
                        next += 1;
                        let nj = digits[nci];
                        x.reset_lane(s);
                        blk.set_chain(nci as u32);
                        blk.set_hash(nj);
                        blk.m1_mut().copy_from_slice(&sig[nci * n..(nci + 1) * n]);
                        x.xor_lane(s, 0, blk.as_bytes());
                        *slot = Some((nci, nj));
                    } else {
                        *slot = None;
                    }
                } else {
                    let nj = j + 1;
                    x.reset_lane(s);
                    blk.set_chain(ci as u32);
                    blk.set_hash(nj);
                    x.xor_lane(s, 0, blk.as_bytes());
                    *slot = Some((ci, nj));
                }
            }
        }
    }

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair(adrs.key_pair());
    let mut compress = ctx.tweak(&pk_adrs, true);
    for val in &end[..len] {
        compress.update(&val[..n]);
    }
    compress.finish(&mut out[..n]);
}

/// Batched `wots_pkFromSig` (FIPS 205 algorithm 8) for SLH-DSA-SHAKE.
pub(crate) fn wots_pk_from_sig(
    ctx: &Ctx<'_>,
    sig: &[u8],
    message: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
    mode: Mode,
) {
    match mode {
        Mode::X8 => wots_pk_from_sig_lanes::<KeccakX8, 8>(ctx, sig, message, adrs, out),
        Mode::X4 => wots_pk_from_sig_lanes::<KeccakX4, 4>(ctx, sig, message, adrs, out),
        Mode::Scalar => unreachable!(),
    }
}

/// Compute `LANES` interior `H` hashes in parallel:
/// `parents[s] = H(PK.seed, ADRS(height, base_index + s), children[2s], children[2s + 1])`.
fn batch_h<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    adrs: &Adrs,
    height: u32,
    base_index: u32,
    children: &[[u8; MAX_N]],
    parents: &mut [[u8; MAX_N]],
    x: &mut X,
) {
    let n = ctx.p.n;
    let mut h_adrs = *adrs;
    h_adrs.set_tree_height(height);
    let mut blk = SingleBlock::new_h(ctx.pk_seed, &h_adrs);
    for s in 0..LANES {
        x.reset_lane(s);
        blk.set_tree_index(base_index + s as u32);
        blk.m1_mut().copy_from_slice(&children[2 * s][..n]);
        blk.right_mut().copy_from_slice(&children[2 * s + 1][..n]);
        x.xor_lane(s, 0, blk.as_bytes());
    }
    x.permute();
    for (s, parent) in parents.iter_mut().take(LANES).enumerate() {
        x.read_lane(s, 0, &mut parent[..n]);
    }
}

/// Compute `LANES` consecutive WOTS+ public keys (`key_pair = base..base + LANES`)
/// in lockstep, including their batched `T_len` SHAKE256 compressions, with
/// 100% lane utilization and no tail waste.
fn xmss_leaves_batch<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    base: u32,
    chain_x: &mut X,
    compress: &mut X,
    out_leaves: &mut [[u8; MAX_N]; LANES],
) {
    let n = ctx.p.n;
    let len = ctx.p.len();

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    for s in 0..LANES {
        compress.reset_lane(s);
        pk_adrs.set_key_pair(base + s as u32);
        compress.xor_lane(s, 0, ctx.pk_seed);
        compress.xor_lane(s, n, &pk_adrs.0);
    }
    let mut comp_pos = n + 32;

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(WOTS_HASH);
    let mut blk = SingleBlock::new_f(ctx.pk_seed, &sk_adrs);

    for c in 0..len as u32 {
        blk.set_adrs(&sk_adrs);
        blk.set_chain(c);
        blk.m1_mut().copy_from_slice(sk_seed);
        for s in 0..LANES {
            chain_x.reset_lane(s);
            blk.set_key_pair(base + s as u32);
            chain_x.xor_lane(s, 0, blk.as_bytes());
        }
        chain_x.permute();

        blk.set_adrs(&hash_adrs);
        blk.set_chain(c);
        for j in 0..W - 1 {
            blk.set_hash(j);
            for s in 0..LANES {
                chain_x.read_lane(s, 0, blk.m1_mut());
                chain_x.reset_lane(s);
                blk.set_key_pair(base + s as u32);
                chain_x.xor_lane(s, 0, blk.as_bytes());
            }
            chain_x.permute();
        }

        // Absorb the `LANES` completed chain-`c` endpoints into `compress`.
        if comp_pos + n < RATE_256 {
            for s in 0..LANES {
                chain_x.read_lane(s, 0, blk.m1_mut());
                compress.xor_lane(s, comp_pos, blk.m1());
            }
            comp_pos += n;
        } else {
            let first = RATE_256 - comp_pos;
            let rest = n - first;
            for s in 0..LANES {
                chain_x.read_lane(s, 0, &mut blk.m1_mut()[..first]);
                compress.xor_lane(s, comp_pos, &blk.m1()[..first]);
            }
            compress.permute();
            if rest > 0 {
                for s in 0..LANES {
                    chain_x.read_lane(s, first, &mut blk.m1_mut()[..rest]);
                    compress.xor_lane(s, 0, &blk.m1()[..rest]);
                }
            }
            comp_pos = rest;
        }
    }

    for s in 0..LANES {
        compress.xor_lane(s, comp_pos, &[0x1f]);
        compress.xor_lane(s, RATE_256 - 1, &[0x80]);
    }
    compress.permute();
    for (s, leaf) in out_leaves.iter_mut().enumerate() {
        compress.read_lane(s, 0, &mut leaf[..n]);
    }
}

/// Like [`xmss_leaves_batch`], while also capturing the WOTS+ signature for
/// lane `sign_lane` (`0..LANES`) using branch-free constant-time [`cmov`].
#[allow(clippy::too_many_arguments)]
fn xmss_leaves_batch_signing<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    base: u32,
    sign_lane: usize,
    digits: &[u32; MAX_LEN],
    sig_wots: &mut [u8],
    chain_x: &mut X,
    compress: &mut X,
    out_leaves: &mut [[u8; MAX_N]; LANES],
) {
    let n = ctx.p.n;
    let len = ctx.p.len();

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    for s in 0..LANES {
        compress.reset_lane(s);
        pk_adrs.set_key_pair(base + s as u32);
        compress.xor_lane(s, 0, ctx.pk_seed);
        compress.xor_lane(s, n, &pk_adrs.0);
    }
    let mut comp_pos = n + 32;

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    let mut hash_adrs = *adrs;
    hash_adrs.set_type_and_clear(WOTS_HASH);
    let mut blk = SingleBlock::new_f(ctx.pk_seed, &sk_adrs);
    let mut saved = Zeroizing::new([0u8; MAX_N]);
    let mut tmp = Zeroizing::new([0u8; MAX_N]);

    for c in 0..len as u32 {
        blk.set_adrs(&sk_adrs);
        blk.set_chain(c);
        blk.m1_mut().copy_from_slice(sk_seed);
        for s in 0..LANES {
            chain_x.reset_lane(s);
            blk.set_key_pair(base + s as u32);
            chain_x.xor_lane(s, 0, blk.as_bytes());
        }
        chain_x.permute();

        // Capture step-0 (`PRF`) output for the signed leaf.
        chain_x.read_lane(sign_lane, 0, &mut saved.get_mut()[..n]);

        let target_digit = digits[c as usize];
        blk.set_adrs(&hash_adrs);
        blk.set_chain(c);
        for j in 0..W - 1 {
            blk.set_hash(j);
            for s in 0..LANES {
                chain_x.read_lane(s, 0, blk.m1_mut());
                chain_x.reset_lane(s);
                blk.set_key_pair(base + s as u32);
                chain_x.xor_lane(s, 0, blk.as_bytes());
            }
            chain_x.permute();

            let step = j + 1;
            chain_x.read_lane(sign_lane, 0, &mut tmp.get_mut()[..n]);
            let hit = Choice::from_u8((step ^ target_digit) as u8).not();
            cmov(hit, &mut saved.get_mut()[..n], &tmp.get()[..n]);
        }

        let off = c as usize * n;
        sig_wots[off..off + n].copy_from_slice(&saved.get()[..n]);

        // Absorb the `LANES` completed chain-`c` endpoints into `compress`.
        if comp_pos + n < RATE_256 {
            for s in 0..LANES {
                chain_x.read_lane(s, 0, blk.m1_mut());
                compress.xor_lane(s, comp_pos, blk.m1());
            }
            comp_pos += n;
        } else {
            let first = RATE_256 - comp_pos;
            let rest = n - first;
            for s in 0..LANES {
                chain_x.read_lane(s, 0, &mut blk.m1_mut()[..first]);
                compress.xor_lane(s, comp_pos, &blk.m1()[..first]);
            }
            compress.permute();
            if rest > 0 {
                for s in 0..LANES {
                    chain_x.read_lane(s, first, &mut blk.m1_mut()[..rest]);
                    compress.xor_lane(s, 0, &blk.m1()[..rest]);
                }
            }
            comp_pos = rest;
        }
    }

    for s in 0..LANES {
        compress.xor_lane(s, comp_pos, &[0x1f]);
        compress.xor_lane(s, RATE_256 - 1, &[0x80]);
    }
    compress.permute();
    for (s, leaf) in out_leaves.iter_mut().enumerate() {
        compress.read_lane(s, 0, &mut leaf[..n]);
    }
}

/// Push a completed subtree node `(node, height, index)` onto the Merkle stack
/// and fold equal-height siblings up using `h_adrs`, recording any node that
/// belongs to `idx_leaf`'s authentication path into `auth`.
#[allow(clippy::too_many_arguments)]
fn push_and_fold_auth(
    ctx: &Ctx<'_>,
    h_adrs: &mut Adrs,
    stack: &mut Zeroizing<[u8; MAX_N * (MAX_HEIGHT + 1)]>,
    heights: &mut [u32; MAX_HEIGHT + 1],
    held: &mut usize,
    mut node: Zeroizing<[u8; MAX_N]>,
    mut height: u32,
    mut index: u32,
    idx_leaf: u32,
    hp: u32,
    auth: &mut [u8],
) {
    let n = ctx.p.n;
    if height < hp && index == (idx_leaf >> height) ^ 1 {
        let h = height as usize;
        auth[h * n..(h + 1) * n].copy_from_slice(&node.get()[..n]);
    }
    while *held > 0 && heights[*held - 1] == height {
        index >>= 1;
        height += 1;
        h_adrs.set_tree_height(height);
        h_adrs.set_tree_index(index);
        let mut parent = Zeroizing::new([0u8; MAX_N]);
        let left = &stack.get()[(*held - 1) * MAX_N..(*held - 1) * MAX_N + n];
        ctx.h(h_adrs, left, &node.get()[..n], &mut parent.get_mut()[..n]);
        *node.get_mut() = *parent.get();
        *held -= 1;
        if height < hp && index == (idx_leaf >> height) ^ 1 {
            let h = height as usize;
            auth[h * n..(h + 1) * n].copy_from_slice(&node.get()[..n]);
        }
    }
    stack.get_mut()[*held * MAX_N..*held * MAX_N + n].copy_from_slice(&node.get()[..n]);
    heights[*held] = height;
    *held += 1;
}

/// Fused batched `xmss_sign` + XMSS root computation for `ht_sign`.
///
/// Computes all `2^{h'}` leaves in 8-way (`X8`, `h' >= 3`) or 4-way (`X4`,
/// `h' >= 2`) lockstep batches with 100% lane utilization, capturing the WOTS+
/// signature on leaf `idx_leaf`, harvesting every authentication-path sibling
/// on the fly, and writing the tree root to `root_out` (avoiding the separate
/// `wots_sign` and `xmss_pk_from_sig` passes).
#[allow(clippy::too_many_arguments)]
pub(crate) fn xmss_sign_and_root(
    ctx: &Ctx<'_>,
    message: &[u8],
    sk_seed: &[u8],
    idx_leaf: u32,
    adrs: &Adrs,
    sig: &mut [u8],
    root_out: &mut [u8],
    mode: Mode,
) -> bool {
    let n = ctx.p.n;
    let hp = ctx.p.hp;
    let wots_len = ctx.p.len() * n;
    let (sig_wots, auth) = sig[..ctx.p.xmss_len()].split_at_mut(wots_len);
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(TREE);

    match (mode, hp) {
        (Mode::X8, 3..) => {
            let mut digits = [0u32; MAX_LEN];
            ctx.wots_digits(message, &mut digits);
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut chain_x = KeccakX8::zeroed();
            let mut compress = KeccakX8::zeroed();
            let mut h4 = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<8>::zeroizing();
            let mut h1 = NodeBuf::<4>::zeroizing();
            let mut h2 = NodeBuf::<2>::zeroizing();

            for base in (0..1u32 << hp).step_by(8) {
                let contains_leaf = (idx_leaf & !7) == base;
                if contains_leaf {
                    xmss_leaves_batch_signing::<KeccakX8, 8>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        (idx_leaf - base) as usize,
                        &digits,
                        sig_wots,
                        &mut chain_x,
                        &mut compress,
                        leaves.get_mut(),
                    );
                } else {
                    xmss_leaves_batch::<KeccakX8, 8>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        &mut chain_x,
                        &mut compress,
                        leaves.get_mut(),
                    );
                }
                batch_h::<KeccakX4, 4>(
                    ctx,
                    &tree_adrs,
                    1,
                    base >> 1,
                    &leaves.get()[..],
                    &mut h1.get_mut()[..],
                    &mut h4,
                );
                tree_adrs.set_tree_height(2);
                let idx2 = base >> 2;
                tree_adrs.set_tree_index(idx2);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[0][..n],
                    &h1.get()[1][..n],
                    &mut h2.get_mut()[0][..n],
                );
                tree_adrs.set_tree_index(idx2 + 1);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[2][..n],
                    &h1.get()[3][..n],
                    &mut h2.get_mut()[1][..n],
                );
                if contains_leaf {
                    let sl = (idx_leaf - base) as usize;
                    auth[..n].copy_from_slice(&leaves.get()[sl ^ 1][..n]);
                    auth[n..2 * n].copy_from_slice(&h1.get()[(sl >> 1) ^ 1][..n]);
                    auth[2 * n..3 * n].copy_from_slice(&h2.get()[(sl >> 2) ^ 1][..n]);
                }
                let idx3 = base >> 3;
                tree_adrs.set_tree_height(3);
                tree_adrs.set_tree_index(idx3);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &tree_adrs,
                    &h2.get()[0][..n],
                    &h2.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold_auth(
                    ctx,
                    &mut tree_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    3,
                    idx3,
                    idx_leaf,
                    hp,
                    auth,
                );
            }
            root_out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        (Mode::X4, 2..) => {
            let mut digits = [0u32; MAX_LEN];
            ctx.wots_digits(message, &mut digits);
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut chain_x = KeccakX4::zeroed();
            let mut compress = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<4>::zeroizing();
            let mut h1 = NodeBuf::<2>::zeroizing();

            for base in (0..1u32 << hp).step_by(4) {
                let contains_leaf = (idx_leaf & !3) == base;
                if contains_leaf {
                    xmss_leaves_batch_signing::<KeccakX4, 4>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        (idx_leaf - base) as usize,
                        &digits,
                        sig_wots,
                        &mut chain_x,
                        &mut compress,
                        leaves.get_mut(),
                    );
                } else {
                    xmss_leaves_batch::<KeccakX4, 4>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        &mut chain_x,
                        &mut compress,
                        leaves.get_mut(),
                    );
                }
                tree_adrs.set_tree_height(1);
                let idx1 = base >> 1;
                tree_adrs.set_tree_index(idx1);
                ctx.h(
                    &tree_adrs,
                    &leaves.get()[0][..n],
                    &leaves.get()[1][..n],
                    &mut h1.get_mut()[0][..n],
                );
                tree_adrs.set_tree_index(idx1 + 1);
                ctx.h(
                    &tree_adrs,
                    &leaves.get()[2][..n],
                    &leaves.get()[3][..n],
                    &mut h1.get_mut()[1][..n],
                );
                if contains_leaf {
                    let sl = (idx_leaf - base) as usize;
                    auth[..n].copy_from_slice(&leaves.get()[sl ^ 1][..n]);
                    auth[n..2 * n].copy_from_slice(&h1.get()[(sl >> 1) ^ 1][..n]);
                }
                let idx2 = base >> 2;
                tree_adrs.set_tree_height(2);
                tree_adrs.set_tree_index(idx2);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[0][..n],
                    &h1.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold_auth(
                    ctx,
                    &mut tree_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    2,
                    idx2,
                    idx_leaf,
                    hp,
                    auth,
                );
            }
            root_out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        _ => false,
    }
}

/// Push a completed subtree node `(node, height, index)` onto the Merkle stack
/// and fold equal-height siblings up using `h_adrs`.
#[allow(clippy::too_many_arguments)]
fn push_and_fold(
    ctx: &Ctx<'_>,
    h_adrs: &mut Adrs,
    stack: &mut Zeroizing<[u8; MAX_N * (MAX_HEIGHT + 1)]>,
    heights: &mut [u32; MAX_HEIGHT + 1],
    held: &mut usize,
    mut node: Zeroizing<[u8; MAX_N]>,
    mut height: u32,
    mut index: u32,
) {
    let n = ctx.p.n;
    while *held > 0 && heights[*held - 1] == height {
        index >>= 1;
        height += 1;
        h_adrs.set_tree_height(height);
        h_adrs.set_tree_index(index);
        let mut parent = Zeroizing::new([0u8; MAX_N]);
        let left = &stack.get()[(*held - 1) * MAX_N..(*held - 1) * MAX_N + n];
        ctx.h(h_adrs, left, &node.get()[..n], &mut parent.get_mut()[..n]);
        *node.get_mut() = *parent.get();
        *held -= 1;
    }
    stack.get_mut()[*held * MAX_N..*held * MAX_N + n].copy_from_slice(&node.get()[..n]);
    heights[*held] = height;
    *held += 1;
}

/// Batched `xmss_node` (FIPS 205 algorithm 9) when the subtree is wide enough
/// for full leaf-parallel batches (`z >= 3` on `X8`, `z >= 2` on `X4`).
///
/// Returns `true` if handled, or `false` so the caller uses `tree_node` (which
/// still runs batched `wots_pk_gen` per leaf, avoiding wasted lanes on smaller
/// subtrees).
pub(crate) fn xmss_node(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    i: u32,
    z: u32,
    adrs: &Adrs,
    out: &mut [u8],
    mode: Mode,
) -> bool {
    let n = ctx.p.n;
    let mut tree_adrs = *adrs;
    tree_adrs.set_type_and_clear(TREE);
    match (mode, z) {
        (Mode::X8, 3..) => {
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut chain_x = KeccakX8::zeroed();
            let mut compress = KeccakX8::zeroed();
            let mut h4 = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<8>::zeroizing();
            let mut h1 = NodeBuf::<4>::zeroizing();
            let mut h2 = NodeBuf::<2>::zeroizing();

            for chunk in (0..1u32 << z).step_by(8) {
                let base = (i << z) + chunk;
                xmss_leaves_batch::<KeccakX8, 8>(
                    ctx,
                    sk_seed,
                    adrs,
                    base,
                    &mut chain_x,
                    &mut compress,
                    leaves.get_mut(),
                );
                batch_h::<KeccakX4, 4>(
                    ctx,
                    &tree_adrs,
                    1,
                    base >> 1,
                    &leaves.get()[..],
                    &mut h1.get_mut()[..],
                    &mut h4,
                );
                tree_adrs.set_tree_height(2);
                let idx2 = base >> 2;
                tree_adrs.set_tree_index(idx2);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[0][..n],
                    &h1.get()[1][..n],
                    &mut h2.get_mut()[0][..n],
                );
                tree_adrs.set_tree_index(idx2 + 1);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[2][..n],
                    &h1.get()[3][..n],
                    &mut h2.get_mut()[1][..n],
                );
                let idx3 = base >> 3;
                tree_adrs.set_tree_height(3);
                tree_adrs.set_tree_index(idx3);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &tree_adrs,
                    &h2.get()[0][..n],
                    &h2.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold(
                    ctx,
                    &mut tree_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    3,
                    idx3,
                );
            }
            out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        (Mode::X4, 2..) => {
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut chain_x = KeccakX4::zeroed();
            let mut compress = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<4>::zeroizing();
            let mut h1 = NodeBuf::<2>::zeroizing();

            for chunk in (0..1u32 << z).step_by(4) {
                let base = (i << z) + chunk;
                xmss_leaves_batch::<KeccakX4, 4>(
                    ctx,
                    sk_seed,
                    adrs,
                    base,
                    &mut chain_x,
                    &mut compress,
                    leaves.get_mut(),
                );
                tree_adrs.set_tree_height(1);
                let idx1 = base >> 1;
                tree_adrs.set_tree_index(idx1);
                ctx.h(
                    &tree_adrs,
                    &leaves.get()[0][..n],
                    &leaves.get()[1][..n],
                    &mut h1.get_mut()[0][..n],
                );
                tree_adrs.set_tree_index(idx1 + 1);
                ctx.h(
                    &tree_adrs,
                    &leaves.get()[2][..n],
                    &leaves.get()[3][..n],
                    &mut h1.get_mut()[1][..n],
                );
                let idx2 = base >> 2;
                tree_adrs.set_tree_height(2);
                tree_adrs.set_tree_index(idx2);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &tree_adrs,
                    &h1.get()[0][..n],
                    &h1.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold(
                    ctx,
                    &mut tree_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    2,
                    idx2,
                );
            }
            out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        _ => false,
    }
}

/// Compute `LANES` consecutive FORS leaf nodes (`base..base + LANES`):
/// `FORS_PRF` followed by `F` in lockstep. Intermediate secret keys stay
/// inside `x` and `blk` (both zeroized).
fn fors_leaves_batch<X: Lanes, const LANES: usize>(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    adrs: &Adrs,
    base: u32,
    x: &mut X,
    out_leaves: &mut [[u8; MAX_N]],
) {
    let n = ctx.p.n;
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_key_pair(adrs.key_pair());
    let mut leaf_adrs = *adrs;
    leaf_adrs.set_tree_height(0);

    let mut blk = SingleBlock::new_f(ctx.pk_seed, &sk_adrs);
    blk.m1_mut().copy_from_slice(sk_seed);
    for s in 0..LANES {
        x.reset_lane(s);
        blk.set_tree_index(base + s as u32);
        x.xor_lane(s, 0, blk.as_bytes());
    }
    x.permute();

    blk.set_adrs(&leaf_adrs);
    for s in 0..LANES {
        x.read_lane(s, 0, blk.m1_mut());
        x.reset_lane(s);
        blk.set_tree_index(base + s as u32);
        x.xor_lane(s, 0, blk.as_bytes());
    }
    x.permute();

    for (s, leaf) in out_leaves.iter_mut().take(LANES).enumerate() {
        x.read_lane(s, 0, &mut leaf[..n]);
    }
}

/// Batched `fors_node` (FIPS 205 algorithm 15) for `z >= 2`.
///
/// Processes 16 leaves at a time when `z >= 4` under `Mode::X8` (batching
/// `PRF`, `F`, height-1 `H` on `KeccakX8`, and height-2 `H` on `KeccakX4`),
/// 8 leaves at a time for `z >= 3`, and 4 leaves for `z == 2`. Leaves `adrs`'s
/// `layer`, `tree`, `type = FORS_TREE`, and `key_pair` intact.
pub(crate) fn fors_node(
    ctx: &Ctx<'_>,
    sk_seed: &[u8],
    i: u32,
    z: u32,
    adrs: &Adrs,
    out: &mut [u8],
    mode: Mode,
) -> bool {
    let n = ctx.p.n;
    let mut h_adrs = *adrs;
    match (mode, z) {
        (Mode::X8, 4..) => {
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut x8 = KeccakX8::zeroed();
            let mut x4 = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<16>::zeroizing();
            let mut h1 = NodeBuf::<8>::zeroizing();
            let mut h2 = NodeBuf::<4>::zeroizing();
            let mut h3 = NodeBuf::<2>::zeroizing();

            for chunk in (0..1u32 << z).step_by(16) {
                let base = (i << z) + chunk;
                fors_leaves_batch::<KeccakX8, 8>(
                    ctx,
                    sk_seed,
                    adrs,
                    base,
                    &mut x8,
                    &mut leaves.get_mut()[..8],
                );
                fors_leaves_batch::<KeccakX8, 8>(
                    ctx,
                    sk_seed,
                    adrs,
                    base + 8,
                    &mut x8,
                    &mut leaves.get_mut()[8..16],
                );
                batch_h::<KeccakX8, 8>(
                    ctx,
                    adrs,
                    1,
                    base >> 1,
                    &leaves.get()[..],
                    &mut h1.get_mut()[..],
                    &mut x8,
                );
                batch_h::<KeccakX4, 4>(
                    ctx,
                    adrs,
                    2,
                    base >> 2,
                    &h1.get()[..],
                    &mut h2.get_mut()[..],
                    &mut x4,
                );
                h_adrs.set_tree_height(3);
                let idx3 = base >> 3;
                h_adrs.set_tree_index(idx3);
                ctx.h(
                    &h_adrs,
                    &h2.get()[0][..n],
                    &h2.get()[1][..n],
                    &mut h3.get_mut()[0][..n],
                );
                h_adrs.set_tree_index(idx3 + 1);
                ctx.h(
                    &h_adrs,
                    &h2.get()[2][..n],
                    &h2.get()[3][..n],
                    &mut h3.get_mut()[1][..n],
                );
                let idx4 = base >> 4;
                h_adrs.set_tree_height(4);
                h_adrs.set_tree_index(idx4);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &h_adrs,
                    &h3.get()[0][..n],
                    &h3.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold(
                    ctx,
                    &mut h_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    4,
                    idx4,
                );
            }
            out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        (Mode::X8 | Mode::X4, 3..) => {
            let mut stack = Zeroizing::new([0u8; MAX_N * (MAX_HEIGHT + 1)]);
            let mut heights = [0u32; MAX_HEIGHT + 1];
            let mut held = 0usize;
            let mut x8 = (mode == Mode::X8).then(KeccakX8::zeroed);
            let mut x4 = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<8>::zeroizing();
            let mut h1 = NodeBuf::<4>::zeroizing();
            let mut h2 = NodeBuf::<2>::zeroizing();

            for chunk in (0..1u32 << z).step_by(8) {
                let base = (i << z) + chunk;
                if let Some(ref mut x8) = x8 {
                    fors_leaves_batch::<KeccakX8, 8>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        x8,
                        &mut leaves.get_mut()[..],
                    );
                } else {
                    fors_leaves_batch::<KeccakX4, 4>(
                        ctx,
                        sk_seed,
                        adrs,
                        base,
                        &mut x4,
                        &mut leaves.get_mut()[..4],
                    );
                    fors_leaves_batch::<KeccakX4, 4>(
                        ctx,
                        sk_seed,
                        adrs,
                        base + 4,
                        &mut x4,
                        &mut leaves.get_mut()[4..8],
                    );
                }
                batch_h::<KeccakX4, 4>(
                    ctx,
                    adrs,
                    1,
                    base >> 1,
                    &leaves.get()[..],
                    &mut h1.get_mut()[..],
                    &mut x4,
                );
                h_adrs.set_tree_height(2);
                let idx2 = base >> 2;
                h_adrs.set_tree_index(idx2);
                ctx.h(
                    &h_adrs,
                    &h1.get()[0][..n],
                    &h1.get()[1][..n],
                    &mut h2.get_mut()[0][..n],
                );
                h_adrs.set_tree_index(idx2 + 1);
                ctx.h(
                    &h_adrs,
                    &h1.get()[2][..n],
                    &h1.get()[3][..n],
                    &mut h2.get_mut()[1][..n],
                );
                let idx3 = base >> 3;
                h_adrs.set_tree_height(3);
                h_adrs.set_tree_index(idx3);
                let mut node = Zeroizing::new([0u8; MAX_N]);
                ctx.h(
                    &h_adrs,
                    &h2.get()[0][..n],
                    &h2.get()[1][..n],
                    &mut node.get_mut()[..n],
                );
                push_and_fold(
                    ctx,
                    &mut h_adrs,
                    &mut stack,
                    &mut heights,
                    &mut held,
                    node,
                    3,
                    idx3,
                );
            }
            out[..n].copy_from_slice(&stack.get()[..n]);
            true
        }
        (Mode::X8 | Mode::X4, 2) => {
            let base = i << 2;
            let mut x4 = KeccakX4::zeroed();
            let mut leaves = NodeBuf::<4>::zeroizing();
            let mut h1 = NodeBuf::<2>::zeroizing();
            fors_leaves_batch::<KeccakX4, 4>(
                ctx,
                sk_seed,
                adrs,
                base,
                &mut x4,
                &mut leaves.get_mut()[..],
            );
            h_adrs.set_tree_height(1);
            let idx1 = i << 1;
            h_adrs.set_tree_index(idx1);
            ctx.h(
                &h_adrs,
                &leaves.get()[0][..n],
                &leaves.get()[1][..n],
                &mut h1.get_mut()[0][..n],
            );
            h_adrs.set_tree_index(idx1 + 1);
            ctx.h(
                &h_adrs,
                &leaves.get()[2][..n],
                &leaves.get()[3][..n],
                &mut h1.get_mut()[1][..n],
            );
            h_adrs.set_tree_height(2);
            h_adrs.set_tree_index(i);
            ctx.h(&h_adrs, &h1.get()[0][..n], &h1.get()[1][..n], &mut out[..n]);
            true
        }
        _ => false,
    }
}

/// Climb `count` FORS trees (`start..start + count`, `count <= 8`) from their
/// signature secret values to their roots in lockstep, feeding the roots into
/// `compress` in tree order.
#[allow(clippy::too_many_arguments)]
fn fors_pk_chunk<X: Lanes>(
    ctx: &Ctx<'_>,
    sig_chunk: &[u8],
    indices: &[u32],
    start: usize,
    count: usize,
    adrs: &Adrs,
    x: &mut X,
    compress: &mut super::Tweaked,
) {
    let n = ctx.p.n;
    let a = ctx.p.a as usize;
    let per_tree = (1 + a) * n;

    let mut f_adrs = *adrs;
    f_adrs.set_tree_height(0);
    let mut f_blk = SingleBlock::new_f(ctx.pk_seed, &f_adrs);
    let mut tree_idx = [0u32; 8];
    for s in 0..count {
        let idx = (((start + s) as u32) << a) + indices[s];
        tree_idx[s] = idx;
        x.reset_lane(s);
        f_blk.set_tree_index(idx);
        f_blk
            .m1_mut()
            .copy_from_slice(&sig_chunk[s * per_tree..s * per_tree + n]);
        x.xor_lane(s, 0, f_blk.as_bytes());
    }
    x.permute();

    let mut h_blk = SingleBlock::new_h(ctx.pk_seed, adrs);
    let mut node = [0u8; MAX_N];
    for height in 0..a {
        h_blk.set_tree_height(height as u32 + 1);
        for s in 0..count {
            x.read_lane(s, 0, &mut node[..n]);
            x.reset_lane(s);
            tree_idx[s] >>= 1;
            h_blk.set_tree_index(tree_idx[s]);
            let auth_off = s * per_tree + (1 + height) * n;
            let sibling = &sig_chunk[auth_off..auth_off + n];
            if (indices[s] >> height) & 1 == 0 {
                h_blk.m1_mut().copy_from_slice(&node[..n]);
                h_blk.right_mut().copy_from_slice(sibling);
            } else {
                h_blk.m1_mut().copy_from_slice(sibling);
                h_blk.right_mut().copy_from_slice(&node[..n]);
            }
            x.xor_lane(s, 0, h_blk.as_bytes());
        }
        x.permute();
    }

    for s in 0..count {
        x.read_lane(s, 0, &mut node[..n]);
        compress.update(&node[..n]);
    }
}

/// Batched `fors_pkFromSig` (FIPS 205 algorithm 17) for SLH-DSA-SHAKE.
pub(crate) fn fors_pk_from_sig(
    ctx: &Ctx<'_>,
    sig: &[u8],
    md: &[u8],
    adrs: &mut Adrs,
    out: &mut [u8],
    mode: Mode,
) {
    let n = ctx.p.n;
    let a = ctx.p.a;
    let k = ctx.p.k;
    let per_tree = (1 + a as usize) * n;
    let mut indices = [0u32; MAX_K];
    ctx.fors_indices(md, &mut indices);
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair(adrs.key_pair());
    let mut compress = ctx.tweak(&pk_adrs, true);

    let mut start = 0usize;
    match mode {
        Mode::X8 => {
            let mut x8 = KeccakX8::zeroed();
            while start + 8 <= k {
                fors_pk_chunk(
                    ctx,
                    &sig[start * per_tree..(start + 8) * per_tree],
                    &indices[start..start + 8],
                    start,
                    8,
                    adrs,
                    &mut x8,
                    &mut compress,
                );
                start += 8;
            }
            let rem = k - start;
            if rem >= 5 {
                fors_pk_chunk(
                    ctx,
                    &sig[start * per_tree..k * per_tree],
                    &indices[start..k],
                    start,
                    rem,
                    adrs,
                    &mut x8,
                    &mut compress,
                );
                start = k;
            } else if rem >= 3 {
                let mut x4 = KeccakX4::zeroed();
                fors_pk_chunk(
                    ctx,
                    &sig[start * per_tree..k * per_tree],
                    &indices[start..k],
                    start,
                    rem,
                    adrs,
                    &mut x4,
                    &mut compress,
                );
                start = k;
            }
        }
        Mode::X4 => {
            let mut x4 = KeccakX4::zeroed();
            while start + 4 <= k {
                fors_pk_chunk(
                    ctx,
                    &sig[start * per_tree..(start + 4) * per_tree],
                    &indices[start..start + 4],
                    start,
                    4,
                    adrs,
                    &mut x4,
                    &mut compress,
                );
                start += 4;
            }
            let rem = k - start;
            if rem >= 3 {
                fors_pk_chunk(
                    ctx,
                    &sig[start * per_tree..k * per_tree],
                    &indices[start..k],
                    start,
                    rem,
                    adrs,
                    &mut x4,
                    &mut compress,
                );
                start = k;
            }
        }
        Mode::Scalar => unreachable!(),
    }

    // Finish any 1- or 2-tree remainder scalar (cheaper than a vector pass).
    for i in start..k {
        let tree = &sig[i * per_tree..(i + 1) * per_tree];
        let (sk, auth) = tree.split_at(n);
        let index = ((i as u32) << a) + indices[i];
        adrs.set_tree_height(0);
        adrs.set_tree_index(index);
        let mut node = [0u8; MAX_N];
        ctx.f(adrs, sk, &mut node[..n]);
        ctx.climb(indices[i], index, auth, adrs, &mut node);
        compress.update(&node[..n]);
    }

    compress.finish(&mut out[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keygen, keygen_internal, sign_deterministic, verify, ParameterSet};
    use std::{println, vec, vec::Vec};

    /// All six SLH-DSA-SHAKE parameter sets of FIPS 205 table 2.
    const SHAKE_SETS: [ParameterSet; 6] = [
        ParameterSet::Shake_128f,
        ParameterSet::Shake_128s,
        ParameterSet::Shake_192f,
        ParameterSet::Shake_192s,
        ParameterSet::Shake_256f,
        ParameterSet::Shake_256s,
    ];

    /// RAII guard restoring [`FORCE_MODE`] on drop (even on unwind).
    struct ModeGuard(Option<Mode>);

    impl ModeGuard {
        fn set(m: Option<Mode>) -> Self {
            let prev = FORCE_MODE.with(|c| c.replace(m));
            Self(prev)
        }
    }

    impl Drop for ModeGuard {
        fn drop(&mut self) {
            FORCE_MODE.with(|c| c.set(self.0));
        }
    }

    fn with_mode<T>(m: Mode, f: impl FnOnce() -> T) -> T {
        let _guard = ModeGuard::set(Some(m));
        f()
    }

    /// Every batched kernel (`wots_pk_gen`, `wots_sign`, `wots_pk_from_sig`,
    /// `xmss_node`, `fors_node`, `fors_pk_from_sig`) matches the scalar
    /// implementation byte-for-byte under both `X4` and `X8` across all six
    /// SLH-DSA-SHAKE parameter sets.
    #[test]
    fn batched_kernels_match_scalar_across_all_shake_sets() {
        for set in SHAKE_SETS {
            let p = set.params();
            let n = p.n;
            let sk_seed: Vec<u8> = (0..n).map(|i| (i * 17 + 3) as u8).collect();
            let pk_seed: Vec<u8> = (0..n).map(|i| (i * 29 + 7) as u8).collect();
            let msg: Vec<u8> = (0..n).map(|i| (i * 43 + 11) as u8).collect();
            let ctx = Ctx::new(p, &pk_seed);

            // wots_pk_gen, wots_sign, wots_pk_from_sig
            let mut base_adrs = Adrs::new();
            base_adrs.set_layer(2);
            base_adrs.set_tree(0x0123_4567_89ab);
            base_adrs.set_type_and_clear(WOTS_HASH);
            base_adrs.set_key_pair(5);

            let run_wots = |m: Mode| {
                with_mode(m, || {
                    let mut adrs = base_adrs;
                    let mut pk = vec![0u8; n];
                    ctx.wots_pk_gen(&sk_seed, &mut adrs, &mut pk);

                    let mut adrs = base_adrs;
                    let mut sig = vec![0u8; p.len() * n];
                    ctx.wots_sign(&msg, &sk_seed, &mut adrs, &mut sig);

                    let mut adrs = base_adrs;
                    let mut pk2 = vec![0u8; n];
                    ctx.wots_pk_from_sig(&sig, &msg, &mut adrs, &mut pk2);
                    assert_eq!(pk2, pk, "{}: wots round-trip ({m:?})", set.id());
                    (pk, sig)
                })
            };
            let (want_pk, want_sig) = run_wots(Mode::Scalar);
            for m in [Mode::X4, Mode::X8] {
                let (got_pk, got_sig) = run_wots(m);
                assert_eq!(got_pk, want_pk, "{}: wots_pk_gen ({m:?})", set.id());
                assert_eq!(got_sig, want_sig, "{}: wots_sign ({m:?})", set.id());
            }

            // Edge-case messages for wots_sign / wots_pk_from_sig: all-zero and
            // all-0xff produce digits 0 and 15 (zero-step chains in verify).
            for fill in [0x00u8, 0xffu8] {
                let edge_msg = vec![fill; n];
                let mut adrs = base_adrs;
                let mut want_s = vec![0u8; p.len() * n];
                with_mode(Mode::Scalar, || {
                    ctx.wots_sign(&edge_msg, &sk_seed, &mut adrs, &mut want_s);
                });
                for m in [Mode::X4, Mode::X8] {
                    let mut adrs = base_adrs;
                    let mut got_s = vec![0u8; p.len() * n];
                    let mut got_pk = vec![0u8; n];
                    with_mode(m, || {
                        ctx.wots_sign(&edge_msg, &sk_seed, &mut adrs, &mut got_s);
                        let mut adrs2 = base_adrs;
                        ctx.wots_pk_from_sig(&got_s, &edge_msg, &mut adrs2, &mut got_pk);
                    });
                    assert_eq!(
                        got_s,
                        want_s,
                        "{}: edge wots_sign {fill:#x} ({m:?})",
                        set.id()
                    );
                    assert_eq!(
                        got_pk,
                        want_pk,
                        "{}: edge wots_pk_from_sig {fill:#x} ({m:?})",
                        set.id()
                    );
                }
            }

            // xmss_node across subtree heights z = 0..=4 (covers scalar, X4, X8, and stack folding).
            for z in 0..=4u32 {
                let mut tree_adrs = Adrs::new();
                tree_adrs.set_layer(1);
                tree_adrs.set_tree(0x55aa_1234);
                let run_xmss = |m: Mode| {
                    with_mode(m, || {
                        let mut adrs = tree_adrs;
                        let mut node = vec![0u8; n];
                        ctx.xmss_node(&sk_seed, 3, z, &mut adrs, &mut node);
                        node
                    })
                };
                let want = run_xmss(Mode::Scalar);
                for m in [Mode::X4, Mode::X8] {
                    let got = run_xmss(m);
                    assert_eq!(got, want, "{}: xmss_node z={z} ({m:?})", set.id());
                }
            }

            // fors_node across subtree heights z = 0..=5 (covers z<2, z=2, z=3, z=4, z=5 folding).
            for z in 0..=5u32 {
                let mut f_adrs = Adrs::new();
                f_adrs.set_tree(0xfeed_face);
                f_adrs.set_type_and_clear(super::super::FORS_TREE);
                f_adrs.set_key_pair(7);
                let run_fors = |m: Mode| {
                    with_mode(m, || {
                        let mut adrs = f_adrs;
                        let mut node = vec![0u8; n];
                        ctx.fors_node(&sk_seed, 5, z, &mut adrs, &mut node);
                        node
                    })
                };
                let want = run_fors(Mode::Scalar);
                for m in [Mode::X4, Mode::X8] {
                    let got = run_fors(m);
                    assert_eq!(got, want, "{}: fors_node z={z} ({m:?})", set.id());
                }
            }

            // fors_pk_from_sig over synthetic FORS signature bytes.
            let md: Vec<u8> = (0..(p.k * p.a as usize).div_ceil(8))
                .map(|i| (i * 37 + 5) as u8)
                .collect();
            let fake_fors_sig: Vec<u8> = (0..p.fors_len())
                .map(|i| ((i * 73 + 19) ^ (i >> 4)) as u8)
                .collect();
            let mut f_adrs = Adrs::new();
            f_adrs.set_tree(0x1122_3344_5566);
            f_adrs.set_type_and_clear(super::super::FORS_TREE);
            f_adrs.set_key_pair(3);
            let run_fors_pk = |m: Mode| {
                with_mode(m, || {
                    let mut adrs = f_adrs;
                    let mut pk_fors = vec![0u8; n];
                    ctx.fors_pk_from_sig(&fake_fors_sig, &md, &mut adrs, &mut pk_fors);
                    pk_fors
                })
            };
            let want_fors_pk = run_fors_pk(Mode::Scalar);
            for m in [Mode::X4, Mode::X8] {
                let got_fors_pk = run_fors_pk(m);
                assert_eq!(
                    got_fors_pk,
                    want_fors_pk,
                    "{}: fors_pk_from_sig ({m:?})",
                    set.id()
                );
            }
        }
    }

    /// Compare `keygen_internal`, `sign_deterministic`, and `verify`
    /// byte-for-byte between `Scalar`, `X4`, and `X8` for one parameter set.
    fn assert_set_matches_scalar(set: ParameterSet) {
        let n = set.n();
        let seed: Vec<u8> = (0..3 * n).map(|i| (i * 13 + 5) as u8).collect();
        let msg = b"SLH-DSA-SHAKE scalar vs batched equivalence";
        let ctx = b"ic-slhdsa";

        let run_keygen = |m: Mode| {
            with_mode(m, || {
                let mut sk = vec![0u8; set.secret_key_len()];
                let mut pk = vec![0u8; set.public_key_len()];
                keygen_internal(
                    set,
                    &seed[..n],
                    &seed[n..2 * n],
                    &seed[2 * n..],
                    &mut sk,
                    &mut pk,
                )
                .unwrap();
                (sk, pk)
            })
        };

        let (want_sk, want_pk) = run_keygen(Mode::Scalar);
        for m in [Mode::X4, Mode::X8] {
            let (got_sk, got_pk) = run_keygen(m);
            assert_eq!(got_pk, want_pk, "{}: keygen pk ({m:?})", set.id());
            assert_eq!(got_sk, want_sk, "{}: keygen sk ({m:?})", set.id());
        }

        let run_sign = |m: Mode| {
            with_mode(m, || {
                let mut sig = vec![0u8; set.signature_len()];
                let written = sign_deterministic(set, &want_sk, msg, ctx, &mut sig).unwrap();
                assert_eq!(written, set.signature_len());
                sig
            })
        };

        let want_sig = run_sign(Mode::Scalar);
        for m in [Mode::X4, Mode::X8] {
            let got_sig = run_sign(m);
            assert_eq!(got_sig, want_sig, "{}: sign ({m:?})", set.id());
        }

        // Verification (valid and tampered) agrees in every mode.
        let mut tampered = want_sig.clone();
        tampered[n + 7] ^= 0x01;
        for m in [Mode::Scalar, Mode::X4, Mode::X8] {
            with_mode(m, || {
                verify(set, &want_pk, msg, ctx, &want_sig).unwrap();
                assert!(
                    verify(set, &want_pk, msg, ctx, &tampered).is_err(),
                    "{}: tampered signature accepted ({m:?})",
                    set.id()
                );
            });
        }
    }

    /// Full `keygen_internal`, `sign_deterministic`, and `verify` agree
    /// byte-for-byte between `Scalar`, `X4`, and `X8` across the three fast
    /// SLH-DSA-SHAKE parameter sets (`128f`, `192f`, `256f`).
    #[test]
    fn batched_matches_scalar_for_fast_shake_sets() {
        for set in [
            ParameterSet::Shake_128f,
            ParameterSet::Shake_192f,
            ParameterSet::Shake_256f,
        ] {
            assert_set_matches_scalar(set);
        }
    }

    /// Full scalar vs `X4`/`X8` equivalence for `SLH-DSA-SHAKE-128s`.
    #[test]
    fn batched_matches_scalar_for_shake_128s() {
        assert_set_matches_scalar(ParameterSet::Shake_128s);
    }

    /// Full scalar vs `X4`/`X8` equivalence for `SLH-DSA-SHAKE-192s`.
    #[test]
    fn batched_matches_scalar_for_shake_192s() {
        assert_set_matches_scalar(ParameterSet::Shake_192s);
    }

    /// Full scalar vs `X4`/`X8` equivalence for `SLH-DSA-SHAKE-256s`.
    #[test]
    fn batched_matches_scalar_for_shake_256s() {
        assert_set_matches_scalar(ParameterSet::Shake_256s);
    }

    /// `keygen_internal`, `keygen`, `sign_deterministic`, and `verify` leave
    /// zero vector-register residue (`ic_core::vregs::residue_after`), under
    /// both `X8` and `X4` batched paths as well as default dispatch.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn operations_leave_no_vector_residue() {
        use core::cell::RefCell;

        struct FixedRng(u8);
        impl ic_core::traits::RandomSource for FixedRng {
            fn fill(&mut self, dest: &mut [u8]) -> ic_core::Result<()> {
                for b in dest.iter_mut() {
                    self.0 = self.0.wrapping_add(17);
                    *b = self.0;
                }
                Ok(())
            }
        }

        const PK_LEN: usize = 32;
        const SK_LEN: usize = 64;
        const SIG_LEN: usize = 17088;

        struct Io {
            pk: [u8; PK_LEN],
            sk: [u8; SK_LEN],
            sig: [u8; SIG_LEN],
            pk_kg: [u8; PK_LEN],
            sk_kg: [u8; SK_LEN],
        }
        std::thread_local! {
            static IO: RefCell<Io> = const { RefCell::new(Io {
                pk: [0; PK_LEN],
                sk: [0; SK_LEN],
                sig: [0; SIG_LEN],
                pk_kg: [0; PK_LEN],
                sk_kg: [0; SK_LEN],
            }) };
        }

        extern "sysv64" fn run_keygen_internal(_: *mut ()) {
            IO.with(|io| {
                let io = &mut *io.borrow_mut();
                keygen_internal(
                    ParameterSet::Shake_128f,
                    &[1; 16],
                    &[2; 16],
                    &[3; 16],
                    &mut io.sk,
                    &mut io.pk,
                )
                .unwrap();
            });
        }

        extern "sysv64" fn run_keygen(_: *mut ()) {
            IO.with(|io| {
                let io = &mut *io.borrow_mut();
                let mut rng = FixedRng(9);
                keygen(
                    ParameterSet::Shake_128f,
                    &mut rng,
                    &mut io.sk_kg,
                    &mut io.pk_kg,
                )
                .unwrap();
            });
        }

        extern "sysv64" fn run_sign(_: *mut ()) {
            IO.with(|io| {
                let io = &mut *io.borrow_mut();
                sign_deterministic(
                    ParameterSet::Shake_128f,
                    &io.sk,
                    b"vregs check",
                    b"",
                    &mut io.sig,
                )
                .unwrap();
            });
        }

        extern "sysv64" fn run_verify(_: *mut ()) {
            IO.with(|io| {
                let io = io.borrow();
                verify(
                    ParameterSet::Shake_128f,
                    &io.pk,
                    b"vregs check",
                    b"",
                    &io.sig,
                )
                .unwrap();
            });
        }

        for forced in [None, Some(Mode::X4), Some(Mode::X8)] {
            let _guard = ModeGuard::set(forced);
            for (name, f) in [
                (
                    "keygen_internal",
                    run_keygen_internal as extern "sysv64" fn(*mut ()),
                ),
                ("keygen", run_keygen),
                ("sign", run_sign),
                ("verify", run_verify),
            ] {
                let Some(regs) = ic_core::vregs::residue_after(f, core::ptr::null_mut()) else {
                    return;
                };
                IO.with(|io| {
                    let io = io.borrow();
                    let stray = ic_core::vregs::stray_words(
                        &regs,
                        &[&io.pk, &io.sk, &io.sig, &io.pk_kg, &io.sk_kg],
                    );
                    assert!(
                        stray.is_empty(),
                        "{name} (mode={forced:?}) left vector register residue: {stray:x?}"
                    );
                });
            }
        }
    }

    /// Controlled interleaved A/B measurement: `Scalar` vs `X4` vs `X8` in one
    /// process, back-to-back per round, asserting byte-identical keys and
    /// signatures.
    ///
    /// Run with:
    /// `cargo test -p ic-slhdsa --release -- --ignored --nocapture batched_ab`
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn batched_ab() {
        use std::time::Instant;

        fn median(samples: &mut [f64]) -> f64 {
            samples.sort_by(|a, b| a.total_cmp(b));
            let mid = samples.len() / 2;
            if samples.len() % 2 == 1 {
                samples[mid]
            } else {
                0.5 * (samples[mid - 1] + samples[mid])
            }
        }

        println!(
            "\nActive Keccak backend: {:?} (KeccakX8::is_available={}, KeccakX4::is_parallel={})",
            mode(),
            KeccakX8::is_available(),
            KeccakX4::is_parallel()
        );
        println!(
            "{:<22} {:<8} {:>11} {:>11} {:>11} {:>9} {:>9}",
            "parameter_set", "op", "scalar_ms", "x4_ms", "x8_ms", "x4_spd", "x8_spd"
        );

        let configs = [
            (ParameterSet::Shake_128f, 9usize, 9usize, 21usize),
            (ParameterSet::Shake_192f, 9, 9, 21),
            (ParameterSet::Shake_256f, 9, 7, 21),
            (ParameterSet::Shake_128s, 5, 5, 21),
        ];

        for (set, kg_rounds, sign_rounds, ver_rounds) in configs {
            let n = set.n();
            let seed: Vec<u8> = (0..3 * n).map(|i| (i * 19 + 7) as u8).collect();
            let msg = b"interleaved A/B benchmark message for FIPS 205 SLH-DSA-SHAKE";

            // Warm-up and byte-identity assertion across Scalar, X4, X8.
            let mut sk_ref = vec![0u8; set.secret_key_len()];
            let mut pk_ref = vec![0u8; set.public_key_len()];
            with_mode(Mode::Scalar, || {
                keygen_internal(
                    set,
                    &seed[..n],
                    &seed[n..2 * n],
                    &seed[2 * n..],
                    &mut sk_ref,
                    &mut pk_ref,
                )
                .unwrap();
            });
            let mut sig_ref = vec![0u8; set.signature_len()];
            with_mode(Mode::Scalar, || {
                sign_deterministic(set, &sk_ref, msg, b"", &mut sig_ref).unwrap();
            });
            for m in [Mode::X4, Mode::X8] {
                let mut sk = vec![0u8; set.secret_key_len()];
                let mut pk = vec![0u8; set.public_key_len()];
                let mut sig = vec![0u8; set.signature_len()];
                with_mode(m, || {
                    keygen_internal(
                        set,
                        &seed[..n],
                        &seed[n..2 * n],
                        &seed[2 * n..],
                        &mut sk,
                        &mut pk,
                    )
                    .unwrap();
                    sign_deterministic(set, &sk, msg, b"", &mut sig).unwrap();
                    verify(set, &pk, msg, b"", &sig).unwrap();
                });
                assert_eq!(pk, pk_ref, "{}: pk mismatch ({m:?})", set.id());
                assert_eq!(sk, sk_ref, "{}: sk mismatch ({m:?})", set.id());
                assert_eq!(sig, sig_ref, "{}: sig mismatch ({m:?})", set.id());
            }

            // Interleaved keygen A/B
            let mut kg = [Vec::new(), Vec::new(), Vec::new()];
            let mut sk_buf = vec![0u8; set.secret_key_len()];
            let mut pk_buf = vec![0u8; set.public_key_len()];
            for _ in 0..kg_rounds {
                for (idx, m) in [Mode::Scalar, Mode::X4, Mode::X8].into_iter().enumerate() {
                    let t = Instant::now();
                    with_mode(m, || {
                        keygen_internal(
                            set,
                            core::hint::black_box(&seed[..n]),
                            core::hint::black_box(&seed[n..2 * n]),
                            core::hint::black_box(&seed[2 * n..]),
                            core::hint::black_box(&mut sk_buf),
                            core::hint::black_box(&mut pk_buf),
                        )
                        .unwrap();
                    });
                    kg[idx].push(t.elapsed().as_secs_f64() * 1e3);
                }
            }

            // Interleaved sign A/B
            let mut sg = [Vec::new(), Vec::new(), Vec::new()];
            let mut sig_buf = vec![0u8; set.signature_len()];
            for _ in 0..sign_rounds {
                for (idx, m) in [Mode::Scalar, Mode::X4, Mode::X8].into_iter().enumerate() {
                    let t = Instant::now();
                    with_mode(m, || {
                        sign_deterministic(
                            set,
                            core::hint::black_box(&sk_ref),
                            core::hint::black_box(msg),
                            core::hint::black_box(b""),
                            core::hint::black_box(&mut sig_buf),
                        )
                        .unwrap();
                    });
                    sg[idx].push(t.elapsed().as_secs_f64() * 1e3);
                }
            }

            // Interleaved verify A/B
            let mut vr = [Vec::new(), Vec::new(), Vec::new()];
            for _ in 0..ver_rounds {
                for (idx, m) in [Mode::Scalar, Mode::X4, Mode::X8].into_iter().enumerate() {
                    let t = Instant::now();
                    with_mode(m, || {
                        verify(
                            set,
                            core::hint::black_box(&pk_ref),
                            core::hint::black_box(msg),
                            core::hint::black_box(b""),
                            core::hint::black_box(&sig_ref),
                        )
                        .unwrap();
                    });
                    vr[idx].push(t.elapsed().as_secs_f64() * 1e3);
                }
            }

            for (op, mut samples) in [("keygen", kg), ("sign", sg), ("verify", vr)] {
                let s = median(&mut samples[0]);
                let x4 = median(&mut samples[1]);
                let x8 = median(&mut samples[2]);
                println!(
                    "{:<22} {:<8} {:>11.3} {:>11.3} {:>11.3} {:>8.2}x {:>8.2}x",
                    set.id(),
                    op,
                    s,
                    x4,
                    x8,
                    s / x4,
                    s / x8
                );
            }
        }
    }
}
