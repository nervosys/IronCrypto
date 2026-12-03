//! The x86-64 AES-NI backend.
//!
//! # What is and is not reimplemented here
//!
//! Only the *round function* is accelerated, and the S-box the key schedule
//! applies. Key expansion stays in
//! [`portable::Schedule`][super::portable::Schedule], and this backend loads
//! its output into SIMD registers. A second implementation of the expansion
//! would risk a divergence — particularly for AES-192, whose SIMD key schedule
//! is the fiddliest part of a typical AES-NI implementation. But expansion is
//! not free when a key is used once: the portable, algebraic S-box was nearly
//! all of setting up an AES-GCM key. So the recurrence stays there and only
//! `SubWord` comes from here, through `AESENCLAST` (`sub_word`).
//!
//! Decryption uses the equivalent inverse cipher: the encryption round keys are
//! passed through `AESIMC` and reversed at construction, which is what lets
//! `AESDEC` run the inverse rounds in the same shape as the forward ones.
//!
//! # Safety
//!
//! These functions are `unsafe` because `#[target_feature]` requires it: a
//! caller must not invoke them on a CPU without AES-NI. The intrinsics
//! themselves are safe once that feature is enabled in scope, so the only
//! genuinely unsafe operations are the raw-pointer loads and stores — and those
//! are the only things wrapped in an `unsafe` block.
//!
//! # Constant-time properties
//!
//! `AESENC` and friends are single instructions with data-independent latency,
//! so this backend is constant-time for the same reason the portable one is —
//! and it never touches a lookup table at all.

use super::portable::{Schedule, BLOCK_LEN};
use ic_core::{ensure, Result, Zeroize};

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

/// How many blocks the batch path processes at once.
///
/// `AESENC` has a latency of around four cycles but is fully pipelined, so
/// interleaving eight independent blocks keeps the unit busy instead of
/// stalling on each result. This is where most of the speedup over the portable
/// backend comes from in CTR and GCM.
pub const PARALLEL_BLOCKS: usize = 8;

/// AES round keys held in SIMD registers.
///
/// Not `Copy`, and wiped on drop, as the portable schedule is: a copy made
/// implicitly would be a copy of the expanded key that nothing wipes.
#[derive(Clone)]
pub struct Keys {
    enc: [__m128i; 15],
    dec: [__m128i; 15],
    rounds: usize,
}

impl Drop for Keys {
    fn drop(&mut self) {
        // One store of each whole array, not a loop: straight-line code, which
        // the constant-time audit of the probes that drop these reads as such.
        // SAFETY: both are valid, aligned and exclusive references to
        // initialised arrays of __m128i, and all-zero bits are a valid value of
        // that type. The writes are volatile so that they are not removed as
        // dead stores.
        unsafe {
            core::ptr::write_volatile(&mut self.enc, core::mem::zeroed());
            core::ptr::write_volatile(&mut self.dec, core::mem::zeroed());
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// `SubWord`: the AES S-box on each byte of `w`, by the hardware.
///
/// `AESENCLAST` is `ShiftRows`, then `SubBytes`, then the round-key XOR. With
/// `w` in all four columns, `ShiftRows` moves each byte into a column holding
/// the same bytes, so it changes nothing, and the round key here is zero. What
/// is left is `SubBytes`, whose first column is `SubWord(w)`. One instruction
/// with data-independent latency, and no table.
///
/// # Safety
///
/// The CPU must have AES-NI.
#[target_feature(enable = "aes")]
#[inline]
pub(crate) unsafe fn sub_word(w: u32) -> u32 {
    let x = _mm_set1_epi32(w as i32);
    let y = _mm_aesenclast_si128(x, _mm_setzero_si128());
    _mm_cvtsi128_si32(y) as u32
}

/// [`Schedule::expand`], with [`sub_word`] as its S-box.
///
/// # Safety
///
/// The CPU must have AES-NI.
// Unused in the `ct-probes` build without `std`, which selects no backend.
#[cfg_attr(not(any(feature = "std", target_feature = "aes")), allow(dead_code))]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn expand(key: &[u8]) -> Result<Schedule> {
    // SAFETY: this function's own contract is `sub_word`'s.
    Schedule::expand_with(key, |w| unsafe { sub_word(w) })
}

impl Keys {
    /// Load an expanded schedule into SIMD registers.
    ///
    /// # Safety
    ///
    /// The caller must ensure the `aes` and `sse2` target features are
    /// available on this CPU.
    #[target_feature(enable = "aes")]
    pub unsafe fn load(sched: &Schedule) -> Keys {
        let rounds = sched.rounds;
        let mut enc = [_mm_setzero_si128(); 15];
        let mut dec = [_mm_setzero_si128(); 15];

        for (r, slot) in enc.iter_mut().enumerate().take(rounds + 1) {
            let rk = sched.round_key(r);
            // SAFETY: `round_key` always returns exactly BLOCK_LEN bytes, and
            // the unaligned load has no alignment requirement.
            *slot = unsafe { _mm_loadu_si128(rk.as_ptr() as *const __m128i) };
        }

        // Equivalent inverse cipher: reverse the round keys and apply AESIMC to
        // everything except the first and last.
        dec[0] = enc[rounds];
        for i in 1..rounds {
            dec[i] = _mm_aesimc_si128(enc[rounds - i]);
        }
        dec[rounds] = enc[0];

        Keys { enc, dec, rounds }
    }

    /// The encryption round keys and the round count, for the fused AES-GCM
    /// kernels in `gcm_x86`, which run their own rounds interleaved with GHASH.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn enc_round_keys(&self) -> (&[__m128i; 15], usize) {
        (&self.enc, self.rounds)
    }

    /// The equivalent inverse cipher's round keys and the round count, for
    /// the 512-bit mode kernels in `modes_x86_asm`.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn dec_round_keys(&self) -> (&[__m128i; 15], usize) {
        (&self.dec, self.rounds)
    }

    /// Encrypt one block in registers.
    ///
    /// # Safety
    ///
    /// Requires the `aes` target feature.
    #[target_feature(enable = "aes")]
    #[inline]
    unsafe fn encrypt(&self, block: __m128i) -> __m128i {
        let mut b = _mm_xor_si128(block, self.enc[0]);
        for &rk in &self.enc[1..self.rounds] {
            b = _mm_aesenc_si128(b, rk);
        }
        _mm_aesenclast_si128(b, self.enc[self.rounds])
    }

    /// The rounds after the first key's XOR, on a block that has had it:
    /// for the CBC chains, which fold that XOR into the plaintext off the
    /// chain. Safe to call from code with the `aes` feature enabled.
    #[target_feature(enable = "aes")]
    #[inline]
    fn encrypt_whitened(&self, mut b: __m128i) -> __m128i {
        for &rk in &self.enc[1..self.rounds] {
            b = _mm_aesenc_si128(b, rk);
        }
        _mm_aesenclast_si128(b, self.enc[self.rounds])
    }

    /// Decrypt one block in registers.
    ///
    /// # Safety
    ///
    /// Requires the `aes` target feature.
    #[target_feature(enable = "aes")]
    #[inline]
    unsafe fn decrypt(&self, block: __m128i) -> __m128i {
        let mut b = _mm_xor_si128(block, self.dec[0]);
        for &rk in &self.dec[1..self.rounds] {
            b = _mm_aesdec_si128(b, rk);
        }
        _mm_aesdeclast_si128(b, self.dec[self.rounds])
    }
}

/// Encrypt one block in place.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn encrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: `block` is exactly BLOCK_LEN bytes, checked above; the loads and
    // stores are unaligned and so have no alignment requirement.
    unsafe {
        let b = _mm_loadu_si128(block.as_ptr() as *const __m128i);
        let out = keys.encrypt(b);
        _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, out);
    }
    Ok(())
}

/// Decrypt one block in place.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn decrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: as above.
    unsafe {
        let b = _mm_loadu_si128(block.as_ptr() as *const __m128i);
        let out = keys.decrypt(b);
        _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, out);
    }
    Ok(())
}

/// Encrypt a whole number of blocks in place, eight at a time.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn encrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );

    let mut chunks = data.chunks_exact_mut(BLOCK_LEN * PARALLEL_BLOCKS);
    for chunk in &mut chunks {
        let p = chunk.as_mut_ptr();
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];

        // SAFETY: the chunk is exactly PARALLEL_BLOCKS * BLOCK_LEN bytes, so
        // every offset below is in bounds, and the loads are unaligned.
        unsafe {
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i);
            }
        }

        // Interleave the rounds across all eight blocks so the pipeline stays
        // full rather than waiting on each AESENC.
        for slot in b.iter_mut() {
            *slot = _mm_xor_si128(*slot, keys.enc[0]);
        }
        for &rk in &keys.enc[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = _mm_aesenc_si128(*slot, rk);
            }
        }
        let last = keys.enc[keys.rounds];
        for slot in b.iter_mut() {
            *slot = _mm_aesenclast_si128(*slot, last);
        }

        // SAFETY: same bounds as the loads above.
        unsafe {
            for (i, slot) in b.iter().enumerate() {
                _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, *slot);
            }
        }
    }

    // Whatever is left over is fewer than PARALLEL_BLOCKS blocks.
    for block in chunks.into_remainder().chunks_exact_mut(BLOCK_LEN) {
        // SAFETY: the caller established the `aes` feature for this call.
        unsafe { encrypt_block(keys, block)? };
    }
    Ok(())
}

/// Decrypt a whole number of blocks in place, eight at a time.
///
/// The decryption counterpart of [`encrypt_blocks`], for the modes whose
/// decryption has no chain through the cipher: CBC (each block's plaintext
/// needs only the ciphertext before it), XTS and OCB. One block per call
/// waits out every `AESDEC`'s latency; eight interleaved keep the unit busy.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn decrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );

    let mut chunks = data.chunks_exact_mut(BLOCK_LEN * PARALLEL_BLOCKS);
    for chunk in &mut chunks {
        let p = chunk.as_mut_ptr();
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];

        // SAFETY: the chunk is exactly PARALLEL_BLOCKS * BLOCK_LEN bytes, so
        // every offset below is in bounds, and the loads are unaligned.
        unsafe {
            for (i, slot) in b.iter_mut().enumerate() {
                *slot = _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i);
            }
        }

        for slot in b.iter_mut() {
            *slot = _mm_xor_si128(*slot, keys.dec[0]);
        }
        for &rk in &keys.dec[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = _mm_aesdec_si128(*slot, rk);
            }
        }
        let last = keys.dec[keys.rounds];
        for slot in b.iter_mut() {
            *slot = _mm_aesdeclast_si128(*slot, last);
        }

        // SAFETY: same bounds as the loads above.
        unsafe {
            for (i, slot) in b.iter().enumerate() {
                _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, *slot);
            }
        }
    }

    for block in chunks.into_remainder().chunks_exact_mut(BLOCK_LEN) {
        // SAFETY: the caller established the `aes` feature for this call.
        unsafe { decrypt_block(keys, block)? };
    }
    Ok(())
}

/// CBC-encrypt whole blocks in place from the chaining value `chain`, which
/// is left holding the last ciphertext block.
///
/// CBC encryption is one chain through the cipher: block `i` cannot start
/// until block `i - 1` is out, so there is nothing to interleave. What this
/// removes is the rest: through [`encrypt_block`] each block went out to
/// memory and back between rounds of the chain, with a length check and a
/// backend dispatch per block. Here the chaining value stays in a register,
/// and the plaintext's whitening XOR is taken off the chain.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn cbc_encrypt(keys: &Keys, chain: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc input must be block-aligned"
    );
    // SAFETY: `chain` is exactly 16 bytes and the load is unaligned.
    let mut c = unsafe { _mm_loadu_si128(chain.as_ptr() as *const __m128i) };
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        let p = block.as_mut_ptr();
        // SAFETY: `block` is exactly 16 bytes; the load is unaligned.
        let b = unsafe { _mm_loadu_si128(p as *const __m128i) };
        c = keys.encrypt_whitened(_mm_xor_si128(_mm_xor_si128(b, keys.enc[0]), c));
        // SAFETY: as for the load.
        unsafe { _mm_storeu_si128(p as *mut __m128i, c) };
    }
    // SAFETY: as for the first load.
    unsafe { _mm_storeu_si128(chain.as_mut_ptr() as *mut __m128i, c) };
    Ok(())
}

/// Absorb whole blocks into the CBC-MAC chaining value `chain`: for each
/// block, `chain = E(chain ^ block)`. CMAC, CCM's MAC and S2V are this.
///
/// Serial for the reason [`cbc_encrypt`] is, and kept in a register for the
/// same reason.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn cbc_mac(keys: &Keys, chain: &mut [u8; BLOCK_LEN], data: &[u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc-mac input must be block-aligned"
    );
    // SAFETY: `chain` is exactly 16 bytes and the load is unaligned.
    let mut c = unsafe { _mm_loadu_si128(chain.as_ptr() as *const __m128i) };
    for block in data.chunks_exact(BLOCK_LEN) {
        // SAFETY: `block` is exactly 16 bytes; the load is unaligned.
        let b = unsafe { _mm_loadu_si128(block.as_ptr() as *const __m128i) };
        c = keys.encrypt_whitened(_mm_xor_si128(_mm_xor_si128(b, keys.enc[0]), c));
    }
    // SAFETY: as for the load.
    unsafe { _mm_storeu_si128(chain.as_mut_ptr() as *mut __m128i, c) };
    Ok(())
}

/// XOR `data` with the counter-mode keystream from `counter`, eight blocks
/// at a time, where `next` advances a counter block by one: the whole block
/// big-endian for SP 800-38A's CTR, the first four bytes little-endian for
/// AES-GCM-SIV. On return `counter` is the block after the last one used.
///
/// The shape of [`ctr32_xor`], which stays GCM's own, with the increment a
/// parameter. The counter is public (an IV or a tag), so building its
/// blocks with ordinary arithmetic is not a timing concern.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn ctr_xor_with(
    keys: &Keys,
    counter: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
    next: impl Fn(&mut [u8; BLOCK_LEN]),
) {
    for chunk in data.chunks_mut(BLOCK_LEN * PARALLEL_BLOCKS) {
        let n = chunk.len().div_ceil(BLOCK_LEN);
        // All eight counter blocks, whatever `n` is, so the loop has a fixed
        // bound and unrolls; the counter itself advances only `n` blocks.
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        let mut c = *counter;
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            // Into the register from the counter's two 64-bit halves, not
            // stored and loaded back: a 16-byte load of a block just written
            // as two 8-byte stores misses store forwarding, and that stall,
            // once a block, held this to a quarter of the cipher's speed.
            let v = u128::from_le_bytes(c);
            b[i] = _mm_xor_si128(_mm_set_epi64x((v >> 64) as i64, v as i64), keys.enc[0]);
            next(&mut c);
        }
        if n == PARALLEL_BLOCKS {
            *counter = c;
        } else {
            for _ in 0..n {
                next(counter);
            }
        }
        for &rk in &keys.enc[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = _mm_aesenc_si128(*slot, rk);
            }
        }
        let last = keys.enc[keys.rounds];
        for slot in b.iter_mut() {
            *slot = _mm_aesenclast_si128(*slot, last);
        }

        let p = chunk.as_mut_ptr();
        if chunk.len() == BLOCK_LEN * PARALLEL_BLOCKS {
            for (i, ks) in b.iter().enumerate() {
                // SAFETY: the chunk is exactly PARALLEL_BLOCKS blocks, so every
                // offset is in bounds; loads and stores are unaligned.
                unsafe {
                    let d = _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i);
                    _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, _mm_xor_si128(d, *ks));
                }
            }
        } else {
            let mut stream = [0u8; BLOCK_LEN * PARALLEL_BLOCKS];
            for (i, ks) in b.iter().enumerate() {
                // SAFETY: `stream` holds PARALLEL_BLOCKS blocks.
                unsafe {
                    _mm_storeu_si128(stream.as_mut_ptr().add(i * BLOCK_LEN) as *mut __m128i, *ks)
                };
            }
            for (d, k) in chunk.iter_mut().zip(stream.iter()) {
                *d ^= k;
            }
            stream.zeroize();
        }
    }
}

/// CBC-decrypt whole blocks in place from the chaining value `chain`, which
/// is left holding the last ciphertext block, eight blocks at a time.
///
/// Each plaintext block needs only its own ciphertext and the one before, so
/// the eight decryptions are independent. The ciphertext stays in registers
/// for the XORs after the rounds, so nothing is copied aside.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn cbc_decrypt(keys: &Keys, chain: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc input must be block-aligned"
    );
    // SAFETY: `chain` is exactly 16 bytes and the load is unaligned.
    let mut prev = unsafe { _mm_loadu_si128(chain.as_ptr() as *const __m128i) };
    let mut chunks = data.chunks_exact_mut(BLOCK_LEN * PARALLEL_BLOCKS);
    for chunk in &mut chunks {
        let p = chunk.as_mut_ptr();
        let mut c = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            // SAFETY: the chunk is exactly PARALLEL_BLOCKS blocks, so every
            // offset is in bounds; the load is unaligned.
            c[i] = unsafe { _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i) };
            b[i] = _mm_xor_si128(c[i], keys.dec[0]);
        }
        for &k in &keys.dec[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = _mm_aesdec_si128(*slot, k);
            }
        }
        let k = keys.dec[keys.rounds];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            let before = if i == 0 { prev } else { c[i - 1] };
            let out = _mm_xor_si128(_mm_aesdeclast_si128(b[i], k), before);
            // SAFETY: as for the loads.
            unsafe { _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, out) };
        }
        prev = c[PARALLEL_BLOCKS - 1];
    }
    for block in chunks.into_remainder().chunks_exact_mut(BLOCK_LEN) {
        let p = block.as_mut_ptr();
        // SAFETY: `block` is exactly 16 bytes; loads and stores are unaligned.
        let c = unsafe { _mm_loadu_si128(p as *const __m128i) };
        // SAFETY: the caller established the `aes` feature for this call.
        let out = _mm_xor_si128(unsafe { keys.decrypt(c) }, prev);
        // SAFETY: as for the load.
        unsafe { _mm_storeu_si128(p as *mut __m128i, out) };
        prev = c;
    }
    // SAFETY: as for the first load.
    unsafe { _mm_storeu_si128(chain.as_mut_ptr() as *mut __m128i, prev) };
    Ok(())
}

/// OCB's whole blocks in place, eight at a time (RFC 7253 section 4.2 and
/// 4.3): from `offset` and the number of the last block done, `block_no`,
/// both left as the last block's; the plaintext is added into `checksum`.
/// `l` is the table of `L_i`, indexed by the trailing zeros of the block
/// number, which is public. Encrypts, or decrypts with `DECRYPT`.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(not(ic_approved_only))]
#[target_feature(enable = "aes")]
pub unsafe fn ocb_blocks<const DECRYPT: bool>(
    keys: &Keys,
    offset: &mut [u8; BLOCK_LEN],
    checksum: &mut [u8; BLOCK_LEN],
    block_no: &mut u64,
    l: &[[u8; BLOCK_LEN]; 64],
    data: &mut [u8],
) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "ocb batch must be block-aligned"
    );
    let rk = if DECRYPT { &keys.dec } else { &keys.enc };
    let round = |b: __m128i, k: __m128i| {
        if DECRYPT {
            _mm_aesdec_si128(b, k)
        } else {
            _mm_aesenc_si128(b, k)
        }
    };
    let last_round = |b: __m128i, k: __m128i| {
        if DECRYPT {
            _mm_aesdeclast_si128(b, k)
        } else {
            _mm_aesenclast_si128(b, k)
        }
    };
    let l_of = |n: u64| {
        // SAFETY: `trailing_zeros` of a nonzero u64 is at most 63, inside
        // the 64-entry table; the load is unaligned.
        unsafe { _mm_loadu_si128(l[n.trailing_zeros() as usize].as_ptr() as *const __m128i) }
    };
    // SAFETY: both are exactly 16 bytes and the loads are unaligned.
    let (mut off, mut sum) = unsafe {
        (
            _mm_loadu_si128(offset.as_ptr() as *const __m128i),
            _mm_loadu_si128(checksum.as_ptr() as *const __m128i),
        )
    };
    let mut n = *block_no;

    let mut chunks = data.chunks_exact_mut(BLOCK_LEN * PARALLEL_BLOCKS);
    for chunk in &mut chunks {
        let p = chunk.as_mut_ptr();
        let mut offs = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            n += 1;
            off = _mm_xor_si128(off, l_of(n));
            offs[i] = off;
            // SAFETY: the chunk is exactly PARALLEL_BLOCKS blocks, so every
            // offset is in bounds; the load is unaligned.
            let d = unsafe { _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i) };
            if !DECRYPT {
                sum = _mm_xor_si128(sum, d);
            }
            b[i] = _mm_xor_si128(_mm_xor_si128(d, off), rk[0]);
        }
        for &k in &rk[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = round(*slot, k);
            }
        }
        let k = rk[keys.rounds];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            let out = _mm_xor_si128(last_round(b[i], k), offs[i]);
            if DECRYPT {
                sum = _mm_xor_si128(sum, out);
            }
            // SAFETY: as for the loads.
            unsafe { _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, out) };
        }
    }
    for block in chunks.into_remainder().chunks_exact_mut(BLOCK_LEN) {
        let p = block.as_mut_ptr();
        n += 1;
        off = _mm_xor_si128(off, l_of(n));
        // SAFETY: `block` is exactly 16 bytes; loads and stores are unaligned.
        let d = unsafe { _mm_loadu_si128(p as *const __m128i) };
        if !DECRYPT {
            sum = _mm_xor_si128(sum, d);
        }
        let mut x = _mm_xor_si128(_mm_xor_si128(d, off), rk[0]);
        for &k in &rk[1..keys.rounds] {
            x = round(x, k);
        }
        let out = _mm_xor_si128(last_round(x, rk[keys.rounds]), off);
        if DECRYPT {
            sum = _mm_xor_si128(sum, out);
        }
        // SAFETY: as for the load.
        unsafe { _mm_storeu_si128(p as *mut __m128i, out) };
    }
    // SAFETY: as for the first loads.
    unsafe {
        _mm_storeu_si128(offset.as_mut_ptr() as *mut __m128i, off);
        _mm_storeu_si128(checksum.as_mut_ptr() as *mut __m128i, sum);
    }
    *block_no = n;
    Ok(())
}

/// Multiply an XTS tweak by alpha in a register: the block is one
/// little-endian 128-bit integer, shifted left one bit, with the bit that
/// leaves the top folded back as `0x87` and the bit that crosses from the low
/// 64-bit half to the high one carried. Each comes from a sign mask, so there
/// is no branch.
#[target_feature(enable = "sse2")]
#[inline]
fn xts_double(t: __m128i) -> __m128i {
    // Dword 0 takes the sign of dword 3 (bit 127), dword 2 that of dword 1
    // (bit 63).
    let signs = _mm_shuffle_epi32(_mm_srai_epi32(t, 31), 0x13);
    let fold = _mm_and_si128(signs, _mm_set_epi32(0, 1, 0, 0x87));
    _mm_xor_si128(_mm_add_epi64(t, t), fold)
}

/// XTS over whole blocks in place, eight at a time, from the enciphered
/// tweak `tweak`, which is left as the tweak of the block after the last.
/// Encrypts, or decrypts with `DECRYPT`.
///
/// The tweaks are made in registers (`xts_double`) rather than in memory:
/// written as integers and loaded back as vectors, each missed store
/// forwarding, and the mode ran at a fifth of the cipher's speed.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn xts_blocks<const DECRYPT: bool>(
    keys: &Keys,
    tweak: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "xts batch must be block-aligned"
    );
    let rk = if DECRYPT { &keys.dec } else { &keys.enc };
    let round = |b: __m128i, k: __m128i| {
        if DECRYPT {
            _mm_aesdec_si128(b, k)
        } else {
            _mm_aesenc_si128(b, k)
        }
    };
    let last_round = |b: __m128i, k: __m128i| {
        if DECRYPT {
            _mm_aesdeclast_si128(b, k)
        } else {
            _mm_aesenclast_si128(b, k)
        }
    };
    // SAFETY: `tweak` is exactly 16 bytes and the load is unaligned.
    let mut t = unsafe { _mm_loadu_si128(tweak.as_ptr() as *const __m128i) };

    let mut chunks = data.chunks_exact_mut(BLOCK_LEN * PARALLEL_BLOCKS);
    for chunk in &mut chunks {
        let p = chunk.as_mut_ptr();
        // Plain index loops over fixed bounds: written with iterator
        // adaptors, the compiler kept these two loops rolled and walked the
        // arrays through the stack.
        let mut tw = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            tw[i] = t;
            t = xts_double(t);
            // SAFETY: the chunk is exactly PARALLEL_BLOCKS blocks, so every
            // offset is in bounds; the load is unaligned.
            let d = unsafe { _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i) };
            b[i] = _mm_xor_si128(_mm_xor_si128(d, tw[i]), rk[0]);
        }
        for &k in &rk[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = round(*slot, k);
            }
        }
        let k = rk[keys.rounds];
        #[allow(clippy::needless_range_loop)]
        for i in 0..PARALLEL_BLOCKS {
            let out = _mm_xor_si128(last_round(b[i], k), tw[i]);
            // SAFETY: as for the loads.
            unsafe { _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, out) };
        }
    }
    for block in chunks.into_remainder().chunks_exact_mut(BLOCK_LEN) {
        let p = block.as_mut_ptr();
        // SAFETY: `block` is exactly 16 bytes; loads and stores are unaligned.
        let d = unsafe { _mm_loadu_si128(p as *const __m128i) };
        let mut x = _mm_xor_si128(_mm_xor_si128(d, t), rk[0]);
        for &k in &rk[1..keys.rounds] {
            x = round(x, k);
        }
        let out = _mm_xor_si128(last_round(x, rk[keys.rounds]), t);
        // SAFETY: as for the load.
        unsafe { _mm_storeu_si128(p as *mut __m128i, out) };
        t = xts_double(t);
    }
    // SAFETY: as for the first load.
    unsafe { _mm_storeu_si128(tweak.as_mut_ptr() as *mut __m128i, t) };
    Ok(())
}

/// XOR `data` with the CTR keystream starting at `counter`, advancing the
/// counter's last 32 bits big-endian and wrapping within them -- GCM's
/// `inc32` -- eight blocks at a time.
///
/// GCM used to reach AES through `encrypt_blocks` eight blocks per call, with
/// the counters built and the keystream XORed byte by byte around each call:
/// 8.5 GiB/s where one call over the whole buffer runs at 15. Here the
/// counters are written straight into the blocks, the keystream never leaves
/// registers on the whole-block path, and there is one call per message.
///
/// The counter blocks are assembled with plain stores rather than a byte
/// shuffle, so this needs nothing beyond the `aes` feature the caller already
/// checked; building eight 16-byte blocks is noise beside eighty `AESENC`s.
///
/// On return `counter` is the block after the last one used.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[target_feature(enable = "aes")]
pub unsafe fn ctr32_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let mut n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let mut blocks = [[0u8; BLOCK_LEN]; PARALLEL_BLOCKS];
    for block in blocks.iter_mut() {
        block[..12].copy_from_slice(&counter[..12]);
    }

    for chunk in data.chunks_mut(BLOCK_LEN * PARALLEL_BLOCKS) {
        for (i, block) in blocks.iter_mut().enumerate() {
            block[12..].copy_from_slice(&n.wrapping_add(i as u32).to_be_bytes());
        }
        let mut b = [_mm_setzero_si128(); PARALLEL_BLOCKS];
        for (slot, block) in b.iter_mut().zip(blocks.iter()) {
            // SAFETY: `block` is exactly 16 bytes and the load is unaligned.
            *slot = _mm_xor_si128(
                unsafe { _mm_loadu_si128(block.as_ptr() as *const __m128i) },
                keys.enc[0],
            );
        }
        for &rk in &keys.enc[1..keys.rounds] {
            for slot in b.iter_mut() {
                *slot = _mm_aesenc_si128(*slot, rk);
            }
        }
        let last = keys.enc[keys.rounds];
        for slot in b.iter_mut() {
            *slot = _mm_aesenclast_si128(*slot, last);
        }

        let p = chunk.as_mut_ptr();
        if chunk.len() == BLOCK_LEN * PARALLEL_BLOCKS {
            for (i, ks) in b.iter().enumerate() {
                // SAFETY: the chunk is exactly PARALLEL_BLOCKS blocks, so every
                // offset is in bounds; loads and stores are unaligned.
                unsafe {
                    let d = _mm_loadu_si128(p.add(i * BLOCK_LEN) as *const __m128i);
                    _mm_storeu_si128(p.add(i * BLOCK_LEN) as *mut __m128i, _mm_xor_si128(d, *ks));
                }
            }
        } else {
            // The final, shorter chunk: through a buffer, and only as far as
            // the data goes. The keystream past the end is discarded.
            let mut stream = [0u8; BLOCK_LEN * PARALLEL_BLOCKS];
            for (i, ks) in b.iter().enumerate() {
                // SAFETY: `stream` holds PARALLEL_BLOCKS blocks.
                unsafe {
                    _mm_storeu_si128(stream.as_mut_ptr().add(i * BLOCK_LEN) as *mut __m128i, *ks)
                };
            }
            for (d, k) in chunk.iter_mut().zip(stream.iter()) {
                *d ^= k;
            }
            stream.zeroize();
        }
        n = n.wrapping_add(chunk.len().div_ceil(BLOCK_LEN) as u32);
    }
    counter[12..].copy_from_slice(&n.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::portable;

    fn available() -> bool {
        std::arch::is_x86_feature_detected!("aes")
    }

    fn round_key_bytes(keys: &Keys) -> Vec<u8> {
        let mut out = vec![0u8; 2 * 15 * BLOCK_LEN];
        for (k, chunk) in keys
            .enc
            .iter()
            .chain(keys.dec.iter())
            .zip(out.chunks_exact_mut(BLOCK_LEN))
        {
            // SAFETY: `chunk` is exactly BLOCK_LEN bytes, and the unaligned
            // store has no alignment requirement.
            unsafe { _mm_storeu_si128(chunk.as_mut_ptr() as *mut __m128i, *k) };
        }
        out
    }

    /// Dropping the keys wipes them. They were `Copy` with no `Drop`, so the
    /// AES-NI round keys outlived every cipher, while the portable schedule
    /// beside them was wiped.
    #[test]
    fn dropping_the_keys_wipes_them() {
        if !available() {
            return;
        }
        let sched = portable::Schedule::expand(&[0x42u8; 32]).unwrap();
        // SAFETY: guarded by the runtime feature check above.
        let mut keys = core::mem::ManuallyDrop::new(unsafe { Keys::load(&sched) });
        assert!(round_key_bytes(&keys).iter().any(|b| *b != 0));
        // SAFETY: `keys` is dropped exactly once, here, and only its plain
        // vector fields are read afterwards, which drop leaves in place.
        unsafe { core::mem::ManuallyDrop::drop(&mut keys) };
        assert!(round_key_bytes(&keys).iter().all(|b| *b == 0));
    }

    /// The whole point of this backend is that it agrees with the portable one
    /// exactly. This is the differential test that makes the acceleration safe
    /// to trust: the portable path is validated against FIPS 197 vectors, and
    /// this asserts bit-for-bit equality with it.
    #[test]
    fn matches_the_portable_backend_on_every_key_length() {
        if !available() {
            return;
        }
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 1) as u8).collect();
            let sched = portable::Schedule::expand(&key).unwrap();
            // SAFETY: guarded by the runtime feature check above.
            let keys = unsafe { Keys::load(&sched) };

            for seed in 0..64u8 {
                let original: [u8; 16] =
                    core::array::from_fn(|i| seed ^ (i as u8).wrapping_mul(31));

                let mut a = original;
                let mut b = original;
                portable::encrypt_block(&sched, &mut a).unwrap();
                // SAFETY: `keys` came from `Keys::load` under the `available()` check at the
                // top of this test, so AES-NI is present.
                unsafe { encrypt_block(&keys, &mut b).unwrap() };
                assert_eq!(a, b, "encrypt mismatch, key_len {key_len}, seed {seed}");

                let mut a = original;
                let mut b = original;
                portable::decrypt_block(&sched, &mut a).unwrap();
                // SAFETY: as above; `keys` was loaded only after `available()` returned true.
                unsafe { decrypt_block(&keys, &mut b).unwrap() };
                assert_eq!(a, b, "decrypt mismatch, key_len {key_len}, seed {seed}");
            }
        }
    }

    /// The batch path must agree with the single-block path, including at the
    /// boundary where the eight-way loop hands off to the remainder.
    #[test]
    fn batch_matches_single_block_at_every_length() {
        if !available() {
            return;
        }
        let sched = portable::Schedule::expand(&[0x2bu8; 32]).unwrap();
        // SAFETY: guarded by the runtime feature check above.
        let keys = unsafe { Keys::load(&sched) };

        for blocks in 0..=(PARALLEL_BLOCKS * 2 + 3) {
            let data: Vec<u8> = (0..blocks * BLOCK_LEN).map(|i| (i * 13) as u8).collect();

            let mut batched = data.clone();
            // SAFETY: `keys` came from `Keys::load` under the `available()` check at the
            // top of this test, so AES-NI is present.
            unsafe { encrypt_blocks(&keys, &mut batched).unwrap() };

            let mut one_at_a_time = data.clone();
            for block in one_at_a_time.chunks_exact_mut(BLOCK_LEN) {
                // SAFETY: as above. `block` is one BLOCK_LEN chunk, and `encrypt_block` checks
                // the length itself.
                unsafe { encrypt_block(&keys, block).unwrap() };
            }

            assert_eq!(batched, one_at_a_time, "{blocks} blocks");
        }
    }

    #[test]
    fn batch_rejects_unaligned_input() {
        if !available() {
            return;
        }
        let sched = portable::Schedule::expand(&[0u8; 16]).unwrap();
        // SAFETY: guarded by the runtime feature check above.
        let keys = unsafe { Keys::load(&sched) };
        let mut data = [0u8; BLOCK_LEN + 1];
        assert!(unsafe { encrypt_blocks(&keys, &mut data) }.is_err());
    }

    /// Decryption inverts encryption within the accelerated backend itself.
    #[test]
    fn decryption_inverts_encryption() {
        if !available() {
            return;
        }
        let sched = portable::Schedule::expand(&[0x42u8; 24]).unwrap();
        // SAFETY: guarded by the runtime feature check above.
        let keys = unsafe { Keys::load(&sched) };
        let original: [u8; 16] = core::array::from_fn(|i| i as u8);
        let mut block = original;
        // SAFETY: `keys` came from `Keys::load` under the `available()` check at the
        // top of this test, so AES-NI is present.
        unsafe {
            encrypt_block(&keys, &mut block).unwrap();
            assert_ne!(block, original);
            decrypt_block(&keys, &mut block).unwrap();
        }
        assert_eq!(block, original);
    }
}
