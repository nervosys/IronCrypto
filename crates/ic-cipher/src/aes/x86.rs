//! The x86-64 AES-NI backend.
//!
//! # What is and is not reimplemented here
//!
//! The round function, and the key expansion. Expansion was once left to
//! [`portable::Schedule`][super::portable::Schedule], with only its `SubWord`
//! from `AESENCLAST`, so that there was one recurrence to get right. But a
//! key set up per message (AES-GCM under TLS or HPKE) pays for the expansion
//! every time, and the portable recurrence and the copy out of it were most
//! of that: `Keys::expand_into` now runs FIPS 197's `KeyExpansion` with
//! `AESKEYGENASSIST` (`x86_keyexp.rs`), straight into the keys. It is held to
//! the portable schedule over many keys of every length, and to FIPS 197
//! Appendix A word for word. [`Keys::load`] still loads a portable schedule,
//! for the probes.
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
//!
//! # x86-64 and 32-bit x86
//!
//! On x86-64 every kernel below is inline assembly (`x86_asm.rs`) that reads
//! the round keys from [`Keys`] itself: written with intrinsics, the compiler
//! kept copies of round keys, tweaks, offsets and plaintext in the stack
//! frame and left them there. The 32-bit build, with eight vector registers,
//! keeps the intrinsics.

use super::portable::{Schedule, BLOCK_LEN};
use ic_core::{ensure, Result, Zeroize};

#[cfg(target_arch = "x86")]
use core::arch::x86::*;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

#[cfg(target_arch = "x86_64")]
#[path = "x86_asm.rs"]
mod kernels;

#[path = "x86_keyexp.rs"]
mod keyexp;

/// `kernels::$k::<R, ...>(...)` for the key's round count `R`: the kernels
/// assemble their rounds for a constant count. A schedule's count is 10, 12
/// or 14.
#[cfg(target_arch = "x86_64")]
macro_rules! by_rounds {
    ($rounds:expr, $k:ident::<_ $(, $g:tt)*>($($a:expr),* $(,)?)) => {
        match $rounds {
            10 => kernels::$k::<10 $(, $g)*>($($a),*),
            12 => kernels::$k::<12 $(, $g)*>($($a),*),
            _ => kernels::$k::<14 $(, $g)*>($($a),*),
        }
    };
}

/// The groups of eight blocks in `len` bytes, a multiple of the block, and
/// the single blocks after them.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn groups_and_singles(len: usize) -> (usize, usize) {
    let group = BLOCK_LEN * PARALLEL_BLOCKS;
    (len / group, len % group / BLOCK_LEN)
}

/// Bytes `at..at + 8` of a block as a little-endian integer.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn le64(b: &[u8; BLOCK_LEN], at: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(w)
}

/// A counter-mode kernel over `data`: `run(p, groups, first)` on the whole
/// groups of eight blocks, `first` the index of the group's first block
/// from the start of `data`, then on a short last chunk through a zeroed
/// buffer, which is wiped. Returns the number of counter blocks used.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn ctr_run(data: &mut [u8], mut run: impl FnMut(*mut u8, usize, u64)) -> u64 {
    let group = BLOCK_LEN * PARALLEL_BLOCKS;
    let groups = data.len() / group;
    let (whole, tail) = data.split_at_mut(groups * group);
    if groups > 0 {
        run(whole.as_mut_ptr(), groups, 0);
    }
    if !tail.is_empty() {
        let mut buf = [0u8; BLOCK_LEN * PARALLEL_BLOCKS];
        buf[..tail.len()].copy_from_slice(tail);
        run(buf.as_mut_ptr(), 1, (groups * PARALLEL_BLOCKS) as u64);
        tail.copy_from_slice(&buf[..tail.len()]);
        buf.zeroize();
    }
    (groups * PARALLEL_BLOCKS + tail.len().div_ceil(BLOCK_LEN)) as u64
}

/// How many blocks the batch path processes at once.
///
/// `AESENC` has a latency of around four cycles but is fully pipelined, so
/// interleaving eight independent blocks keeps the unit busy instead of
/// stalling on each result. This is where most of the speedup over the portable
/// backend comes from in CTR and GCM.
pub(crate) const PARALLEL_BLOCKS: usize = 8;

/// AES round keys held in SIMD registers.
///
/// Not `Copy`, and wiped on drop, as the portable schedule is: a copy made
/// implicitly would be a copy of the expanded key that nothing wipes.
#[derive(Clone)]
pub(crate) struct Keys {
    enc: [__m128i; 15],
    dec: [__m128i; 15],
    rounds: usize,
}

impl Drop for Keys {
    fn drop(&mut self) {
        // One volatile store a round key, written out: straight-line code,
        // which the constant-time audit of the probes that drop these reads as
        // such. A volatile store of each whole array was that while the keys
        // lived in registers; once the assembly kernels read them from memory
        // it became a zeroed copy on the stack and a call to `memcpy`, and an
        // iterator over the keys a loop.
        macro_rules! wipe {
            ($($i:literal)*) => {
                // SAFETY: each is a valid, aligned and exclusive reference to
                // an initialised __m128i, and all-zero bits are a valid value
                // of that type. The writes are volatile so that they are not
                // removed as dead stores.
                unsafe {
                    $(
                        core::ptr::write_volatile(&mut self.enc[$i], core::mem::zeroed());
                        core::ptr::write_volatile(&mut self.dec[$i], core::mem::zeroed());
                    )*
                }
            };
        }
        wipe!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Encryption-only AES round keys held in SIMD registers.
///
/// Used by modes that only invoke the forward cipher (AES-GCM), avoiding the
/// `AESIMC` instructions, storage, copying and drop-time wiping of the inverse
/// cipher's round keys.
pub(crate) struct EncKeys {
    enc: [__m128i; 15],
    rounds: usize,
}

impl Drop for EncKeys {
    fn drop(&mut self) {
        macro_rules! wipe {
            ($($i:literal)*) => {
                // SAFETY: each is a valid, aligned and exclusive reference to
                // an initialised `__m128i`, and all-zero bits are a valid value
                // of that type. Volatile stores are not removed as dead.
                unsafe {
                    $(
                        core::ptr::write_volatile(&mut self.enc[$i], core::mem::zeroed());
                    )*
                }
            };
        }
        wipe!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl EncKeys {
    /// Round keys holding no key, for in-place expansion via [`Self::expand_into`].
    #[inline]
    pub(crate) fn zeroed() -> EncKeys {
        EncKeys {
            // SAFETY: all-zero bits are a valid `__m128i`.
            enc: unsafe { core::mem::zeroed() },
            rounds: 0,
        }
    }

    /// FIPS 197's forward `KeyExpansion` of a 16, 24 or 32 byte `key` by
    /// AES-NI, into these keys where they lie, leaving slots past the last
    /// round key zero.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn expand_into(&mut self, key: &[u8]) -> Result<()> {
        let k = key.as_ptr();
        let enc = self.enc.as_mut_ptr().cast::<u8>();
        // SAFETY: AES-NI as the caller guarantees; `key` is the length each
        // arm names, and `enc` is fifteen aligned `__m128i`, more than any
        // key length's round keys.
        let rounds = unsafe {
            match key.len() {
                16 => {
                    keyexp::expand128_enc(k, enc);
                    10
                }
                24 => {
                    keyexp::expand192_enc(k, enc);
                    12
                }
                32 => {
                    keyexp::expand256_enc(k, enc);
                    14
                }
                _ => {
                    return Err(ic_core::err!(
                        InvalidLength,
                        "aes key must be 16, 24, or 32 bytes"
                    ))
                }
            }
        };
        for slot in &mut self.enc[rounds + 1..] {
            *slot = _mm_setzero_si128();
        }
        self.rounds = rounds;
        Ok(())
    }

    /// The encryption round keys and the round count, for `gcm_x86`.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    pub(crate) fn enc_round_keys(&self) -> (&[__m128i; 15], usize) {
        (&self.enc, self.rounds)
    }

    /// The encryption round keys, for the assembly kernels: `rounds + 1`
    /// blocks, 16-byte aligned.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn enc_ptr(&self) -> *const u8 {
        self.enc.as_ptr().cast()
    }

    /// Encrypt one block in registers (32-bit x86 path).
    ///
    /// # Safety
    ///
    /// Requires the `aes` target feature.
    #[cfg(target_arch = "x86")]
    #[target_feature(enable = "aes")]
    #[inline]
    unsafe fn encrypt(&self, block: __m128i) -> __m128i {
        let mut b = _mm_xor_si128(block, self.enc[0]);
        for &rk in &self.enc[1..self.rounds] {
            b = _mm_aesenc_si128(b, rk);
        }
        _mm_aesenclast_si128(b, self.enc[self.rounds])
    }
}

impl Keys {
    /// Round keys that hold no key, for storage that [`Keys::load_into`]
    /// then fills where it lies.
    pub(crate) fn zeroed() -> Keys {
        Keys {
            // SAFETY: all-zero bits are a valid `__m128i`.
            enc: unsafe { core::mem::zeroed() },
            // SAFETY: as above.
            dec: unsafe { core::mem::zeroed() },
            rounds: 0,
        }
    }

    /// FIPS 197's `KeyExpansion` of a 16, 24 or 32 byte `key` by AES-NI,
    /// into these keys where they lie, replacing whatever they held: the
    /// encryption round keys and the equivalent inverse cipher's, as
    /// [`Keys::load`] of the portable schedule would leave them, slots past
    /// the last round key zero. Nothing is built in a local and moved
    /// (docs/CONSTANT_TIME.md, "Keyed in place"). A key of another length
    /// is refused, and the keys left as they were.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn expand_into(&mut self, key: &[u8]) -> Result<()> {
        let k = key.as_ptr();
        let enc = self.enc.as_mut_ptr().cast::<u8>();
        let dec = self.dec.as_mut_ptr().cast::<u8>();
        // SAFETY: AES-NI as the caller guarantees; `key` is the length each
        // arm names, and `enc` and `dec` are fifteen aligned `__m128i`, more
        // than any key length's round keys.
        let rounds = unsafe {
            match key.len() {
                16 => {
                    keyexp::expand128(k, enc, dec);
                    10
                }
                24 => {
                    keyexp::expand192(k, enc, dec);
                    12
                }
                32 => {
                    keyexp::expand256(k, enc, dec);
                    14
                }
                _ => {
                    return Err(ic_core::err!(
                        InvalidLength,
                        "aes key must be 16, 24, or 32 bytes"
                    ))
                }
            }
        };
        // Past the last round key, nothing: a key of another length may have
        // left its own there. The length is public.
        for r in rounds + 1..15 {
            self.enc[r] = _mm_setzero_si128();
            self.dec[r] = _mm_setzero_si128();
        }
        self.rounds = rounds;
        Ok(())
    }

    /// Load an expanded schedule into SIMD registers.
    ///
    /// # Safety
    ///
    /// The caller must ensure the `aes` and `sse2` target features are
    /// available on this CPU.
    // Reached by `ct_probes` on x86-64 and by tests; production code expands
    // keys directly with `expand_into`.
    #[allow(dead_code)]
    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn load(sched: &Schedule) -> Keys {
        let mut keys = Keys::zeroed();
        // SAFETY: this function's own contract is `load_into`'s.
        unsafe { keys.load_into(sched) };
        keys
    }

    /// [`Keys::load`] into these keys, where they lie, replacing whatever
    /// they held. Built in locals and moved into a new value, the round keys
    /// were left in a dead frame (docs/CONSTANT_TIME.md, "Keyed in place").
    ///
    /// # Safety
    ///
    /// As for [`Keys::load`].
    #[allow(dead_code)]
    #[target_feature(enable = "aes")]
    pub(crate) unsafe fn load_into(&mut self, sched: &Schedule) {
        let rounds = sched.rounds;
        for (r, slot) in self.enc.iter_mut().enumerate() {
            *slot = if r <= rounds {
                let rk = sched.round_key(r);
                // SAFETY: `round_key` always returns exactly BLOCK_LEN bytes,
                // and the unaligned load has no alignment requirement.
                unsafe { _mm_loadu_si128(rk.as_ptr() as *const __m128i) }
            } else {
                _mm_setzero_si128()
            };
        }

        // Equivalent inverse cipher: reverse the round keys and apply AESIMC to
        // everything except the first and last.
        self.dec = [_mm_setzero_si128(); 15];
        self.dec[0] = self.enc[rounds];
        for i in 1..rounds {
            self.dec[i] = _mm_aesimc_si128(self.enc[rounds - i]);
        }
        self.dec[rounds] = self.enc[0];
        self.rounds = rounds;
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

    /// The encryption round keys, for the assembly kernels: `rounds + 1`
    /// blocks, 16-byte aligned.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn enc_ptr(&self) -> *const u8 {
        self.enc.as_ptr().cast()
    }

    /// The equivalent inverse cipher's round keys, likewise.
    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn dec_ptr(&self) -> *const u8 {
        self.dec.as_ptr().cast()
    }

    /// Encrypt one block in registers.
    ///
    /// # Safety
    ///
    /// Requires the `aes` target feature.
    #[cfg(target_arch = "x86")]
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
    #[cfg(target_arch = "x86")]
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
    #[cfg(target_arch = "x86")]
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn decrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn decrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_encrypt(
    keys: &Keys,
    chain: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_mac(keys: &Keys, chain: &mut [u8; BLOCK_LEN], data: &[u8]) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr_xor_with(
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

/// SP 800-38A CTR on 32-bit x86: [`ctr_xor_with`], the whole block
/// big-endian.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr_be_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    // SAFETY: as the caller guarantees.
    unsafe {
        ctr_xor_with(keys, counter, data, |c| {
            *c = u128::from_be_bytes(*c).wrapping_add(1).to_be_bytes();
        })
    }
}

/// AES-GCM-SIV's CTR on 32-bit x86: [`ctr_xor_with`], the first 32 bits
/// little-endian, wrapping.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr_le32_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    // SAFETY: as the caller guarantees.
    unsafe {
        ctr_xor_with(keys, counter, data, |c| {
            let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        })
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_decrypt(
    keys: &Keys,
    chain: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ocb_blocks<const DECRYPT: bool>(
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
#[cfg(target_arch = "x86")]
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn xts_blocks<const DECRYPT: bool>(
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
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr32_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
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

/// Encrypt one block in place using an encryption-only schedule (32-bit x86).
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_block_enc(keys: &EncKeys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: `block` is exactly BLOCK_LEN bytes, checked above; unaligned loads/stores.
    unsafe {
        let b = _mm_loadu_si128(block.as_ptr() as *const __m128i);
        let out = keys.encrypt(b);
        _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, out);
    }
    Ok(())
}

/// Encrypt a whole number of blocks in place using an encryption-only schedule (32-bit x86).
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_blocks_enc(keys: &EncKeys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );
    for block in data.chunks_exact_mut(BLOCK_LEN) {
        // SAFETY: the caller guarantees AES-NI.
        unsafe { encrypt_block_enc(keys, block)? };
    }
    Ok(())
}

/// GCM `inc32` CTR using an encryption-only schedule (32-bit x86).
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr32_xor_enc(keys: &EncKeys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let mut n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    let mut block = *counter;
    for chunk in data.chunks_mut(BLOCK_LEN) {
        block[12..].copy_from_slice(&n.to_be_bytes());
        // SAFETY: `block` is 16 bytes and AES-NI is guaranteed by the caller.
        let ks = unsafe {
            let b = _mm_loadu_si128(block.as_ptr() as *const __m128i);
            let out = keys.encrypt(b);
            let mut buf = [0u8; BLOCK_LEN];
            _mm_storeu_si128(buf.as_mut_ptr() as *mut __m128i, out);
            buf
        };
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        n = n.wrapping_add(1);
    }
    block.zeroize();
    counter[12..].copy_from_slice(&n.to_be_bytes());
}

// ---------------------------------------------------------------------------
// x86-64: the same entry points on the assembly kernels (`x86_asm.rs`),
// which read the round keys from `Keys` and touch no stack.

/// Encrypt one block in place.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: AES-NI as the caller guarantees; `block` is one block, checked
    // above, and the keys are `Keys`' own.
    unsafe {
        by_rounds!(
            keys.rounds,
            block::<_, false>(block.as_mut_ptr(), keys.enc_ptr())
        )
    };
    Ok(())
}

/// Decrypt one block in place.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn decrypt_block(keys: &Keys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: as for `encrypt_block`, with the inverse cipher's keys.
    unsafe {
        by_rounds!(
            keys.rounds,
            block::<_, true>(block.as_mut_ptr(), keys.dec_ptr())
        )
    };
    Ok(())
}

/// Encrypt a whole number of blocks in place, eight at a time.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );
    let (groups, singles) = groups_and_singles(data.len());
    // SAFETY: AES-NI as the caller guarantees; `data` holds exactly the
    // groups and single blocks counted from its length.
    unsafe {
        by_rounds!(
            keys.rounds,
            blocks::<_, false>(data.as_mut_ptr(), groups, singles, keys.enc_ptr())
        )
    };
    Ok(())
}

/// Decrypt a whole number of blocks in place, eight at a time: for the
/// modes whose decryption has no chain through the cipher.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn decrypt_blocks(keys: &Keys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );
    let (groups, singles) = groups_and_singles(data.len());
    // SAFETY: as for `encrypt_blocks`.
    unsafe {
        by_rounds!(
            keys.rounds,
            blocks::<_, true>(data.as_mut_ptr(), groups, singles, keys.dec_ptr())
        )
    };
    Ok(())
}

/// CBC-encrypt whole blocks in place from the chaining value `chain`, which
/// is left holding the last ciphertext block. One chain through the cipher,
/// kept in a register.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_encrypt(
    keys: &Keys,
    chain: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc input must be block-aligned"
    );
    let n = data.len() / BLOCK_LEN;
    // SAFETY: AES-NI as the caller guarantees; `data` is `n` blocks and
    // `chain` one.
    unsafe {
        by_rounds!(
            keys.rounds,
            cbc_chain::<_, false>(data.as_mut_ptr(), n, chain.as_mut_ptr(), keys.enc_ptr())
        )
    };
    Ok(())
}

/// Absorb whole blocks into the CBC-MAC chaining value `chain`: for each
/// block, `chain = E(chain ^ block)`. CMAC, CCM's MAC and S2V are this.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_mac(keys: &Keys, chain: &mut [u8; BLOCK_LEN], data: &[u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc-mac input must be block-aligned"
    );
    let n = data.len() / BLOCK_LEN;
    // SAFETY: as for `cbc_encrypt`. With `MAC` the kernel only reads the
    // data, so the pointer's mutability is never used.
    unsafe {
        by_rounds!(
            keys.rounds,
            cbc_chain::<_, true>(
                data.as_ptr() as *mut u8,
                n,
                chain.as_mut_ptr(),
                keys.enc_ptr()
            )
        )
    };
    Ok(())
}

/// CBC-decrypt whole blocks in place from the chaining value `chain`, which
/// is left holding the last ciphertext block, eight blocks at a time.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn cbc_decrypt(
    keys: &Keys,
    chain: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "cbc input must be block-aligned"
    );
    let (groups, singles) = groups_and_singles(data.len());
    // SAFETY: AES-NI as the caller guarantees; `data` holds the groups and
    // single blocks counted from its length, and `chain` is one block.
    unsafe {
        by_rounds!(
            keys.rounds,
            cbc_decrypt::<_>(
                data.as_mut_ptr(),
                groups,
                singles,
                chain.as_mut_ptr(),
                keys.dec_ptr()
            )
        )
    };
    Ok(())
}

/// SP 800-38A CTR: XOR `data` with the keystream from `counter`, the whole
/// block a big-endian integer, eight blocks at a time. On return `counter`
/// is the block after the last one used.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr_be_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let used = ctr_run(data, |p, groups, first| {
        // Read the counter afresh inside the closure rather than keeping it
        // live across `ctr_run`'s tail `memset`/`memcpy`: on System V AMD64,
        // holding nonce/IV words across those calls spills them into dead
        // stack slots that nothing wipes.
        let v = u128::from_be_bytes(*core::hint::black_box(&*counter));
        let c = v.wrapping_add(first as u128);
        // SAFETY: AES-NI as the caller guarantees; `ctr_run` passes
        // `groups` (at least one) whole groups at `p`.
        unsafe {
            by_rounds!(
                keys.rounds,
                ctr_be::<_>(p, groups, (c >> 64) as u64, c as u64, keys.enc_ptr())
            )
        }
    });
    let v = u128::from_be_bytes(*counter);
    *counter = v.wrapping_add(used as u128).to_be_bytes();
}

/// AES-GCM-SIV's CTR: as [`ctr_be_xor`], with the counter the block's first
/// 32 bits, little-endian, wrapping on their own.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr_le32_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let used = ctr_run(data, |p, groups, first| {
        let block = core::hint::black_box(&*counter);
        let n = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let lb = le64(block, 0) & !0xffff_ffff;
        let hi = le64(block, 8);
        let c = n.wrapping_add(first as u32) as u64;
        // SAFETY: as in `ctr_be_xor`.
        unsafe {
            by_rounds!(
                keys.rounds,
                ctr_le32::<_>(p, groups, lb, hi, c, keys.enc_ptr())
            )
        }
    });
    let n = u32::from_le_bytes([counter[0], counter[1], counter[2], counter[3]]);
    counter[..4].copy_from_slice(&n.wrapping_add(used as u32).to_le_bytes());
}

/// XOR `data` with the CTR keystream starting at `counter`, advancing the
/// counter's last 32 bits big-endian and wrapping within them -- GCM's
/// `inc32` -- eight blocks at a time. On return `counter` is the block after
/// the last one used.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr32_xor(keys: &Keys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let used = ctr_run(data, |p, groups, first| {
        let block = core::hint::black_box(&*counter);
        let n = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
        let lo = le64(block, 0);
        let hb = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let c = n.wrapping_add(first as u32) as u64;
        // SAFETY: as in `ctr_be_xor`.
        unsafe {
            by_rounds!(
                keys.rounds,
                ctr32::<_>(p, groups, lo, hb, c, keys.enc_ptr())
            )
        }
    });
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..].copy_from_slice(&n.wrapping_add(used as u32).to_be_bytes());
}

/// Encrypt one block in place using an encryption-only schedule.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_block_enc(keys: &EncKeys, block: &mut [u8]) -> Result<()> {
    ensure!(block.len() == BLOCK_LEN, InvalidLength, "aes block");
    // SAFETY: AES-NI as the caller guarantees; `block` is one block, checked
    // above, and the keys are `EncKeys`' own.
    unsafe {
        by_rounds!(
            keys.rounds,
            block::<_, false>(block.as_mut_ptr(), keys.enc_ptr())
        )
    };
    Ok(())
}

/// Encrypt a whole number of blocks in place, eight at a time, using an
/// encryption-only schedule.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn encrypt_blocks_enc(keys: &EncKeys, data: &mut [u8]) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "aes batch must be block-aligned"
    );
    let (groups, singles) = groups_and_singles(data.len());
    // SAFETY: AES-NI as the caller guarantees; `data` holds exactly the
    // groups and single blocks counted from its length.
    unsafe {
        by_rounds!(
            keys.rounds,
            blocks::<_, false>(data.as_mut_ptr(), groups, singles, keys.enc_ptr())
        )
    };
    Ok(())
}

/// GCM `inc32` CTR using an encryption-only schedule.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ctr32_xor_enc(keys: &EncKeys, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) {
    let used = ctr_run(data, |p, groups, first| {
        // Read the nonce/counter afresh inside the closure so `lo` and `hb`
        // are not held live across `ctr_run`'s tail `memset`/`memcpy` and
        // spilled onto dead stack on System V AMD64.
        let block = core::hint::black_box(&*counter);
        let n = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
        let lo = le64(block, 0);
        let hb = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let c = n.wrapping_add(first as u32) as u64;
        // SAFETY: as in `ctr_be_xor`.
        unsafe {
            by_rounds!(
                keys.rounds,
                ctr32::<_>(p, groups, lo, hb, c, keys.enc_ptr())
            )
        }
    });
    let n = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..].copy_from_slice(&n.wrapping_add(used as u32).to_be_bytes());
}

/// XTS over whole blocks in place, eight at a time, from the enciphered
/// tweak `tweak`, which is left as the tweak of the block after the last.
/// Encrypts, or decrypts with `DECRYPT`.
///
/// # Safety
///
/// Requires the `aes` target feature.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn xts_blocks<const DECRYPT: bool>(
    keys: &Keys,
    tweak: &mut [u8; BLOCK_LEN],
    data: &mut [u8],
) -> Result<()> {
    ensure!(
        data.len().is_multiple_of(BLOCK_LEN),
        InvalidLength,
        "xts batch must be block-aligned"
    );
    let (groups, singles) = groups_and_singles(data.len());
    let rk = if DECRYPT {
        keys.dec_ptr()
    } else {
        keys.enc_ptr()
    };
    // SAFETY: AES-NI as the caller guarantees; `data` holds the groups and
    // single blocks counted from its length, and `tweak` is one block.
    unsafe {
        by_rounds!(
            keys.rounds,
            xts::<_, DECRYPT>(data.as_mut_ptr(), groups, singles, tweak.as_mut_ptr(), rk)
        )
    };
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
#[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
#[target_feature(enable = "aes")]
pub(crate) unsafe fn ocb_blocks<const DECRYPT: bool>(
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
    let blocks = (data.len() / BLOCK_LEN) as u64;
    // A block number of zero would have no trailing-zero count; OCB's limit
    // on a message's blocks keeps this far away, but it costs one compare.
    ensure!(
        block_no.checked_add(blocks).is_some(),
        InvalidLength,
        "ocb block count"
    );
    let (groups, singles) = groups_and_singles(data.len());
    let rk = if DECRYPT {
        keys.dec_ptr()
    } else {
        keys.enc_ptr()
    };
    // SAFETY: AES-NI as the caller guarantees; `data` holds the groups and
    // single blocks counted from its length, `offset` and `checksum` are one
    // block each, `l` is the 64-entry table, and the block numbers do not
    // wrap (checked above).
    *block_no = unsafe {
        by_rounds!(
            keys.rounds,
            ocb::<_, DECRYPT>(
                data.as_mut_ptr(),
                groups,
                singles,
                offset.as_mut_ptr(),
                checksum.as_mut_ptr(),
                *block_no,
                l.as_ptr().cast(),
                rk,
            )
        )
    };
    Ok(())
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

    /// InvMixColumns of one round key, in software (FIPS 197 section 5.3.3),
    /// apart from `AESIMC` and from `Keys::load`.
    fn inv_mix_columns(rk: [u8; 16]) -> [u8; 16] {
        use crate::gf::mul;
        let mut out = [0u8; 16];
        for (o, c) in out.chunks_exact_mut(4).zip(rk.chunks_exact(4)) {
            for (r, o) in o.iter_mut().enumerate() {
                *o = mul(c[r], 14)
                    ^ mul(c[(r + 1) % 4], 11)
                    ^ mul(c[(r + 2) % 4], 13)
                    ^ mul(c[(r + 3) % 4], 9);
            }
        }
        out
    }

    /// The AES-NI expansion (`Keys::expand_into`, `x86_keyexp.rs`) is FIPS
    /// 197 Appendix A's, every word of all three examples; the inverse
    /// cipher's keys are those round keys reversed, InvMixColumns, computed
    /// here in software, applied to all but the first and last; and the
    /// slots past the last round key are zero.
    #[test]
    fn expansion_matches_fips197_appendix_a() {
        if !available() {
            return;
        }
        for w in crate::aes::tests::fips197_appendix_a() {
            let (nk, nr) = crate::aes::tests::nk_nr(w);
            let key: Vec<u8> = w[..nk].iter().flat_map(|x| x.to_be_bytes()).collect();
            let mut keys = Keys::zeroed();
            // SAFETY: guarded by the runtime feature check above.
            unsafe { keys.expand_into(&key).unwrap() };
            assert_eq!(keys.rounds, nr);
            let got = round_key_bytes(&keys);
            let (enc, dec) = got.split_at(15 * BLOCK_LEN);
            let rk = |r: usize| -> [u8; 16] {
                core::array::from_fn(|b| w[4 * r + b / 4].to_be_bytes()[b % 4])
            };
            for (i, want) in w.iter().enumerate() {
                assert_eq!(enc[4 * i..][..4], want.to_be_bytes(), "Nk {nk}, w[{i}]");
            }
            for r in 0..=nr {
                let want = match r {
                    0 => rk(nr),
                    _ if r == nr => rk(0),
                    _ => inv_mix_columns(rk(nr - r)),
                };
                assert_eq!(dec[16 * r..][..16], want, "Nk {nk}, inverse key {r}");
            }
            let past = (nr + 1) * BLOCK_LEN;
            assert!(enc[past..].iter().chain(&dec[past..]).all(|b| *b == 0));

            let mut enc_only = EncKeys::zeroed();
            // SAFETY: guarded by the runtime feature check above.
            unsafe { enc_only.expand_into(&key).unwrap() };
            assert_eq!(enc_only.rounds, nr);
            let mut enc_only_bytes = [0u8; 15 * BLOCK_LEN];
            for (r, slot) in enc_only.enc.iter().enumerate() {
                // SAFETY: each slot is 16 bytes; unaligned store.
                unsafe {
                    _mm_storeu_si128(
                        enc_only_bytes[r * BLOCK_LEN..].as_mut_ptr() as *mut __m128i,
                        *slot,
                    )
                };
            }
            assert_eq!(
                &enc_only_bytes[..],
                enc,
                "Nk {nk}: EncKeys differs from Keys"
            );
        }
    }

    /// The AES-NI expansion against the portable schedule, as `Keys::load`
    /// loads it, over 10,000 random keys of each length: every slot of both
    /// the encryption and the inverse cipher's keys, and the round count.
    /// Each is also expanded in place over the keys of the last, of another
    /// length. A key of another length is refused and leaves the keys as
    /// they were.
    #[test]
    fn expansion_matches_the_portable_schedule_over_random_keys() {
        if !available() {
            return;
        }
        // SplitMix64: not a secret, only spread.
        let mut state = 0x6a09_e667_f3bc_c908u64;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut reused = Keys::zeroed();
        let mut reused_enc = EncKeys::zeroed();
        for n in 0..10_000 {
            for key_len in [16usize, 24, 32] {
                let mut key = [0u8; 32];
                for c in key.chunks_exact_mut(8) {
                    c.copy_from_slice(&next().to_le_bytes());
                }
                let key = &key[..key_len];
                let sched = portable::Schedule::expand(key).unwrap();
                // SAFETY: guarded by the runtime feature check above.
                let want = unsafe { Keys::load(&sched) };
                let mut fresh = Keys::zeroed();
                // SAFETY: as above.
                unsafe { fresh.expand_into(key).unwrap() };
                assert_eq!(fresh.rounds, want.rounds);
                assert_eq!(
                    round_key_bytes(&fresh),
                    round_key_bytes(&want),
                    "key {n}, {key_len} bytes"
                );
                // SAFETY: as above.
                unsafe { reused.expand_into(key).unwrap() };
                assert_eq!(reused.rounds, want.rounds);
                assert_eq!(
                    round_key_bytes(&reused),
                    round_key_bytes(&want),
                    "key {n}, {key_len} bytes, in place"
                );
                // SAFETY: as above.
                unsafe { reused_enc.expand_into(key).unwrap() };
                assert_eq!(reused_enc.rounds, want.rounds);
                let mut got_enc = [0u8; 15 * BLOCK_LEN];
                for (r, slot) in reused_enc.enc.iter().enumerate() {
                    // SAFETY: each slot is 16 bytes; unaligned store.
                    unsafe {
                        _mm_storeu_si128(
                            got_enc[r * BLOCK_LEN..].as_mut_ptr() as *mut __m128i,
                            *slot,
                        )
                    };
                }
                assert_eq!(
                    &got_enc[..],
                    &round_key_bytes(&want)[..15 * BLOCK_LEN],
                    "EncKeys key {n}, {key_len} bytes, in place"
                );
            }
        }
        let before = round_key_bytes(&reused);
        for bad in [0usize, 1, 15, 17, 20, 23, 25, 31, 33, 64] {
            // SAFETY: as above.
            assert!(unsafe { reused.expand_into(&vec![0x5au8; bad]) }.is_err());
            // SAFETY: as above.
            assert!(unsafe { reused_enc.expand_into(&vec![0x5au8; bad]) }.is_err());
        }
        assert_eq!(round_key_bytes(&reused), before);
        // Verify Drop wipes every round key slot in EncKeys.
        let mut dropped = core::mem::ManuallyDrop::new(reused_enc);
        // SAFETY: dropped once here; plain `__m128i` fields remain readable.
        unsafe { core::mem::ManuallyDrop::drop(&mut dropped) };
        for (r, slot) in dropped.enc.iter().enumerate() {
            let mut bytes = [0xffu8; BLOCK_LEN];
            // SAFETY: 16 bytes; unaligned store.
            unsafe { _mm_storeu_si128(bytes.as_mut_ptr() as *mut __m128i, *slot) };
            assert_eq!(bytes, [0u8; BLOCK_LEN], "EncKeys slot {r} survived drop");
        }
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

    /// The portable cipher on one block, the reference for every kernel.
    fn pe(sched: &portable::Schedule, b: [u8; 16]) -> [u8; 16] {
        let mut x = b;
        portable::encrypt_block(sched, &mut x).unwrap();
        x
    }

    fn pd(sched: &portable::Schedule, b: [u8; 16]) -> [u8; 16] {
        let mut x = b;
        portable::decrypt_block(sched, &mut x).unwrap();
        x
    }

    fn x16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        core::array::from_fn(|i| a[i] ^ b[i])
    }

    fn blk(data: &[u8], i: usize) -> [u8; 16] {
        data[16 * i..16 * i + 16].try_into().unwrap()
    }

    /// IEEE 1619's multiplication by alpha, as the specification states it.
    fn dbl(t: [u8; 16]) -> [u8; 16] {
        let v = u128::from_le_bytes(t);
        ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_le_bytes()
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29) ^ seed ^ (i >> 8) as u8)
            .collect()
    }

    /// Every kernel against the portable cipher one block at a time, at all
    /// three key sizes (the assembly is assembled once per round count),
    /// at every block count to two groups and three blocks past: no group,
    /// one, two, and every number of single blocks after each.
    #[test]
    fn every_block_kernel_matches_the_portable_cipher_at_every_key_size() {
        if !available() {
            return;
        }
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 11 + 5) as u8).collect();
            let sched = portable::Schedule::expand(&key).unwrap();
            // SAFETY: guarded by the runtime feature check above.
            let keys = unsafe { Keys::load(&sched) };
            for n in 0..=19usize {
                let msg = pattern(16 * n, key_len as u8);
                let iv: [u8; 16] = core::array::from_fn(|i| 0xa0 ^ i as u8);
                let what = format!("aes-{} {n} blocks", key_len * 8);

                // The blocks alone.
                let want: Vec<u8> = (0..n).flat_map(|i| pe(&sched, blk(&msg, i))).collect();
                let mut got = msg.clone();
                // SAFETY: AES-NI checked above (here and below).
                unsafe { encrypt_blocks(&keys, &mut got).unwrap() };
                assert_eq!(got, want, "encrypt_blocks, {what}");
                let want: Vec<u8> = (0..n).flat_map(|i| pd(&sched, blk(&msg, i))).collect();
                let mut got = msg.clone();
                // SAFETY: AES-NI, checked at the top of the test.
                unsafe { decrypt_blocks(&keys, &mut got).unwrap() };
                assert_eq!(got, want, "decrypt_blocks, {what}");

                // CBC, both ways, and the MAC chain.
                let mut want = msg.clone();
                let mut c = iv;
                for i in 0..n {
                    c = pe(&sched, x16(c, blk(&msg, i)));
                    want[16 * i..16 * i + 16].copy_from_slice(&c);
                }
                let (mut got, mut chain) = (msg.clone(), iv);
                // SAFETY: AES-NI, checked at the top of the test.
                unsafe { cbc_encrypt(&keys, &mut chain, &mut got).unwrap() };
                assert_eq!((&got, chain), (&want, c), "cbc_encrypt, {what}");
                let mut mac = iv;
                // SAFETY: AES-NI, checked at the top of the test.
                unsafe { cbc_mac(&keys, &mut mac, &msg).unwrap() };
                assert_eq!(mac, c, "cbc_mac, {what}");
                let mut want = msg.clone();
                let mut prev = iv;
                for i in 0..n {
                    let ci = blk(&msg, i);
                    want[16 * i..16 * i + 16].copy_from_slice(&x16(pd(&sched, ci), prev));
                    prev = ci;
                }
                let (mut got, mut chain) = (msg.clone(), iv);
                // SAFETY: AES-NI, checked at the top of the test.
                unsafe { cbc_decrypt(&keys, &mut chain, &mut got).unwrap() };
                assert_eq!((&got, chain), (&want, prev), "cbc_decrypt, {what}");

                // XTS, both ways, from a tweak whose top bit is set, so the
                // first doubling folds.
                let t0: [u8; 16] = core::array::from_fn(|i| 0x81 ^ (i as u8).wrapping_mul(37));
                for decrypt in [false, true] {
                    let mut want = msg.clone();
                    let mut t = t0;
                    for i in 0..n {
                        let x = x16(blk(&msg, i), t);
                        let y = if decrypt {
                            pd(&sched, x)
                        } else {
                            pe(&sched, x)
                        };
                        want[16 * i..16 * i + 16].copy_from_slice(&x16(y, t));
                        t = dbl(t);
                    }
                    let (mut got, mut tw) = (msg.clone(), t0);
                    // SAFETY: AES-NI, checked at the top of the test.
                    unsafe {
                        if decrypt {
                            xts_blocks::<true>(&keys, &mut tw, &mut got).unwrap();
                        } else {
                            xts_blocks::<false>(&keys, &mut tw, &mut got).unwrap();
                        }
                    }
                    assert_eq!((&got, tw), (&want, t), "xts, decrypt {decrypt}, {what}");
                }

                // OCB's whole blocks, from block numbers that put every
                // trailing-zero count to 40 inside the run.
                #[cfg(not(ic_approved_only))]
                {
                    let l: [[u8; 16]; 64] = core::array::from_fn(|j| {
                        core::array::from_fn(|i| (j * 16 + i) as u8 ^ 0x5a)
                    });
                    for start in [0u64, 5, 62, (1 << 40) - 3] {
                        for decrypt in [false, true] {
                            let mut want = msg.clone();
                            let mut off: [u8; 16] = core::array::from_fn(|i| 0x33 ^ i as u8);
                            let (off0, sum0) = (off, [0x77u8; 16]);
                            let mut sum = sum0;
                            for i in 0..n {
                                let b = start + 1 + i as u64;
                                off = x16(off, l[b.trailing_zeros() as usize]);
                                let x = x16(blk(&msg, i), off);
                                let y = x16(
                                    if decrypt {
                                        pd(&sched, x)
                                    } else {
                                        pe(&sched, x)
                                    },
                                    off,
                                );
                                sum = x16(sum, if decrypt { y } else { blk(&msg, i) });
                                want[16 * i..16 * i + 16].copy_from_slice(&y);
                            }
                            let (mut got, mut o, mut s, mut b) = (msg.clone(), off0, sum0, start);
                            // SAFETY: AES-NI, checked at the top of the test.
                            unsafe {
                                if decrypt {
                                    ocb_blocks::<true>(&keys, &mut o, &mut s, &mut b, &l, &mut got)
                                        .unwrap();
                                } else {
                                    ocb_blocks::<false>(
                                        &keys, &mut o, &mut s, &mut b, &l, &mut got,
                                    )
                                    .unwrap();
                                }
                            }
                            assert_eq!(
                                (&got, o, s, b),
                                (&want, off, sum, start + n as u64),
                                "ocb, decrypt {decrypt}, from block {start}, {what}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The three counter modes against the portable cipher at every length
    /// to two groups and a partial block past, at all three key sizes, from
    /// counters that wrap (or carry) inside the first group, on a group
    /// boundary and inside a later one; the counter left behind as well.
    #[test]
    fn every_counter_kernel_matches_the_portable_cipher_at_every_key_size() {
        if !available() {
            return;
        }
        type Step = fn(&mut [u8; 16]);
        fn inc32(c: &mut [u8; 16]) {
            let n = u32::from_be_bytes(c[12..].try_into().unwrap()).wrapping_add(1);
            c[12..].copy_from_slice(&n.to_be_bytes());
        }
        fn be128(c: &mut [u8; 16]) {
            *c = u128::from_be_bytes(*c).wrapping_add(1).to_be_bytes();
        }
        fn le32(c: &mut [u8; 16]) {
            let n = u32::from_le_bytes(c[..4].try_into().unwrap()).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        }
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 13 + 3) as u8).collect();
            let sched = portable::Schedule::expand(&key).unwrap();
            // SAFETY: guarded by the runtime feature check above.
            let keys = unsafe { Keys::load(&sched) };
            for len in (0..=16 * 19 + 1).chain([16 * 32 + 7, 16 * 40]) {
                let msg = pattern(len, 0x3c ^ key_len as u8);
                for before in [3u32, 8, 11, 0x4000_0000] {
                    let base: [u8; 16] = core::array::from_fn(|i| 0xc0 ^ (i as u8).wrapping_mul(7));
                    let mut c32 = base;
                    c32[12..].copy_from_slice(&0u32.wrapping_sub(before).to_be_bytes());
                    let mut cbe = base;
                    cbe[8..].copy_from_slice(&0u64.wrapping_sub(before as u64).to_be_bytes());
                    let mut cbe_all = [0xffu8; 16];
                    cbe_all[15] = 0u8.wrapping_sub(before as u8);
                    let mut cle = base;
                    cle[..4].copy_from_slice(&0u32.wrapping_sub(before).to_le_bytes());
                    let cases: [(&str, [u8; 16], Step); 4] = [
                        ("ctr32", c32, inc32),
                        ("ctr be", cbe, be128),
                        ("ctr be, all 128 bits", cbe_all, be128),
                        ("ctr le32", cle, le32),
                    ];
                    for (name, c0, step) in cases {
                        let mut want = msg.clone();
                        let mut c = c0;
                        for chunk in want.chunks_mut(16) {
                            let ks = pe(&sched, c);
                            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                                *d ^= k;
                            }
                            step(&mut c);
                        }
                        let (mut got, mut ctr) = (msg.clone(), c0);
                        // SAFETY: AES-NI checked above.
                        unsafe {
                            match name {
                                "ctr32" => ctr32_xor(&keys, &mut ctr, &mut got),
                                "ctr le32" => ctr_le32_xor(&keys, &mut ctr, &mut got),
                                _ => ctr_be_xor(&keys, &mut ctr, &mut got),
                            }
                        }
                        assert_eq!(
                            (&got, ctr),
                            (&want, c),
                            "{name}, aes-{}, {len} B, {before} blocks before the wrap",
                            key_len * 8
                        );
                    }
                }
            }
        }
    }

    /// A block number that would wrap is refused, not looked up: the
    /// kernel's `bsf` has no answer for zero.
    #[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
    #[test]
    fn ocb_refuses_a_block_number_that_wraps() {
        if !available() {
            return;
        }
        let sched = portable::Schedule::expand(&[7u8; 16]).unwrap();
        // SAFETY: guarded by the runtime feature check above.
        let keys = unsafe { Keys::load(&sched) };
        let l = [[0u8; 16]; 64];
        let (mut o, mut s, mut d) = ([0u8; 16], [0u8; 16], [0u8; 32]);
        let mut b = u64::MAX - 1;
        // SAFETY: as above.
        let r = unsafe { ocb_blocks::<false>(&keys, &mut o, &mut s, &mut b, &l, &mut d) };
        assert!(r.is_err());
        assert_eq!((b, d), (u64::MAX - 1, [0u8; 32]));
    }
}
