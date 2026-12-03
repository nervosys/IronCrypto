//! FIPS 197 AES, with a portable constant-time backend and an optional
//! hardware-accelerated one.
//!
//! # Backend selection
//!
//! The backend is chosen once, when a key is expanded, and recorded in the
//! cipher value. On x86-64 with AES-NI that is the accelerated path; everywhere
//! else it is the portable one. Selection depends only on the CPU, never on key
//! material, so it leaks nothing.
//!
//! Detection is compile-time when the `aes` target feature is already enabled
//! for the build (`-C target-cpu=native`, say), and runtime otherwise via
//! `is_x86_feature_detected!`. Under `no_std` only the compile-time path is
//! available, because runtime detection needs `std`.
//!
//! `ic_ontology::runtime::backend()` reports which one is live, so an agent
//! deciding whether to push a gigabyte through AES-GCM can ask rather than
//! guess.
//!
//! # Trusting the accelerated path
//!
//! The portable backend is validated against the FIPS 197 and SP 800-38A
//! vectors. The accelerated backend is then validated *against the portable
//! one*, block for block, across every key length and every batch boundary. It
//! is not an independent reimplementation to be trusted on its own; it is an
//! optimization held to the output of something already known to be correct.

pub mod bitslice;
pub mod portable;

// Only where something expands them: the real backend on aarch64, and the
// model under test everywhere. A plain x86 build has neither, and an
// ungated module would sit there as an unused-macro warning.
#[cfg(any(
    test,
    all(
        target_arch = "aarch64",
        feature = "aarch64-crypto",
        any(feature = "std", feature = "ct-probes")
    )
))]
mod armv8_rounds;

// The model runs everywhere, including on hosts with no ARM hardware,
// which is the entire point: it checks the round structure that the real
// backend cannot be executed to check.
#[cfg(test)]
mod armv8_model;

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
pub mod x86;
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(feature = "std"),
    target_feature = "aes"
))]
pub mod x86;
// Also compiled, without `std` and without the detection that selects it, for
// `ct-probes`, so `scripts/ct-audit` can read it.
#[cfg(all(
    target_arch = "x86_64",
    not(feature = "std"),
    not(target_feature = "aes"),
    feature = "ct-probes",
    not(ic_approved_only)
))]
pub mod x86;

// Also compiled, without `std` and without the detection that selects it,
// for `ct-probes`, so `scripts/ct-audit` can read it.
#[cfg(all(
    target_arch = "aarch64",
    feature = "aarch64-crypto",
    any(feature = "std", feature = "ct-probes")
))]
pub mod aarch64;

use ic_core::traits::{Algorithm, BlockCipher, SelfTest};
use ic_core::{ensure, Result};

pub use portable::BLOCK_LEN;

/// Which implementation a cipher value is using.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Pure Rust, algebraic S-box, no hardware support required.
    Portable,
    /// x86-64 AES-NI.
    Aesni,
    /// The ARMv8 cryptographic extension.
    Armv8,
}

impl Backend {
    /// Stable identifier, matching `ic_ontology::runtime::Backend`.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Portable => "portable-constant-time",
            Self::Aesni => "aes-ni",
            Self::Armv8 => "armv8-crypto",
        }
    }
}

/// Whether the AES-NI backend is usable on this CPU.
#[inline]
#[must_use]
pub fn aesni_available() -> bool {
    // Detection lives in `ic-core` so the ontology can report the same answer
    // without depending on this crate.
    ic_core::cpu::has_aes()
}

/// Whether the ARMv8 AES extension is usable in this build.
///
/// Two conditions, and the second is deliberate. The CPU must support the
/// extension, and the `aarch64-crypto` feature must be on. The feature exists
/// because the backend was written on an x86 machine and has run only under
/// QEMU emulation; until the differential tests have run on arm64 hardware, an
/// ARM build keeps the portable backend, which is slower and known to be right.
///
/// Detection lives in `ic-core` ([`ic_core::cpu::has_armv8_aes`]) so the
/// ontology reports the same answer this selects on.
#[inline]
#[must_use]
pub fn armv8_aes_available() -> bool {
    ic_core::cpu::has_armv8_aes()
}

/// The backend this build will use for AES.
pub fn active_backend() -> Backend {
    if armv8_aes_available() {
        Backend::Armv8
    } else if aesni_available() {
        Backend::Aesni
    } else {
        Backend::Portable
    }
}

/// The key schedule, in whichever representation the active backend wants.
///
/// The portable variant holds 240 bytes of round keys and the SIMD variant
/// holds register state, so the two differ in size. Boxing the larger one would
/// need an allocator, which this crate deliberately does not require, and a key
/// schedule is constructed once per key rather than passed around by value —
/// so the size difference is accepted.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum Keys {
    Portable(portable::Schedule),
    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    Aesni(x86::Keys),
    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    Armv8(aarch64::Keys),
}

/// The 512-bit VAES kernels' whole groups, ahead of the AES-NI kernels for
/// the rest. Each function returns how many leading bytes of `data` it
/// processed, a multiple of [`vaes::GROUP`], and zero if the CPU lacks
/// AVX-512 and VAES or `data` is shorter than a group.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[allow(unsafe_code)]
pub(crate) mod vaes {
    use super::x86::Keys;
    use crate::modes_x86_asm as k;
    use core::arch::x86_64::__m128i;
    use ic_core::Zeroize;

    /// Bytes per group: thirty-two blocks.
    pub(crate) const GROUP: usize = 512;

    /// Whether the 512-bit kernels can run here; detected once.
    #[inline]
    pub(crate) fn available() -> bool {
        crate::gcm_x86::Wide512::detect().is_some()
    }

    fn ptr(rk: &[__m128i; 15]) -> *const u8 {
        rk.as_ptr() as *const u8
    }

    /// SP 800-38A CTR, the whole block a big-endian counter, advanced past
    /// the groups processed.
    pub(crate) fn ctr_be(keys: &Keys, counter: &mut [u8; 16], data: &mut [u8]) -> usize {
        if data.len() < GROUP || !available() {
            return 0;
        }
        let (rk, rounds) = keys.enc_round_keys();
        let total = data.len() / GROUP;
        let mut done = 0;
        while done < total {
            // The kernel steps only the low 64 bits, so a call stops short of
            // a carry out of them; a group that would carry is left to the
            // caller's AES-NI path. The counter is public.
            let low = u64::from_be_bytes(counter[8..].try_into().unwrap_or([0; 8]));
            let room = ((u64::MAX - low) as u128 + 1) / 32;
            let g = (total - done).min(room.min(usize::MAX as u128) as usize);
            if g == 0 {
                break;
            }
            let p = data[done * GROUP..].as_mut_ptr();
            // SAFETY: `available()` holds; `p` has `g` whole groups after it;
            // `counter` is 16 bytes and its low half does not carry within
            // `32 * g` blocks; `rk` is this schedule's, with `rounds` rounds.
            unsafe {
                match rounds {
                    10 => k::ctr_groups::<10, false>(p, g, counter.as_ptr(), ptr(rk)),
                    12 => k::ctr_groups::<12, false>(p, g, counter.as_ptr(), ptr(rk)),
                    _ => k::ctr_groups::<14, false>(p, g, counter.as_ptr(), ptr(rk)),
                }
            }
            *counter = u128::from_be_bytes(*counter)
                .wrapping_add(32 * g as u128)
                .to_be_bytes();
            done += g;
        }
        done * GROUP
    }

    /// AES-GCM-SIV's counter: the first 32 bits little-endian, wrapping.
    pub(crate) fn ctr_le32(keys: &Keys, counter: &mut [u8; 16], data: &mut [u8]) -> usize {
        if data.len() < GROUP || !available() {
            return 0;
        }
        let (rk, rounds) = keys.enc_round_keys();
        let g = data.len() / GROUP;
        let p = data.as_mut_ptr();
        // SAFETY: `available()` holds; `p` has `g` whole groups after it;
        // `counter` is 16 bytes; `rk` is this schedule's.
        unsafe {
            match rounds {
                10 => k::ctr_groups::<10, true>(p, g, counter.as_ptr(), ptr(rk)),
                12 => k::ctr_groups::<12, true>(p, g, counter.as_ptr(), ptr(rk)),
                _ => k::ctr_groups::<14, true>(p, g, counter.as_ptr(), ptr(rk)),
            }
        }
        let n = u32::from_le_bytes([counter[0], counter[1], counter[2], counter[3]])
            .wrapping_add(32 * g as u32);
        counter[..4].copy_from_slice(&n.to_le_bytes());
        g * GROUP
    }

    /// The tweaks of four thirty-two-block registers' worth, between the XORs.
    #[repr(C, align(64))]
    struct Scratch([u8; GROUP]);

    /// XTS from the enciphered tweak, left as the next block's.
    pub(crate) fn xts(keys: &Keys, tweak: &mut [u8; 16], data: &mut [u8], decrypt: bool) -> usize {
        if data.len() < GROUP || !available() {
            return 0;
        }
        let (rk, rounds) = if decrypt {
            keys.dec_round_keys()
        } else {
            keys.enc_round_keys()
        };
        let g = data.len() / GROUP;
        let p = data.as_mut_ptr();
        let mut scratch = Scratch([0u8; GROUP]);
        let s = scratch.0.as_mut_ptr();
        let t = tweak.as_mut_ptr();
        // SAFETY: `available()` holds; `p` has `g` whole groups after it;
        // `scratch` is 512 bytes, `tweak` 16; `rk` is this schedule's, the
        // inverse cipher's when decrypting.
        unsafe {
            match (rounds, decrypt) {
                (10, false) => k::xts_groups::<10, false>(p, g, t, s, ptr(rk)),
                (12, false) => k::xts_groups::<12, false>(p, g, t, s, ptr(rk)),
                (_, false) => k::xts_groups::<14, false>(p, g, t, s, ptr(rk)),
                (10, true) => k::xts_groups::<10, true>(p, g, t, s, ptr(rk)),
                (12, true) => k::xts_groups::<12, true>(p, g, t, s, ptr(rk)),
                (_, true) => k::xts_groups::<14, true>(p, g, t, s, ptr(rk)),
            }
        }
        scratch.0.zeroize();
        g * GROUP
    }

    /// CBC decryption from `chain`, left as the last ciphertext block.
    pub(crate) fn cbc_decrypt(keys: &Keys, chain: &mut [u8; 16], data: &mut [u8]) -> usize {
        if data.len() < GROUP || !available() {
            return 0;
        }
        let (rk, rounds) = keys.dec_round_keys();
        let g = data.len() / GROUP;
        let p = data.as_mut_ptr();
        let c = chain.as_mut_ptr();
        // SAFETY: `available()` holds; `p` has `g` whole groups after it;
        // `chain` is 16 bytes; `rk` is the inverse cipher's.
        unsafe {
            match rounds {
                10 => k::cbc_decrypt_groups::<10>(p, g, c, ptr(rk)),
                12 => k::cbc_decrypt_groups::<12>(p, g, c, ptr(rk)),
                _ => k::cbc_decrypt_groups::<14>(p, g, c, ptr(rk)),
            }
        }
        g * GROUP
    }
}

fn xor_in(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// Expand a key using whichever backend is active.
fn expand(key: &[u8]) -> Result<Keys> {
    // The portable schedule is always built: the accelerated backend consumes
    // its output rather than duplicating the expansion.
    let sched = portable::Schedule::expand(key)?;

    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    if aesni_available() {
        // SAFETY: `aesni_available()` established the `aes` target feature.
        let keys = unsafe { x86::Keys::load(&sched) };
        return Ok(Keys::Aesni(keys));
    }

    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    if armv8_aes_available() {
        // SAFETY: `armv8_aes_available()` established the `aes` feature.
        let keys = unsafe { aarch64::Keys::load(&sched) };
        return Ok(Keys::Armv8(keys));
    }

    Ok(Keys::Portable(sched))
}

impl Keys {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        match self {
            Keys::Portable(s) => portable::encrypt_block(s, block),
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            // SAFETY: this variant is only constructed after a feature check.
            Keys::Aesni(k) => unsafe { x86::encrypt_block(k, block) },
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            Keys::Armv8(k) => {
                // PSTATE.DIT for the kernel; see ic_core::dit.
                let _dit = ic_core::dit::Guard::enter();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { aarch64::encrypt_block(k, block) }
            }
        }
    }

    #[inline]
    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        match self {
            Keys::Portable(s) => portable::decrypt_block(s, block),
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            // SAFETY: this variant is only constructed after a feature check.
            Keys::Aesni(k) => unsafe { x86::decrypt_block(k, block) },
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            Keys::Armv8(k) => {
                // PSTATE.DIT for the kernel; see ic_core::dit.
                let _dit = ic_core::dit::Guard::enter();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { aarch64::decrypt_block(k, block) }
            }
        }
    }

    #[inline]
    fn encrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
        match self {
            Keys::Portable(s) => {
                ensure!(
                    data.len().is_multiple_of(BLOCK_LEN),
                    InvalidLength,
                    "aes batch must be block-aligned"
                );
                // Four blocks at a time through the bitsliced path, which pays
                // one S-box for sixty-four bytes rather than one per byte.
                // Transposing the round keys costs about as much as a group, so
                // it is only worth it once there is at least one full group;
                // below that, and for whatever is left over at the end, the
                // byte-at-a-time path runs.
                if data.len() >= bitslice::GROUP {
                    let keys = bitslice::RoundKeys::new(s);
                    let mut groups = data.chunks_exact_mut(bitslice::GROUP);
                    for group in &mut groups {
                        bitslice::encrypt_group(&keys, group);
                    }
                    for block in groups.into_remainder().chunks_exact_mut(BLOCK_LEN) {
                        portable::encrypt_block(s, block)?;
                    }
                } else {
                    for block in data.chunks_exact_mut(BLOCK_LEN) {
                        portable::encrypt_block(s, block)?;
                    }
                }
                Ok(())
            }
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            // SAFETY: this variant is only constructed after a feature check.
            Keys::Aesni(k) => unsafe { x86::encrypt_blocks(k, data) },
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            Keys::Armv8(k) => {
                // PSTATE.DIT for the kernel; see ic_core::dit.
                let _dit = ic_core::dit::Guard::enter();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { aarch64::encrypt_blocks(k, data) }
            }
        }
    }

    #[inline]
    fn decrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
        match self {
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            // SAFETY: this variant is only constructed after a feature check.
            Keys::Aesni(k) => unsafe { x86::decrypt_blocks(k, data) },
            // The portable backend has no bitsliced inverse cipher, and the
            // ARMv8 one decrypts through its single-block kernel, whose
            // compiled form is proved (`ct_aes256_armv8_decrypt`); both take
            // one block at a time.
            _ => {
                ensure!(
                    data.len().is_multiple_of(BLOCK_LEN),
                    InvalidLength,
                    "aes batch must be block-aligned"
                );
                for block in data.chunks_exact_mut(BLOCK_LEN) {
                    self.decrypt_block(block)?;
                }
                Ok(())
            }
        }
    }

    /// CBC encryption from `chain`, which ends as the last ciphertext block.
    fn cbc_encrypt_blocks(&self, chain: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            // SAFETY: this variant is only constructed after a feature check.
            return unsafe { x86::cbc_encrypt(k, chain, data) };
        }
        ensure!(
            data.len().is_multiple_of(BLOCK_LEN),
            InvalidLength,
            "cbc input must be block-aligned"
        );
        for block in data.chunks_exact_mut(BLOCK_LEN) {
            for (b, c) in block.iter_mut().zip(chain.iter()) {
                *b ^= *c;
            }
            self.encrypt_block(block)?;
            chain.copy_from_slice(block);
        }
        Ok(())
    }

    /// CBC decryption from `chain`, which ends as the last ciphertext block.
    fn cbc_decrypt_blocks(&self, chain: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            // Short inputs, the common case for small messages, skip the
            // check and the detection.
            let data = if data.len() >= vaes::GROUP {
                ensure!(
                    data.len().is_multiple_of(BLOCK_LEN),
                    InvalidLength,
                    "cbc input must be block-aligned"
                );
                let done = vaes::cbc_decrypt(k, chain, data);
                &mut data[done..]
            } else {
                data
            };
            // SAFETY: this variant is only constructed after a feature check.
            return unsafe { x86::cbc_decrypt(k, chain, data) };
        }
        ensure!(
            data.len().is_multiple_of(BLOCK_LEN),
            InvalidLength,
            "cbc input must be block-aligned"
        );
        let mut saved = [0u8; BLOCK_LEN];
        for block in data.chunks_exact_mut(BLOCK_LEN) {
            saved.copy_from_slice(block);
            self.decrypt_block(block)?;
            xor_in(block, chain);
            chain.copy_from_slice(&saved);
        }
        ic_core::Zeroize::zeroize(&mut saved);
        Ok(())
    }

    /// CBC-MAC chaining over whole blocks: `chain = E(chain ^ block)`.
    fn cbc_mac_blocks(&self, chain: &mut [u8; BLOCK_LEN], data: &[u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            // SAFETY: this variant is only constructed after a feature check.
            return unsafe { x86::cbc_mac(k, chain, data) };
        }
        ensure!(
            data.len().is_multiple_of(BLOCK_LEN),
            InvalidLength,
            "cbc-mac input must be block-aligned"
        );
        for block in data.chunks_exact(BLOCK_LEN) {
            for (c, b) in chain.iter_mut().zip(block.iter()) {
                *c ^= *b;
            }
            self.encrypt_block(chain)?;
        }
        Ok(())
    }

    /// Counter mode with `next` as the increment; see `x86::ctr_xor_with`.
    /// Elsewhere the counter blocks go through `encrypt_blocks` eight at a
    /// time, which on the portable backend is the bitsliced path.
    fn ctr_xor_with(
        &self,
        counter: &mut [u8; BLOCK_LEN],
        data: &mut [u8],
        next: impl Fn(&mut [u8; BLOCK_LEN]),
    ) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            // SAFETY: this variant is only constructed after a feature check.
            unsafe { x86::ctr_xor_with(k, counter, data, next) };
            return Ok(());
        }
        const BATCH: usize = 8;
        let mut keystream = [0u8; BLOCK_LEN * BATCH];
        let mut result = Ok(());
        for chunk in data.chunks_mut(BLOCK_LEN * BATCH) {
            let blocks = chunk.len().div_ceil(BLOCK_LEN);
            for ks in keystream[..blocks * BLOCK_LEN].chunks_exact_mut(BLOCK_LEN) {
                ks.copy_from_slice(counter);
                next(counter);
            }
            if let Err(e) = self.encrypt_blocks(&mut keystream[..blocks * BLOCK_LEN]) {
                result = Err(e);
                break;
            }
            for (d, k) in chunk.iter_mut().zip(keystream.iter()) {
                *d ^= *k;
            }
        }
        ic_core::Zeroize::zeroize(&mut keystream);
        result
    }

    /// XTS over whole blocks from the enciphered tweak `tweak`, which ends
    /// as the tweak of the next block; see `crate::xts`.
    /// SP 800-38A CTR: the whole counter block big-endian.
    fn ctr_be_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let data = match self {
            Keys::Aesni(k) if data.len() >= vaes::GROUP => {
                let done = vaes::ctr_be(k, counter, data);
                &mut data[done..]
            }
            _ => data,
        };
        self.ctr_xor_with(counter, data, |c| {
            *c = u128::from_be_bytes(*c).wrapping_add(1).to_be_bytes();
        })
    }

    /// AES-GCM-SIV's counter: the first 32 bits little-endian, wrapping.
    #[cfg_attr(ic_approved_only, allow(dead_code))]
    fn ctr_le32_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        let data = match self {
            Keys::Aesni(k) if data.len() >= vaes::GROUP => {
                let done = vaes::ctr_le32(k, counter, data);
                &mut data[done..]
            }
            _ => data,
        };
        self.ctr_xor_with(counter, data, |c| {
            let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        })
    }

    fn xts_blocks(
        &self,
        tweak: &mut [u8; BLOCK_LEN],
        data: &mut [u8],
        decrypt: bool,
    ) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            // Short inputs, the common case for small messages, skip the
            // check and the detection.
            let data = if data.len() >= vaes::GROUP {
                ensure!(
                    data.len().is_multiple_of(BLOCK_LEN),
                    InvalidLength,
                    "xts batch must be block-aligned"
                );
                let done = vaes::xts(k, tweak, data, decrypt);
                &mut data[done..]
            } else {
                data
            };
            // SAFETY: this variant is only constructed after a feature check.
            return unsafe {
                if decrypt {
                    x86::xts_blocks::<true>(k, tweak, data)
                } else {
                    x86::xts_blocks::<false>(k, tweak, data)
                }
            };
        }
        ensure!(
            data.len().is_multiple_of(BLOCK_LEN),
            InvalidLength,
            "xts batch must be block-aligned"
        );
        // Elsewhere a batch's tweaks are computed, XORed in, the batch goes
        // through the cipher in one call (the bitsliced path, encrypting on
        // the portable backend), and the tweaks are XORed in again.
        const BATCH: usize = 32;
        let mut tweaks = [0u8; BLOCK_LEN * BATCH];
        let mut result = Ok(());
        for chunk in data.chunks_mut(BLOCK_LEN * BATCH) {
            let tw = &mut tweaks[..chunk.len()];
            for slot in tw.chunks_exact_mut(BLOCK_LEN) {
                slot.copy_from_slice(tweak);
                crate::xts::mul_alpha(tweak);
            }
            xor_in(chunk, tw);
            let r = if decrypt {
                self.decrypt_blocks(chunk)
            } else {
                self.encrypt_blocks(chunk)
            };
            if let Err(e) = r {
                result = Err(e);
                break;
            }
            xor_in(chunk, tw);
        }
        ic_core::Zeroize::zeroize(&mut tweaks);
        result
    }

    fn backend(&self) -> Backend {
        match self {
            Keys::Portable(_) => Backend::Portable,
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            Keys::Aesni(_) => Backend::Aesni,
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            Keys::Armv8(_) => Backend::Armv8,
        }
    }
}

macro_rules! aes_variant {
    ($name:ident, $id:literal, $disp:literal, $keylen:literal, $kat_key:literal, $kat_ct:literal) => {
        #[doc = concat!("FIPS 197 ", $disp, ".")]
        #[derive(Clone)]
        pub struct $name(Keys);

        impl $name {
            /// Which backend this instance is using.
            pub fn backend(&self) -> Backend {
                self.0.backend()
            }

            /// The AES-NI round keys, when that is the live backend: what the
            /// fused AES-GCM kernels in `gcm_x86` run their rounds on.
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            #[inline]
            pub(crate) fn aesni_keys(&self) -> Option<&x86::Keys> {
                match &self.0 {
                    Keys::Aesni(k) => Some(k),
                    _ => None,
                }
            }

            /// Counter mode as AES-GCM-SIV defines it (RFC 8452 section 4):
            /// the first four bytes of `counter` a little-endian counter,
            /// wrapping within them, the rest fixed. (AES-192 has no
            /// GCM-SIV, so its copy goes unused.)
            #[allow(dead_code)]
            pub(crate) fn ctr_le32_xor(
                &self,
                counter: &mut [u8; BLOCK_LEN],
                data: &mut [u8],
            ) -> Result<()> {
                self.0.ctr_le32_xor(counter, data)
            }

            /// Force the portable backend, whatever the CPU supports.
            ///
            /// Exists so the accelerated path can be differentially tested
            /// against the portable one in the same process.
            pub fn new_portable(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $keylen, InvalidLength, $id);
                Ok(Self(Keys::Portable(portable::Schedule::expand(key)?)))
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl BlockCipher for $name {
            const BLOCK_LEN: usize = BLOCK_LEN;
            const KEY_LEN: usize = $keylen;

            fn new(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $keylen, InvalidLength, $id);
                Ok(Self(expand(key)?))
            }

            fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
                self.0.encrypt_block(block)
            }

            fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
                self.0.decrypt_block(block)
            }

            fn encrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
                self.0.encrypt_blocks(data)
            }

            fn decrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
                self.0.decrypt_blocks(data)
            }

            fn cbc_encrypt_blocks(&self, chain: &mut [u8], data: &mut [u8]) -> Result<()> {
                let chain: &mut [u8; BLOCK_LEN] = chain
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "cbc chain must be one block"))?;
                self.0.cbc_encrypt_blocks(chain, data)
            }

            fn cbc_decrypt_blocks(&self, chain: &mut [u8], data: &mut [u8]) -> Result<()> {
                let chain: &mut [u8; BLOCK_LEN] = chain
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "cbc chain must be one block"))?;
                self.0.cbc_decrypt_blocks(chain, data)
            }

            fn cbc_mac_blocks(&self, chain: &mut [u8], data: &[u8]) -> Result<()> {
                let chain: &mut [u8; BLOCK_LEN] = chain
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "cbc-mac chain must be one block"))?;
                self.0.cbc_mac_blocks(chain, data)
            }

            fn ctr_xor(&self, counter: &mut [u8], data: &mut [u8]) -> Result<()> {
                let counter: &mut [u8; BLOCK_LEN] = counter
                    .try_into()
                    .map_err(|_| ic_core::err!(InvalidLength, "ctr counter must be one block"))?;
                self.0.ctr_be_xor(counter, data)
            }
        }

        impl crate::xts::XtsCipher for $name {
            fn xts_blocks(
                &self,
                tweak: &mut [u8; BLOCK_LEN],
                data: &mut [u8],
                decrypt: bool,
            ) -> Result<()> {
                self.0.xts_blocks(tweak, data, decrypt)
            }
        }

        #[cfg(not(ic_approved_only))]
        impl crate::ocb3::OcbCipher for $name {
            fn ocb_blocks_accelerated(
                &self,
                offset: &mut [u8; BLOCK_LEN],
                checksum: &mut [u8; BLOCK_LEN],
                block_no: &mut u64,
                l: &[[u8; BLOCK_LEN]; 64],
                data: &mut [u8],
                decrypt: bool,
            ) -> Result<bool> {
                #[cfg(any(
                    all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                    all(
                        any(target_arch = "x86", target_arch = "x86_64"),
                        not(feature = "std"),
                        target_feature = "aes"
                    )
                ))]
                if let Keys::Aesni(k) = &self.0 {
                    // SAFETY: this variant is only constructed after a feature check.
                    unsafe {
                        if decrypt {
                            x86::ocb_blocks::<true>(k, offset, checksum, block_no, l, data)?
                        } else {
                            x86::ocb_blocks::<false>(k, offset, checksum, block_no, l, data)?
                        }
                    };
                    return Ok(true);
                }
                let _ = (offset, checksum, block_no, l, data, decrypt);
                Ok(false)
            }
        }

        impl crate::gcm::Ctr32 for $name {
            fn ctr32_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
                #[cfg(any(
                    all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                    all(
                        any(target_arch = "x86", target_arch = "x86_64"),
                        not(feature = "std"),
                        target_feature = "aes"
                    )
                ))]
                if let Keys::Aesni(keys) = &self.0 {
                    // SAFETY: this variant is only constructed after a feature check.
                    unsafe { x86::ctr32_xor(keys, counter, data) };
                    return Ok(());
                }
                crate::gcm::ctr32_xor_generic(self, counter, data)
            }
        }

        impl SelfTest for $name {
            fn self_test() -> Result<()> {
                // FIPS 197 Appendix C: plaintext 00112233..ff.
                let mut key = [0u8; $keylen];
                ic_core::codec::hex_decode($kat_key.as_bytes(), &mut key)?;
                let mut want = [0u8; 16];
                ic_core::codec::hex_decode($kat_ct.as_bytes(), &mut want)?;

                let cipher = <Self as BlockCipher>::new(&key)?;
                let mut block: [u8; 16] = core::array::from_fn(|i| (i * 0x11) as u8);
                cipher.encrypt_block(&mut block)?;
                ensure!(ic_core::ct::verify(&want, &block), SelfTestFailed, $id);

                cipher.decrypt_block(&mut block)?;
                let plain: [u8; 16] = core::array::from_fn(|i| (i * 0x11) as u8);
                ensure!(ic_core::ct::verify(&plain, &block), SelfTestFailed, $id);

                // The self-test must cover whichever backend is actually live,
                // and the portable one regardless, so a CPU-dependent fault
                // cannot pass unnoticed.
                let reference = Self::new_portable(&key)?;
                let mut a: [u8; 16] = core::array::from_fn(|i| (i * 0x11) as u8);
                reference.encrypt_block(&mut a)?;
                ensure!(ic_core::ct::verify(&want, &a), SelfTestFailed, $id);
                Ok(())
            }
        }
    };
}

aes_variant!(
    Aes128,
    "aes-128",
    "AES-128",
    16,
    "000102030405060708090a0b0c0d0e0f",
    "69c4e0d86a7b0430d8cdb78070b4c55a"
);
aes_variant!(
    Aes192,
    "aes-192",
    "AES-192",
    24,
    "000102030405060708090a0b0c0d0e0f1011121314151617",
    "dda97ca4864cdfe06eaf70a0ec0d7191"
);
aes_variant!(
    Aes256,
    "aes-256",
    "AES-256",
    32,
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "8ea2b7ca516745bfeafc49904b496089"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::{hex, unhex};

    fn enc<C: BlockCipher>(key: &str, pt: &str) -> String {
        let c = C::new(&unhex(key).unwrap()).unwrap();
        let mut b = unhex(pt).unwrap();
        c.encrypt_block(&mut b).unwrap();
        hex(&b)
    }

    #[test]
    fn fips197_appendix_c_vectors() {
        assert_eq!(
            enc::<Aes128>(
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff"
            ),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        assert_eq!(
            enc::<Aes192>(
                "000102030405060708090a0b0c0d0e0f1011121314151617",
                "00112233445566778899aabbccddeeff"
            ),
            "dda97ca4864cdfe06eaf70a0ec0d7191"
        );
        assert_eq!(
            enc::<Aes256>(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff"
            ),
            "8ea2b7ca516745bfeafc49904b496089"
        );
    }

    /// NIST SP 800-38A F.1.1 uses this key/block pair; it exercises a schedule
    /// distinct from the FIPS 197 one.
    #[test]
    fn sp800_38a_ecb_vector() {
        assert_eq!(
            enc::<Aes128>(
                "2b7e151628aed2a6abf7158809cf4f3c",
                "6bc1bee22e409f96e93d7e117393172a"
            ),
            "3ad77bb40d7a3660a89ecaf32466ef97"
        );
    }

    #[test]
    fn decryption_inverts_encryption() {
        let key = [0x42u8; 32];
        let c = Aes256::new(&key).unwrap();
        let original: [u8; 16] = core::array::from_fn(|i| (i * 13) as u8);
        let mut block = original;
        c.encrypt_block(&mut block).unwrap();
        assert_ne!(block, original);
        c.decrypt_block(&mut block).unwrap();
        assert_eq!(block, original);
    }

    #[test]
    fn rejects_wrong_key_and_block_lengths() {
        assert!(Aes128::new(&[0u8; 17]).is_err());
        assert!(Aes256::new(&[0u8; 16]).is_err());
        let c = Aes128::new(&[0u8; 16]).unwrap();
        assert!(c.encrypt_block(&mut [0u8; 15]).is_err());
        assert!(c.encrypt_blocks(&mut [0u8; 17]).is_err());
    }

    /// Whichever backend is active must agree with the portable one exactly.
    /// On a CPU without AES-NI this compares the portable backend with itself,
    /// which is vacuous but harmless; on one with it, this is the check that
    /// makes the acceleration trustworthy.
    #[test]
    fn active_backend_agrees_with_portable() {
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 11 + 3) as u8).collect();

            macro_rules! compare {
                ($ty:ty) => {{
                    let fast = <$ty>::new(&key).unwrap();
                    let slow = <$ty>::new_portable(&key).unwrap();
                    for seed in 0..32u8 {
                        let original: [u8; 16] = core::array::from_fn(|i| seed ^ (i as u8 * 17));
                        let mut a = original;
                        let mut b = original;
                        fast.encrypt_block(&mut a).unwrap();
                        slow.encrypt_block(&mut b).unwrap();
                        assert_eq!(a, b, "encrypt, key_len {}", key_len);

                        let mut a = original;
                        let mut b = original;
                        fast.decrypt_block(&mut a).unwrap();
                        slow.decrypt_block(&mut b).unwrap();
                        assert_eq!(a, b, "decrypt, key_len {}", key_len);
                    }
                }};
            }
            match key_len {
                16 => compare!(Aes128),
                24 => compare!(Aes192),
                _ => compare!(Aes256),
            }
        }
    }

    /// The batch path must produce the same bytes as repeated single-block
    /// calls, at every length including the ones that straddle the eight-block
    /// boundary.
    /// The portable batch path against single blocks, at every length around a
    /// group boundary.
    ///
    /// `batch_matches_single_block` below uses `new`, which on a machine with
    /// AES-NI selects the hardware backend -- so on this machine it never
    /// reaches the bitsliced path at all. This one forces the portable backend,
    /// so the chunking into four-block groups, and the one to three blocks left
    /// over at the end, are exercised wherever the tests run.
    ///
    /// Zero through twelve blocks: below a group, exactly a group, a group plus
    /// a remainder of each size, and several groups.
    #[test]
    fn portable_batch_matches_single_blocks_at_every_length() {
        for key_len in [16usize, 24, 32] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 13 + 1) as u8).collect();

            macro_rules! compare {
                ($ty:ty) => {{
                    let c = <$ty>::new_portable(&key).unwrap();
                    for blocks in 0..13usize {
                        let data: Vec<u8> =
                            (0..blocks * BLOCK_LEN).map(|i| (i * 7 + 3) as u8).collect();

                        let mut batched = data.clone();
                        c.encrypt_blocks(&mut batched).unwrap();

                        let mut singly = data.clone();
                        for block in singly.chunks_exact_mut(BLOCK_LEN) {
                            c.encrypt_block(block).unwrap();
                        }
                        assert_eq!(batched, singly, "key_len {}, {} blocks", key_len, blocks);
                    }
                }};
            }
            match key_len {
                16 => compare!(Aes128),
                24 => compare!(Aes192),
                _ => compare!(Aes256),
            }
        }
    }

    #[test]
    fn batch_matches_single_block() {
        let c = Aes256::new(&[0x2bu8; 32]).unwrap();
        for blocks in 0..20usize {
            let data: Vec<u8> = (0..blocks * BLOCK_LEN).map(|i| (i * 7) as u8).collect();

            let mut batched = data.clone();
            c.encrypt_blocks(&mut batched).unwrap();

            let mut singly = data.clone();
            for block in singly.chunks_exact_mut(BLOCK_LEN) {
                c.encrypt_block(block).unwrap();
            }
            assert_eq!(batched, singly, "{blocks} blocks");
        }
    }

    #[test]
    fn backend_is_reported_consistently() {
        let c = Aes128::new(&[0u8; 16]).unwrap();
        assert_eq!(c.backend(), active_backend());
        assert_eq!(
            Aes128::new_portable(&[0u8; 16]).unwrap().backend(),
            Backend::Portable
        );
        assert_eq!(Backend::Portable.id(), "portable-constant-time");
    }

    #[test]
    fn self_tests_pass() {
        Aes128::self_test().unwrap();
        Aes192::self_test().unwrap();
        Aes256::self_test().unwrap();
    }
}
