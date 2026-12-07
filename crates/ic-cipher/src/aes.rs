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
    // its output rather than duplicating the expansion. On AES-NI only its
    // S-box comes from the hardware; see `portable::Schedule`.
    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    if aesni_available() {
        // The schedule's S-box is `AESENCLAST` on an `xmm` register, so the
        // key's words pass through the vector registers; cleared on every
        // way out (`ic_core::vregs`). No MCDT guard: `AESENCLAST` is not on
        // Intel's list.
        let _wipe = ic_core::vregs::Wipe::new();
        // SAFETY: `aesni_available()` established the `aes` target feature,
        // which is all both calls require.
        let keys = unsafe { x86::Keys::load(&x86::expand(key)?) };
        return Ok(Keys::Aesni(keys));
    }

    let sched = portable::Schedule::expand(key)?;

    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    if armv8_aes_available() {
        // PSTATE.DIT for the kernel, which loads the round keys and derives
        // the decryption keys through `AESIMC`; see ic_core::dit.
        let _dit = ic_core::dit::Guard::enter();
        // SAFETY: `armv8_aes_available()` established the `aes` feature.
        let keys = unsafe { aarch64::Keys::load(&sched) };
        return Ok(Keys::Armv8(keys));
    }

    Ok(Keys::Portable(sched))
}

/// [`expand`] into `keys`, where they lie: the backend's schedule is written
/// in place, its variant first set to an unkeyed one if it was another.
///
/// `expand` builds the schedule in locals and returns it by value, and the
/// copies those moves make -- the round keys, the AES-NI ones twice over --
/// are left in dead frames (docs/CONSTANT_TIME.md, "Keyed in place"). Here
/// only the portable schedule the AES-NI and Armv8 loads read from is a
/// local, and it wipes itself as it drops. A key of another length is
/// refused, and `keys` is then unkeyed or as it was.
fn expand_into(keys: &mut Keys, key: &[u8]) -> Result<()> {
    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    if aesni_available() {
        // As in `expand`: the key's words pass through the vector registers,
        // cleared on every way out (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        let mut sched = portable::Schedule::zeroed();
        // SAFETY: `aesni_available()` established the `aes` target feature,
        // which is all both calls require.
        unsafe { x86::expand_into(&mut sched, key)? };
        if !matches!(keys, Keys::Aesni(_)) {
            *keys = Keys::Aesni(x86::Keys::zeroed());
        }
        if let Keys::Aesni(k) = keys {
            // SAFETY: as above.
            unsafe { k.load_into(&sched) };
        }
        return Ok(());
    }

    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    if armv8_aes_available() {
        let mut sched = portable::Schedule::zeroed();
        sched.expand_into(key)?;
        // PSTATE.DIT for the kernel, as in `expand`; see ic_core::dit.
        let _dit = ic_core::dit::Guard::enter();
        if !matches!(keys, Keys::Armv8(_)) {
            *keys = Keys::Armv8(aarch64::Keys::zeroed());
        }
        if let Keys::Armv8(k) = keys {
            // SAFETY: `armv8_aes_available()` established the `aes` feature.
            unsafe { k.load_into(&sched) };
        }
        return Ok(());
    }

    if !matches!(keys, Keys::Portable(_)) {
        *keys = Keys::Portable(portable::Schedule::zeroed());
    }
    // Irrefutable where the portable schedule is the only backend.
    #[allow(irrefutable_let_patterns)]
    if let Keys::Portable(sched) = keys {
        sched.expand_into(key)?;
    }
    Ok(())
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
            Keys::Aesni(k) => {
                // The kernel leaves round keys and blocks in the vector
                // registers; cleared after it (`ic_core::vregs`).
                let _wipe = ic_core::vregs::Wipe::new();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { x86::encrypt_blocks(k, data) }
            }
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
            Keys::Aesni(k) => {
                // Round keys and blocks left in the vector registers are
                // cleared after the kernel (`ic_core::vregs`).
                let _wipe = ic_core::vregs::Wipe::new();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { x86::decrypt_blocks(k, data) }
            }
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
            // Round keys and blocks left in the vector registers are
            // cleared after the kernel, on every way out (`ic_core::vregs`).
            let _wipe = ic_core::vregs::Wipe::new();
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
            // Round keys and blocks left in the vector registers by the
            // VAES and AES-NI kernels are cleared after both, on every way
            // out (`ic_core::vregs`).
            let _wipe = ic_core::vregs::Wipe::new();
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
            // Round keys and blocks left in the vector registers are
            // cleared after the kernel, on every way out (`ic_core::vregs`).
            let _wipe = ic_core::vregs::Wipe::new();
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

    /// Counter mode with `next` as the increment, off AES-NI: the counter
    /// blocks go through `encrypt_blocks` eight at a time, which on the
    /// portable backend is the bitsliced path.
    fn ctr_xor_with(
        &self,
        counter: &mut [u8; BLOCK_LEN],
        data: &mut [u8],
        next: impl Fn(&mut [u8; BLOCK_LEN]),
    ) -> Result<()> {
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

    /// SP 800-38A CTR: the whole counter block big-endian.
    fn ctr_be_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            // Round keys, counters and keystream left in the vector
            // registers by either kernel are cleared after both, on every
            // way out (`ic_core::vregs`).
            let _wipe = ic_core::vregs::Wipe::new();
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            let data = if data.len() >= vaes::GROUP {
                let done = vaes::ctr_be(k, counter, data);
                &mut data[done..]
            } else {
                data
            };
            // SAFETY: this variant is only constructed after a feature check.
            unsafe { x86::ctr_be_xor(k, counter, data) };
            return Ok(());
        }
        self.ctr_xor_with(counter, data, |c| {
            *c = u128::from_be_bytes(*c).wrapping_add(1).to_be_bytes();
        })
    }

    /// AES-GCM-SIV's counter: the first 32 bits little-endian, wrapping.
    #[cfg_attr(ic_approved_only, allow(dead_code))]
    fn ctr_le32_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let Keys::Aesni(k) = self {
            // As in `ctr_be_xor`.
            let _wipe = ic_core::vregs::Wipe::new();
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            let data = if data.len() >= vaes::GROUP {
                let done = vaes::ctr_le32(k, counter, data);
                &mut data[done..]
            } else {
                data
            };
            // SAFETY: this variant is only constructed after a feature check.
            unsafe { x86::ctr_le32_xor(k, counter, data) };
            return Ok(());
        }
        self.ctr_xor_with(counter, data, |c| {
            let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        })
    }

    /// XTS over whole blocks from the enciphered tweak `tweak`, which ends
    /// as the tweak of the next block; see `crate::xts`.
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
            // Round keys and blocks left in the vector registers by the
            // VAES and AES-NI kernels are cleared after both, on every way
            // out (`ic_core::vregs`).
            let _wipe = ic_core::vregs::Wipe::new();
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

            /// An instance holding no key, for storage that
            /// [`Self::key_in_place`] then keys where it lies: every round
            /// key zero. Never used to encrypt.
            pub(crate) const fn unkeyed() -> Self {
                Self(Keys::Portable(portable::Schedule::zeroed()))
            }

            /// Key this instance with `key` where it lies, on the backend
            /// `new` would choose, replacing whatever key it held. `new`
            /// returns its schedule by value, and the copy that leaves is in
            /// a dead frame (docs/CONSTANT_TIME.md, "Keyed in place"). A key
            /// of another length is refused, and the instance is then unkeyed
            /// or as it was.
            pub(crate) fn key_in_place(&mut self, key: &[u8]) -> Result<()> {
                ensure!(key.len() == $keylen, InvalidLength, $id);
                expand_into(&mut self.0, key)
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
                    // Round keys, offsets and the checksum left in the vector
                    // registers are cleared after the kernel, on every way
                    // out, the `?` included (`ic_core::vregs`).
                    let _wipe = ic_core::vregs::Wipe::new();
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
                    // Round keys and keystream left in the vector registers
                    // are cleared after the kernel (`ic_core::vregs`).
                    let _wipe = ic_core::vregs::Wipe::new();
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

    /// The AES-NI mode kernels -- batch decryption, CBC both ways, CBC-MAC
    /// (CMAC, CCM and SIV's), counter mode, XTS, OCB3 -- and POLYVAL on
    /// `PCLMULQDQ` (through AES-GCM-SIV, whose key H is secret) leave nothing
    /// in the vector registers but their outputs (`ic_core::vregs`), and take
    /// no MCDT guard: nothing they run is on Intel's list. Every path is read
    /// before the test fails.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_aesni_mode_paths_leave_no_vector_residue() {
        use ic_core::traits::Aead;
        if !std::arch::is_x86_feature_detected!("aes") || !ic_core::cpu::has_ghash_clmul() {
            println!("no AES-NI or PCLMULQDQ; the mode paths were not exercised");
            return;
        }
        std::thread_local! {
            static OUT: core::cell::RefCell<[u8; 256]> = const { core::cell::RefCell::new([0; 256]) };
        }
        fn put(data: &[u8], tag: &[u8]) {
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o.fill(0);
                o[..data.len()].copy_from_slice(data);
                o[data.len()..data.len() + tag.len()].copy_from_slice(tag);
            });
        }
        fn cipher() -> Aes256 {
            <Aes256 as BlockCipher>::new(&[7u8; 32]).unwrap()
        }
        // Key setup alone: the schedule's S-box is `AESENCLAST`, and AES-GCM
        // builds the powers of its secret H with `PCLMULQDQ`. The output is
        // the key object, which the compiled code moves by value through
        // vector registers (`memcpy`) after any clear inside setup can run,
        // so its bytes are allowed, as every test here allows its outputs;
        // what may not remain is anything else the setup computed.
        std::thread_local! {
            static OBJECT: core::cell::RefCell<std::vec::Vec<u8>> = const { core::cell::RefCell::new(std::vec::Vec::new()) };
        }
        fn keep<T>(object: &T) {
            // SAFETY: reads the bytes of a live value, as bytes to compare
            // against and nothing else.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (object as *const T).cast::<u8>(),
                    core::mem::size_of::<T>(),
                )
            };
            OBJECT.with(|o| {
                let mut o = o.borrow_mut();
                o.clear();
                o.extend_from_slice(bytes);
            });
        }
        extern "sysv64" fn key_setup(_: *mut ()) {
            let c = cipher();
            keep(&c);
            put(&[], &[]);
        }
        extern "sysv64" fn gcm_key_setup(_: *mut ()) {
            let c = crate::Aes256Gcm::new(&[7u8; 32]).unwrap();
            keep(&c);
            put(&[], &[]);
        }
        extern "sysv64" fn decrypt(_: *mut ()) {
            let mut data = [0x5au8; 160];
            cipher().decrypt_blocks(&mut data).unwrap();
            put(&data, &[]);
        }
        extern "sysv64" fn cbc_enc(_: *mut ()) {
            let mut data = [0x5au8; 160];
            crate::modes::cbc_encrypt(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(&data, &[]);
        }
        extern "sysv64" fn cbc_dec(_: *mut ()) {
            let mut data = [0x5au8; 160];
            crate::modes::cbc_decrypt(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(&data, &[]);
        }
        extern "sysv64" fn cbc_mac(_: *mut ()) {
            let mut chain = [0u8; 16];
            cipher().cbc_mac_blocks(&mut chain, &[0x5au8; 160]).unwrap();
            put(&chain, &[]);
        }
        extern "sysv64" fn ctr(_: *mut ()) {
            let mut data = [0x5au8; 200];
            crate::modes::ctr_xor(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(&data, &[]);
        }
        extern "sysv64" fn xts(_: *mut ()) {
            let mut data = [0x5au8; 160];
            // Two different halves: XTS refuses a key whose halves match.
            let mut key = [9u8; 64];
            key[32..].fill(0x2b);
            crate::Aes256Xts::new(&key)
                .unwrap()
                .encrypt(&[1u8; 16], &mut data)
                .unwrap();
            put(&data, &[]);
        }
        // OCB3, POLYVAL and AES-GCM-SIV are compiled out of FIPS approved
        // mode (`--cfg ic_approved_only`).
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn ocb(_: *mut ()) {
            let mut data = [0x5au8; 160];
            let mut tag = [0u8; 16];
            crate::Aes256Ocb3::new(&[7u8; 32])
                .unwrap()
                .seal_detached(&[1u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            put(&data, &tag);
        }
        // POLYVAL alone: in AES-GCM-SIV the counter-mode pass after it
        // clears the registers too, which would hide a missing clear here.
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn polyval(_: *mut ()) {
            let mut p = crate::polyval::Polyval::new([0x6du8; 16]);
            p.update_padded(&[0x5au8; 200]);
            put(&p.finish(), &[]);
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn gcm_siv(_: *mut ()) {
            let mut data = [0x5au8; 160];
            let mut tag = [0u8; 16];
            crate::Aes256GcmSiv::new(&[7u8; 32])
                .unwrap()
                .seal_detached(&[1u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            put(&data, &tag);
        }
        let mut left = std::vec::Vec::new();
        // Reserved before the probe, so that no allocation happens inside it.
        OBJECT.with(|o| o.borrow_mut().reserve(4096));
        #[allow(unused_mut)]
        let mut operations = std::vec![
            (
                "aes-256 key setup",
                key_setup as extern "sysv64" fn(*mut ()),
            ),
            ("aes-256-gcm key setup (H powers)", gcm_key_setup),
            ("decrypt_blocks", decrypt),
            ("cbc_encrypt", cbc_enc),
            ("cbc_decrypt", cbc_dec),
            ("cbc_mac_blocks", cbc_mac),
            ("ctr_xor", ctr),
            ("xts", xts),
        ];
        #[cfg(not(ic_approved_only))]
        operations.extend([
            ("ocb3 seal", ocb as extern "sysv64" fn(*mut ())),
            ("polyval", polyval),
            ("gcm-siv seal", gcm_siv),
        ]);
        for (name, run) in operations {
            let before = ic_core::mcdt::taken();
            let Some(regs) = ic_core::vregs::residue_after(run, core::ptr::null_mut()) else {
                return;
            };
            assert_eq!(ic_core::mcdt::taken(), before, "{name}: MCDT guards taken");
            let out = OUT.with(|o| *o.borrow());
            let object = OBJECT.with(|o| o.borrow().clone());
            OBJECT.with(|o| o.borrow_mut().clear());
            let stray = ic_core::vregs::stray_words(&regs, &[&out, &object]);
            if !stray.is_empty() {
                left.push(std::format!("{name} left in vector registers: {stray:x?}"));
            }
        }
        assert!(
            left.is_empty(),
            "{}",
            left.join(
                "
"
            )
        );
    }

    /// The 512-bit VAES and VPCLMULQDQ mode kernels (`modes_x86_asm`) --
    /// counter mode with both counters, XTS each way, CBC decryption, POLYVAL
    /// -- leave nothing in the vector registers but their outputs
    /// (`ic_core::vregs`), and take no MCDT guard: VAES and VPCLMULQDQ are
    /// not on Intel's list. Each input is two 512-byte groups and nine
    /// blocks, so the wide kernel, the AES-NI kernel after it and the glue
    /// between them all run under the dispatcher's one clear; POLYVAL's
    /// input also makes its lazily computed powers and tables.
    ///
    /// The keys are set up and the inputs written before each probe, and
    /// the outputs stay where the operation wrote them: a copy of a
    /// kilobyte after it would go through the C runtime's `memcpy`, whose
    /// AVX path ends in `VZEROUPPER` and would hide anything the kernels
    /// left in the upper halves (and its tail copy can rotate the last bytes
    /// of a buffer together with one 32 bytes earlier into one word, which
    /// no 8-byte window of the output matches).
    ///
    /// Partial last blocks too: CTR's tail and XTS's ciphertext stealing
    /// (1168 + 5 and 1168 + 17 bytes), and opening, where the tag check
    /// follows the last kernel, for AES-GCM-SIV, CCM, AES-SIV and OCB3. The
    /// plaintext there is a pattern with no repeat within 256 bytes, so a
    /// stray byte can be placed. Every path is read before the test fails.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_vaes_mode_paths_leave_no_vector_residue() {
        use ic_core::traits::Aead;
        if !aesni_available() || !vaes::available() {
            println!("no VAES with AVX-512; the 512-bit mode paths were not exercised");
            return;
        }
        // Two groups, eight blocks and a block: the 512-bit kernel, then
        // POLYVAL's eight-block kernel, then single blocks.
        const LEN: usize = 2 * vaes::GROUP + 9 * BLOCK_LEN;
        struct Io {
            aes: Aes256,
            xts: crate::Aes256Xts,
            #[cfg(not(ic_approved_only))]
            siv: crate::Aes256GcmSiv,
            data: [u8; LEN],
            tag: [u8; 16],
            tail: [u8; LEN + 17],
            n: usize,
            ccm: crate::Aes256Ccm,
            #[cfg(not(ic_approved_only))]
            aes_siv: crate::AesSiv512,
            #[cfg(not(ic_approved_only))]
            ocb: crate::Aes256Ocb3,
        }
        fn io(ctx: *mut ()) -> &'static mut Io {
            // SAFETY: every probe below is passed a pointer to the live `Io`
            // of the loop that calls it, and nothing else holds it then.
            unsafe { &mut *ctx.cast::<Io>() }
        }
        extern "sysv64" fn cbc_dec(ctx: *mut ()) {
            let io = io(ctx);
            crate::modes::cbc_decrypt(&io.aes, &[3u8; 16], &mut io.data).unwrap();
        }
        extern "sysv64" fn ctr(ctx: *mut ()) {
            let io = io(ctx);
            crate::modes::ctr_xor(&io.aes, &[3u8; 16], &mut io.data).unwrap();
        }
        extern "sysv64" fn xts_enc(ctx: *mut ()) {
            let io = io(ctx);
            io.xts.encrypt(&[1u8; 16], &mut io.data).unwrap();
        }
        extern "sysv64" fn xts_dec(ctx: *mut ()) {
            let io = io(ctx);
            io.xts.decrypt(&[1u8; 16], &mut io.data).unwrap();
        }
        // Opening, where the tag check after the last kernel is the end of
        // the operation: CCM's CBC-MAC, AES-SIV's S2V, OCB3's checksum.
        extern "sysv64" fn ccm_open(ctx: *mut ()) {
            let io = io(ctx);
            let (n, tag) = (io.n, io.tag);
            io.ccm
                .open_detached(&[1u8; 12], b"aad", &mut io.tail[..n], &tag)
                .unwrap();
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn aes_siv_open(ctx: *mut ()) {
            let io = io(ctx);
            let (n, tag) = (io.n, io.tag);
            io.aes_siv
                .open_detached(&[1u8; 16], b"aad", &mut io.tail[..n], &tag)
                .unwrap();
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn ocb_open(ctx: *mut ()) {
            let io = io(ctx);
            let (n, tag) = (io.n, io.tag);
            io.ocb
                .open_detached(&[1u8; 12], b"aad", &mut io.tail[..n], &tag)
                .unwrap();
        }
        extern "sysv64" fn ctr_tail(ctx: *mut ()) {
            let io = io(ctx);
            crate::modes::ctr_xor(&io.aes, &[3u8; 16], &mut io.tail[..io.n]).unwrap();
        }
        extern "sysv64" fn xts_enc_tail(ctx: *mut ()) {
            let io = io(ctx);
            io.xts.encrypt(&[1u8; 16], &mut io.tail[..io.n]).unwrap();
        }
        extern "sysv64" fn xts_dec_tail(ctx: *mut ()) {
            let io = io(ctx);
            io.xts.decrypt(&[1u8; 16], &mut io.tail[..io.n]).unwrap();
        }
        // POLYVAL alone, as in the AES-NI test, and AES-GCM-SIV each way
        // (counter mode on its little-endian counter); compiled out of FIPS
        // approved mode (`--cfg ic_approved_only`).
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn polyval(ctx: *mut ()) {
            let io = io(ctx);
            let mut p = crate::polyval::Polyval::new([0x6du8; 16]);
            p.update_padded(&io.data);
            io.tag = p.finish();
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn siv_seal(ctx: *mut ()) {
            let io = io(ctx);
            io.siv
                .seal_detached(&[1u8; 12], b"aad", &mut io.data, &mut io.tag)
                .unwrap();
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn siv_open(ctx: *mut ()) {
            let io = io(ctx);
            io.siv
                .open_detached(&[1u8; 12], b"aad", &mut io.data, &io.tag)
                .unwrap();
        }
        let mut key = [9u8; 64];
        // Two different halves: XTS refuses a key whose halves match.
        key[32..].fill(0x2b);
        let mut io = Io {
            aes: <Aes256 as BlockCipher>::new(&[7u8; 32]).unwrap(),
            xts: crate::Aes256Xts::new(&key).unwrap(),
            #[cfg(not(ic_approved_only))]
            siv: crate::Aes256GcmSiv::new(&[7u8; 32]).unwrap(),
            data: [0; LEN],
            tag: [0; 16],
            tail: [0; LEN + 17],
            n: 0,
            ccm: crate::Aes256Ccm::new(&[7u8; 32]).unwrap(),
            #[cfg(not(ic_approved_only))]
            aes_siv: crate::AesSiv512::new(&[0x33u8; 64]).unwrap(),
            #[cfg(not(ic_approved_only))]
            ocb: crate::Aes256Ocb3::new(&[7u8; 32]).unwrap(),
        };
        type Prepare = fn(&mut Io);
        fn plain(io: &mut Io) {
            io.data.fill(0x5a);
            io.tag.fill(0);
            for (i, b) in io.tail.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(29) ^ 0xc5;
            }
            io.n = 0;
        }
        fn tail5(io: &mut Io) {
            plain(io);
            io.n = LEN + 5;
        }
        fn tail17(io: &mut Io) {
            plain(io);
            io.n = LEN + 17;
        }
        fn ccm_sealed(io: &mut Io) {
            tail5(io);
            let n = io.n;
            io.ccm
                .seal_detached(&[1u8; 12], b"aad", &mut io.tail[..n], &mut io.tag)
                .unwrap();
        }
        #[allow(unused_mut)]
        let mut operations: std::vec::Vec<(&str, extern "sysv64" fn(*mut ()), Prepare)> = std::vec![
            ("vaes cbc_decrypt", cbc_dec, plain),
            ("vaes ctr_xor", ctr, plain),
            ("vaes xts encrypt", xts_enc, plain),
            ("vaes xts decrypt", xts_dec, plain),
            ("ctr_xor, partial last block", ctr_tail, tail5),
            ("xts encrypt, ciphertext stealing", xts_enc_tail, tail17),
            ("xts decrypt, ciphertext stealing", xts_dec_tail, tail17),
            ("ccm open, partial last block", ccm_open, ccm_sealed),
        ];
        #[cfg(not(ic_approved_only))]
        {
            fn aes_siv_sealed(io: &mut Io) {
                tail5(io);
                let n = io.n;
                io.aes_siv
                    .seal_detached(&[1u8; 16], b"aad", &mut io.tail[..n], &mut io.tag)
                    .unwrap();
            }
            fn ocb_sealed(io: &mut Io) {
                tail5(io);
                let n = io.n;
                io.ocb
                    .seal_detached(&[1u8; 12], b"aad", &mut io.tail[..n], &mut io.tag)
                    .unwrap();
            }
            fn sealed(io: &mut Io) {
                plain(io);
                io.siv
                    .seal_detached(&[1u8; 12], b"aad", &mut io.data, &mut io.tag)
                    .unwrap();
            }
            operations.extend([
                (
                    "vpclmulqdq polyval",
                    polyval as extern "sysv64" fn(*mut ()),
                    plain as Prepare,
                ),
                ("vaes gcm-siv seal", siv_seal, plain),
                ("vaes gcm-siv open", siv_open, sealed),
                (
                    "aes-siv open, partial last block",
                    aes_siv_open,
                    aes_siv_sealed,
                ),
                ("ocb3 open, partial last block", ocb_open, ocb_sealed),
            ]);
        }
        let mut left = std::vec::Vec::new();
        for (name, run, prepare) in operations {
            prepare(&mut io);
            let before = ic_core::mcdt::taken();
            let Some(regs) = ic_core::vregs::residue_after(run, (&mut io as *mut Io).cast()) else {
                return;
            };
            assert_eq!(ic_core::mcdt::taken(), before, "{name}: MCDT guards taken");
            let stray = ic_core::vregs::stray_words(&regs, &[&io.data, &io.tag, &io.tail[..io.n]]);
            if !stray.is_empty() {
                left.push(std::format!("{name} left in vector registers: {stray:x?}"));
            }
        }
        assert!(left.is_empty(), "{}", left.join("; "));
    }

    /// AES-NI's batch and CTR kernels leave nothing in the vector registers
    /// but their output (`ic_core::vregs`), read by one asm block straight
    /// after each returns. Round keys would otherwise stay there.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_aesni_bulk_paths_leave_no_vector_residue() {
        use crate::gcm::Ctr32;
        if !aesni_available() {
            println!("no AES-NI; the bulk paths were not exercised");
            return;
        }
        std::thread_local! {
            static OUT: core::cell::RefCell<[u8; 256]> = const { core::cell::RefCell::new([0; 256]) };
        }
        extern "sysv64" fn blocks(_: *mut ()) {
            let c = Aes256::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 160];
            c.encrypt_blocks(&mut data).unwrap();
            OUT.with(|o| o.borrow_mut()[..160].copy_from_slice(&data));
        }
        extern "sysv64" fn ctr(_: *mut ()) {
            let c = Aes256::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 200];
            let mut counter = [1u8; 16];
            c.ctr32_xor(&mut counter, &mut data).unwrap();
            OUT.with(|o| {
                let mut o = o.borrow_mut();
                o[..200].copy_from_slice(&data);
                o[200..216].copy_from_slice(&counter);
            });
        }
        for (name, run) in [
            ("encrypt_blocks", blocks as extern "sysv64" fn(*mut ())),
            ("ctr32_xor", ctr),
        ] {
            let Some(regs) = ic_core::vregs::residue_after(run, core::ptr::null_mut()) else {
                return;
            };
            let out = OUT.with(|o| *o.borrow());
            let stray = ic_core::vregs::stray_words(&regs, &[&out]);
            assert!(
                stray.is_empty(),
                "{name} left in vector registers: {stray:x?}"
            );
        }
    }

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

    /// The AES-NI `SubWord` is the S-box on every byte value in every
    /// position, and the schedule built with it is the portable schedule, round
    /// key for round key, over many keys of each length.
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"))]
    #[test]
    fn hardware_sub_word_expands_every_key_as_the_portable_one_does() {
        if !aesni_available() {
            return;
        }
        for b in 0..=255u8 {
            let w = [b, b.wrapping_add(1), b.wrapping_mul(7), !b];
            // SAFETY: AES-NI was detected above.
            let got = unsafe { x86::sub_word(u32::from_le_bytes(w)) }.to_le_bytes();
            assert_eq!(got, w.map(crate::gf::sbox), "{w:02x?}");
        }
        for key_len in [16usize, 24, 32] {
            for seed in 0u32..200 {
                let key: Vec<u8> = (0..key_len)
                    .map(|i| {
                        (seed.wrapping_mul(0x9e37_79b9).rotate_left(i as u32 * 5) as u8) ^ i as u8
                    })
                    .collect();
                let want = portable::Schedule::expand(&key).unwrap();
                // SAFETY: AES-NI was detected above.
                let got = unsafe { x86::expand(&key) }.unwrap();
                assert_eq!(got.rounds, want.rounds);
                for r in 0..=want.rounds {
                    assert_eq!(
                        got.round_key(r),
                        want.round_key(r),
                        "len {key_len} seed {seed} round {r}"
                    );
                }
            }
        }
        // SAFETY: AES-NI was detected above.
        assert!(unsafe { x86::expand(&[0u8; 20]) }.is_err());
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
