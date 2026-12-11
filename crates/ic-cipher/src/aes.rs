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

// The backends are crate-private: each relies on its caller for the CPU
// feature check, the DIT guard and the register clearing that `Aes128`,
// `Aes192` and `Aes256` do around it. `ct_probes` reaches them from inside.
pub(crate) mod bitslice;
pub(crate) mod portable;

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
pub(crate) mod x86;
#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(feature = "std"),
    target_feature = "aes"
))]
#[allow(dead_code)]
pub(crate) mod x86;
// Also compiled, without `std` and without the detection that selects it, for
// `ct-probes`, so `scripts/ct-audit` can read it.
#[cfg(all(
    target_arch = "x86_64",
    not(feature = "std"),
    not(target_feature = "aes"),
    feature = "ct-probes",
    not(ic_approved_only)
))]
#[allow(dead_code)]
pub(crate) mod x86;

// Also compiled, without `std` and without the detection that selects it,
// for `ct-probes`, so `scripts/ct-audit` can read it.
#[cfg(all(
    target_arch = "aarch64",
    feature = "aarch64-crypto",
    any(feature = "std", feature = "ct-probes")
))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) mod aarch64;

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
    // AES-NI expands the key itself (`x86::Keys::expand_into`); the ARMv8
    // backend loads the portable schedule.
    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    if aesni_available() {
        // The expansion runs in the vector registers, so the key's words pass
        // through them; cleared on every way out (`ic_core::vregs`). No MCDT
        // guard: neither `AESKEYGENASSIST` nor `AESIMC` is on Intel's list.
        let _wipe = ic_core::vregs::Wipe::new();
        let mut keys = x86::Keys::zeroed();
        // SAFETY: `aesni_available()` established the `aes` target feature,
        // which is all it requires.
        unsafe { keys.expand_into(key)? };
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
/// copies those moves make are left in dead frames (docs/CONSTANT_TIME.md,
/// "Keyed in place"). Here AES-NI expands straight into `keys`, and only the
/// portable schedule the Armv8 load reads from is a local, which wipes
/// itself as it drops. A key of another length is refused, and `keys` is
/// then unkeyed or as it was.
#[cfg(all(test, not(debug_assertions), target_arch = "x86_64", feature = "std"))]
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
        if !matches!(keys, Keys::Aesni(_)) {
            *keys = Keys::Aesni(x86::Keys::zeroed());
        }
        if let Keys::Aesni(k) = keys {
            // SAFETY: `aesni_available()` established the `aes` target
            // feature, which is all it requires.
            unsafe { k.expand_into(key)? };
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

/// Encryption-only AES key schedule, for modes such as AES-GCM that never
/// invoke the inverse block cipher. On x86/x86-64 with AES-NI this omits the
/// `AESIMC` instructions, storage, return copy, and drop-time wiping of the
/// decryption round keys.
enum EncOnlyKeys {
    Portable(portable::Schedule),
    #[cfg(any(
        all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(feature = "std"),
            target_feature = "aes"
        )
    ))]
    Aesni(x86::EncKeys),
    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    Armv8(aarch64::Keys),
}

/// Forward-only AES cipher handle used inside AES-GCM.
pub(crate) struct EncCipher(EncOnlyKeys);

impl EncCipher {
    /// An unkeyed instance pre-shaped for the live backend so
    /// [`Self::key_in_place_unwiped`] writes into it without re-zeroing a
    /// different enum variant.
    #[inline]
    pub(crate) fn unkeyed() -> Self {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if aesni_available() {
            return Self(EncOnlyKeys::Aesni(x86::EncKeys::zeroed()));
        }
        Self(EncOnlyKeys::Portable(portable::Schedule::zeroed()))
    }

    /// Expand `key` into this instance in place.
    ///
    /// Does not invoke `ic_core::vregs::Wipe` itself: the AES-GCM constructor
    /// holds a single `Wipe` guard covering both key expansion and GHASH
    /// hash-key setup (and `x86_keyexp::expand*_enc` zeroes its own `xmm0..4`
    /// registers before returning).
    pub(crate) fn key_in_place_unwiped(&mut self, key: &[u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if aesni_available() {
            if !matches!(self.0, EncOnlyKeys::Aesni(_)) {
                self.0 = EncOnlyKeys::Aesni(x86::EncKeys::zeroed());
            }
            if let EncOnlyKeys::Aesni(k) = &mut self.0 {
                // SAFETY: `aesni_available()` established the `aes` target feature.
                unsafe { k.expand_into(key)? };
            }
            return Ok(());
        }

        #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
        if armv8_aes_available() {
            let mut sched = portable::Schedule::zeroed();
            sched.expand_into(key)?;
            // PSTATE.DIT for the kernel; see ic_core::dit.
            let _dit = ic_core::dit::Guard::enter();
            if !matches!(self.0, EncOnlyKeys::Armv8(_)) {
                self.0 = EncOnlyKeys::Armv8(aarch64::Keys::zeroed());
            }
            if let EncOnlyKeys::Armv8(k) = &mut self.0 {
                // SAFETY: `armv8_aes_available()` established the `aes` feature.
                unsafe { k.load_into(&sched) };
            }
            return Ok(());
        }

        if !matches!(self.0, EncOnlyKeys::Portable(_)) {
            self.0 = EncOnlyKeys::Portable(portable::Schedule::zeroed());
        }
        #[allow(irrefutable_let_patterns)]
        if let EncOnlyKeys::Portable(sched) = &mut self.0 {
            sched.expand_into(key)?;
        }
        Ok(())
    }

    /// The AES-NI encryption round keys, when that is the live backend.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[inline]
    pub(crate) fn aesni_enc_keys(&self) -> Option<&x86::EncKeys> {
        match &self.0 {
            EncOnlyKeys::Aesni(k) => Some(k),
            _ => None,
        }
    }
}

impl crate::gcm::GcmCipher for EncCipher {
    #[inline]
    fn gcm_encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        match &self.0 {
            EncOnlyKeys::Portable(s) => portable::encrypt_block(s, block),
            #[cfg(any(
                all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
                all(
                    any(target_arch = "x86", target_arch = "x86_64"),
                    not(feature = "std"),
                    target_feature = "aes"
                )
            ))]
            EncOnlyKeys::Aesni(k) => {
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { x86::encrypt_block_enc(k, block) }
            }
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            EncOnlyKeys::Armv8(k) => {
                // PSTATE.DIT for the kernel; see ic_core::dit.
                let _dit = ic_core::dit::Guard::enter();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { aarch64::encrypt_block(k, block) }
            }
        }
    }

    #[inline]
    fn gcm_encrypt_blocks(&self, data: &mut [u8]) -> Result<()> {
        match &self.0 {
            EncOnlyKeys::Portable(s) => {
                ensure!(
                    data.len().is_multiple_of(BLOCK_LEN),
                    InvalidLength,
                    "aes batch must be block-aligned"
                );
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
            EncOnlyKeys::Aesni(k) => {
                let _wipe = ic_core::vregs::Wipe::new();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { x86::encrypt_blocks_enc(k, data) }
            }
            #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
            EncOnlyKeys::Armv8(k) => {
                // PSTATE.DIT for the kernel; see ic_core::dit.
                let _dit = ic_core::dit::Guard::enter();
                // SAFETY: this variant is only constructed after a feature check.
                unsafe { aarch64::encrypt_blocks(k, data) }
            }
        }
    }

    fn gcm_ctr32_xor(&self, counter: &mut [u8; BLOCK_LEN], data: &mut [u8]) -> Result<()> {
        #[cfg(any(
            all(any(target_arch = "x86", target_arch = "x86_64"), feature = "std"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                not(feature = "std"),
                target_feature = "aes"
            )
        ))]
        if let EncOnlyKeys::Aesni(keys) = &self.0 {
            let _wipe = ic_core::vregs::Wipe::new();
            // SAFETY: this variant is only constructed after a feature check.
            unsafe { x86::ctr32_xor_enc(keys, counter, data) };
            return Ok(());
        }
        crate::gcm::ctr32_xor_generic(self, counter, data)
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

            /// The AES-NI round keys, when that is the live backend: used in
            /// tests to cross-check `gcm_x86` and dead-stack residue.
            #[cfg(all(test, target_arch = "x86_64", feature = "std"))]
            #[allow(dead_code)]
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
            #[cfg(all(test, not(debug_assertions), target_arch = "x86_64", feature = "std"))]
            pub(crate) const fn unkeyed() -> Self {
                Self(Keys::Portable(portable::Schedule::zeroed()))
            }

            /// Key this instance with `key` where it lies, on the backend
            /// `new` would choose, replacing whatever key it held. `new`
            /// returns its schedule by value, and the copy that leaves is in
            /// a dead frame (docs/CONSTANT_TIME.md, "Keyed in place"). A key
            /// of another length is refused, and the instance is then unkeyed
            /// or as it was.
            #[cfg(all(test, not(debug_assertions), target_arch = "x86_64", feature = "std"))]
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
        // Pass output buffers via `residue_after`'s `ctx` pointer rather than
        // `std::thread_local!`: on Android API 21, emulated TLS runs
        // `pthread_getspecific` (and on first touch, bionic's allocator) after
        // the crypto call, dirtying `xmm1..xmm3` after `vregs::Wipe` ran.
        struct Capture {
            out: [u8; 256],
            object: std::vec::Vec<u8>,
        }
        fn put(cap: &mut Capture, data: &[u8], tag: &[u8]) {
            cap.out.fill(0);
            cap.out[..data.len()].copy_from_slice(data);
            cap.out[data.len()..data.len() + tag.len()].copy_from_slice(tag);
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
        fn keep<T>(cap: &mut Capture, object: &T) {
            // SAFETY: reads the bytes of a live value, as bytes to compare
            // against and nothing else.
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    (object as *const T).cast::<u8>(),
                    core::mem::size_of::<T>(),
                )
            };
            cap.object.clear();
            cap.object.extend_from_slice(bytes);
        }
        extern "sysv64" fn key_setup(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let c = cipher();
            keep(cap, &c);
            put(cap, &[], &[]);
        }
        extern "sysv64" fn gcm_key_setup(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let c = crate::Aes256Gcm::new(&[7u8; 32]).unwrap();
            keep(cap, &c);
            put(cap, &[], &[]);
        }
        extern "sysv64" fn decrypt(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            cipher().decrypt_blocks(&mut data).unwrap();
            put(cap, &data, &[]);
        }
        extern "sysv64" fn cbc_enc(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            crate::modes::cbc_encrypt(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(cap, &data, &[]);
        }
        extern "sysv64" fn cbc_dec(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            crate::modes::cbc_decrypt(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(cap, &data, &[]);
        }
        extern "sysv64" fn cbc_mac(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut chain = [0u8; 16];
            cipher().cbc_mac_blocks(&mut chain, &[0x5au8; 160]).unwrap();
            put(cap, &chain, &[]);
        }
        extern "sysv64" fn ctr(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 200];
            crate::modes::ctr_xor(&cipher(), &[3u8; 16], &mut data).unwrap();
            put(cap, &data, &[]);
        }
        extern "sysv64" fn xts(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            // Two different halves: XTS refuses a key whose halves match.
            let mut key = [9u8; 64];
            key[32..].fill(0x2b);
            crate::Aes256Xts::new(&key)
                .unwrap()
                .encrypt(&[1u8; 16], &mut data)
                .unwrap();
            put(cap, &data, &[]);
        }
        // OCB3, POLYVAL and AES-GCM-SIV are compiled out of FIPS approved
        // mode (`--cfg ic_approved_only`).
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn ocb(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            let mut tag = [0u8; 16];
            crate::Aes256Ocb3::new(&[7u8; 32])
                .unwrap()
                .seal_detached(&[1u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            put(cap, &data, &tag);
        }
        // POLYVAL alone: in AES-GCM-SIV the counter-mode pass after it
        // clears the registers too, which would hide a missing clear here.
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn polyval(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut p = crate::polyval::Polyval::new([0x6du8; 16]);
            p.update_padded(&[0x5au8; 200]);
            put(cap, &p.finish(), &[]);
        }
        #[cfg(not(ic_approved_only))]
        extern "sysv64" fn gcm_siv(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut Capture` passed to `residue_after`.
            let cap = unsafe { &mut *ctx.cast::<Capture>() };
            let mut data = [0x5au8; 160];
            let mut tag = [0u8; 16];
            crate::Aes256GcmSiv::new(&[7u8; 32])
                .unwrap()
                .seal_detached(&[1u8; 12], b"aad", &mut data, &mut tag)
                .unwrap();
            put(cap, &data, &tag);
        }
        let mut left = std::vec::Vec::new();
        // Reserved before the probe, so that no allocation happens inside it.
        let mut cap = Capture {
            out: [0u8; 256],
            object: std::vec::Vec::with_capacity(4096),
        };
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
            cap.out.fill(0);
            cap.object.clear();
            let before = ic_core::mcdt::taken();
            let Some(regs) = ic_core::vregs::residue_after(run, (&mut cap as *mut Capture).cast())
            else {
                return;
            };
            assert_eq!(ic_core::mcdt::taken(), before, "{name}: MCDT guards taken");
            let stray = ic_core::vregs::stray_words(&regs, &[&cap.out, &cap.object]);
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
        extern "sysv64" fn blocks(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut [u8; 256]` passed to `residue_after`.
            let out = unsafe { &mut *ctx.cast::<[u8; 256]>() };
            let c = Aes256::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 160];
            c.encrypt_blocks(&mut data).unwrap();
            out[..160].copy_from_slice(&data);
        }
        extern "sysv64" fn ctr(ctx: *mut ()) {
            // SAFETY: `ctx` is `&mut [u8; 256]` passed to `residue_after`.
            let out = unsafe { &mut *ctx.cast::<[u8; 256]>() };
            let c = Aes256::new(&[7u8; 32]).unwrap();
            let mut data = [0x5au8; 200];
            let mut counter = [1u8; 16];
            c.ctr32_xor(&mut counter, &mut data).unwrap();
            out[..200].copy_from_slice(&data);
            out[200..216].copy_from_slice(&counter);
        }
        for (name, run) in [
            ("encrypt_blocks", blocks as extern "sysv64" fn(*mut ())),
            ("ctr32_xor", ctr),
        ] {
            let mut out = [0u8; 256];
            let Some(regs) =
                ic_core::vregs::residue_after(run, (&mut out as *mut [u8; 256]).cast())
            else {
                return;
            };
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

    // FIPS 197 (updated 2023, NIST.FIPS.197-upd1), Appendix A, "Key
    // Expansion Examples": `w[i]` for every `i` of A.1 (AES-128), A.2
    // (AES-192) and A.3 (AES-256), each table's last column, transcribed
    // from the standard's text. The cipher key is `w[0..Nk]`; a word's first
    // byte is its most significant, as the standard writes them.
    pub(crate) const FIPS197_A1_W: [u32; 44] = [
        0x2b7e1516, 0x28aed2a6, 0xabf71588, 0x09cf4f3c, 0xa0fafe17, 0x88542cb1, 0x23a33939,
        0x2a6c7605, 0xf2c295f2, 0x7a96b943, 0x5935807a, 0x7359f67f, 0x3d80477d, 0x4716fe3e,
        0x1e237e44, 0x6d7a883b, 0xef44a541, 0xa8525b7f, 0xb671253b, 0xdb0bad00, 0xd4d1c6f8,
        0x7c839d87, 0xcaf2b8bc, 0x11f915bc, 0x6d88a37a, 0x110b3efd, 0xdbf98641, 0xca0093fd,
        0x4e54f70e, 0x5f5fc9f3, 0x84a64fb2, 0x4ea6dc4f, 0xead27321, 0xb58dbad2, 0x312bf560,
        0x7f8d292f, 0xac7766f3, 0x19fadc21, 0x28d12941, 0x575c006e, 0xd014f9a8, 0xc9ee2589,
        0xe13f0cc8, 0xb6630ca6,
    ];
    pub(crate) const FIPS197_A2_W: [u32; 52] = [
        0x8e73b0f7, 0xda0e6452, 0xc810f32b, 0x809079e5, 0x62f8ead2, 0x522c6b7b, 0xfe0c91f7,
        0x2402f5a5, 0xec12068e, 0x6c827f6b, 0x0e7a95b9, 0x5c56fec2, 0x4db7b4bd, 0x69b54118,
        0x85a74796, 0xe92538fd, 0xe75fad44, 0xbb095386, 0x485af057, 0x21efb14f, 0xa448f6d9,
        0x4d6dce24, 0xaa326360, 0x113b30e6, 0xa25e7ed5, 0x83b1cf9a, 0x27f93943, 0x6a94f767,
        0xc0a69407, 0xd19da4e1, 0xec1786eb, 0x6fa64971, 0x485f7032, 0x22cb8755, 0xe26d1352,
        0x33f0b7b3, 0x40beeb28, 0x2f18a259, 0x6747d26b, 0x458c553e, 0xa7e1466c, 0x9411f1df,
        0x821f750a, 0xad07d753, 0xca400538, 0x8fcc5006, 0x282d166a, 0xbc3ce7b5, 0xe98ba06f,
        0x448c773c, 0x8ecc7204, 0x01002202,
    ];
    pub(crate) const FIPS197_A3_W: [u32; 60] = [
        0x603deb10, 0x15ca71be, 0x2b73aef0, 0x857d7781, 0x1f352c07, 0x3b6108d7, 0x2d9810a3,
        0x0914dff4, 0x9ba35411, 0x8e6925af, 0xa51a8b5f, 0x2067fcde, 0xa8b09c1a, 0x93d194cd,
        0xbe49846e, 0xb75d5b9a, 0xd59aecb8, 0x5bf3c917, 0xfee94248, 0xde8ebe96, 0xb5a9328a,
        0x2678a647, 0x98312229, 0x2f6c79b3, 0x812c81ad, 0xdadf48ba, 0x24360af2, 0xfab8b464,
        0x98c5bfc9, 0xbebd198e, 0x268c3ba7, 0x09e04214, 0x68007bac, 0xb2df3316, 0x96e939e4,
        0x6c518d80, 0xc814e204, 0x76a9fb8a, 0x5025c02d, 0x59c58239, 0xde136967, 0x6ccc5a71,
        0xfa256395, 0x9674ee15, 0x5886ca5d, 0x2e2f31d7, 0x7e0af1fa, 0x27cf73c3, 0x749c47ab,
        0x18501dda, 0xe2757e4f, 0x7401905a, 0xcafaaae3, 0xe4d59b34, 0x9adf6ace, 0xbd10190d,
        0xfe4890d1, 0xe6188d0b, 0x046df344, 0x706c631e,
    ];

    /// The three Appendix A expansions: `w`, whose length gives the key's.
    pub(crate) fn fips197_appendix_a() -> [&'static [u32]; 3] {
        [&FIPS197_A1_W, &FIPS197_A2_W, &FIPS197_A3_W]
    }

    /// An Appendix A expansion's key length in words, `Nk`, and its round
    /// count, `Nr`: `4 * (Nr + 1)` words in all, and `Nr = Nk + 6`.
    pub(crate) fn nk_nr(w: &[u32]) -> (usize, usize) {
        let nr = w.len() / 4 - 1;
        (nr - 6, nr)
    }

    /// The portable schedule is FIPS 197 Appendix A's, every word of all
    /// three examples. The AES-NI expansion is held to the same words in
    /// `x86::tests`.
    #[test]
    fn fips197_appendix_a_key_expansion() {
        for w in fips197_appendix_a() {
            let (nk, nr) = nk_nr(w);
            let key: Vec<u8> = w[..nk].iter().flat_map(|x| x.to_be_bytes()).collect();
            let sched = portable::Schedule::expand(&key).unwrap();
            assert_eq!(sched.rounds, nr);
            for (i, want) in w.iter().enumerate() {
                assert_eq!(
                    sched.round_key(i / 4)[i % 4 * 4..][..4],
                    want.to_be_bytes(),
                    "Nk {nk}, w[{i}]"
                );
            }
        }
    }

    /// No eight-byte run of any round key, of the encryption keys or the
    /// inverse cipher's, in either byte order, is left in the dead stack
    /// below keying AES-128, -192 or -256 in place on AES-NI, or AES-GCM
    /// through `new_in`: the expansion runs in registers and writes only
    /// `Keys` (`x86_keyexp.rs`). Each is keyed twice, the second time over
    /// the first key's round keys. Optimised builds only: unoptimised, every
    /// local is a stack slot of its own. The images are taken as in
    /// `gcm::tests::filling_the_powers_leaves_none_of_them_in_dead_stack`.
    #[cfg(all(not(debug_assertions), target_arch = "x86_64", feature = "std"))]
    #[test]
    fn keying_in_place_leaves_no_round_key_in_dead_stack() {
        use core::arch::x86_64::__m128i;
        use std::hint::black_box;
        const REGION: usize = 32 * 1024;
        #[inline(never)]
        fn paint() {
            let mut b = [0xA5u8; REGION + 4096];
            black_box(&mut b);
        }
        #[inline(never)]
        fn here() -> usize {
            let m = 0u8;
            black_box(&m) as *const u8 as usize
        }
        #[inline(never)]
        fn call(f: &mut dyn FnMut()) {
            f();
        }
        #[inline(never)]
        fn image(f: &mut dyn FnMut()) -> std::vec::Vec<u8> {
            let mut out = std::vec![0u8; REGION];
            let top = here();
            paint();
            call(f);
            for (i, o) in out.iter_mut().enumerate() {
                // SAFETY: below this frame, inside what `paint` wrote, so
                // mapped and readable; nothing else writes it meanwhile.
                *o = unsafe { core::ptr::read_volatile((top - REGION + i) as *const u8) };
            }
            out
        }
        /// Every round key, both schedules, as bytes.
        fn round_keys(keys: &x86::Keys) -> std::vec::Vec<[u8; 16]> {
            let (enc, rounds) = keys.enc_round_keys();
            let (dec, _) = keys.dec_round_keys();
            enc[..=rounds]
                .iter()
                .chain(&dec[..=rounds])
                // SAFETY: `__m128i` and `[u8; 16]` are the same size, and
                // every bit pattern is a valid `[u8; 16]`.
                .map(|k| unsafe { core::mem::transmute::<__m128i, [u8; 16]>(*k) })
                .collect()
        }
        fn hit(keys: &[[u8; 16]], img: &[u8]) -> bool {
            keys.iter().any(|k| {
                let mut r = *k;
                r.reverse();
                [k, &r]
                    .iter()
                    .any(|v| v.windows(8).any(|run| img.windows(8).any(|w| w == run)))
            })
        }
        fn run() -> std::vec::Vec<std::string::String> {
            use ic_core::traits::Aead;
            let mut left = std::vec::Vec::new();
            macro_rules! cipher {
                ($ty:ty, $len:literal) => {{
                    // On the heap, so that no copy of the key or the round
                    // keys is the test's own.
                    // Written where they lie: built in a local and boxed,
                    // a key was left in a dead frame of the test's own.
                    let keys: std::vec::Vec<std::boxed::Box<[u8; $len]>> = [0x3cu8, 0xc5]
                        .iter()
                        .map(|b| {
                            let mut k = std::boxed::Box::new([0u8; $len]);
                            for (i, x) in k.iter_mut().enumerate() {
                                *x = b.wrapping_add((i as u8).wrapping_mul(29));
                            }
                            black_box(k)
                        })
                        .collect();
                    let mut c = std::boxed::Box::new(<$ty>::unkeyed());
                    for (n, key) in keys.iter().enumerate() {
                        // The keys' bytes, built above, may still be in this
                        // frame's vector registers, and on Windows x64 a
                        // callee saves xmm6..xmm15 in its frame: the test's
                        // copy, not the library's.
                        ic_core::vregs::clear();
                        let img = image(&mut || c.key_in_place(&key[..]).unwrap());
                        let Some(k) = c.aesni_keys() else { return left };
                        if hit(&round_keys(k), &img) {
                            left.push(std::format!("{}, key {n}", stringify!($ty)));
                        }
                    }
                }};
            }
            cipher!(Aes128, 16);
            cipher!(Aes192, 24);
            cipher!(Aes256, 32);
            let mut key = std::boxed::Box::new([0u8; 32]);
            for (i, x) in key.iter_mut().enumerate() {
                *x = 0x6e ^ (i as u8).wrapping_mul(53);
            }
            let key = black_box(key);
            let mut slot = None;
            ic_core::vregs::clear();
            let img = image(&mut || {
                crate::Aes256Gcm::new_in(&mut slot, &key[..]).unwrap();
            });
            let c = Aes256::new(&key[..]).unwrap();
            if let Some(k) = c.aesni_keys() {
                if hit(&round_keys(k), &img) {
                    left.push("Aes256Gcm::new_in".into());
                }
            }
            left
        }
        let left = std::thread::Builder::new()
            .stack_size(4 << 20)
            .spawn(run)
            .unwrap()
            .join()
            .unwrap();
        assert!(
            left.is_empty(),
            "a round key was left in dead stack: {left:?}"
        );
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
