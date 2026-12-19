//! FIPS 180-4 SHA-2 family.
//!
//! Two cores (32-bit and 64-bit) are shared by six published output variants,
//! which differ only in their initial hash value and truncation length.

//! Indexed loops over fixed-size limb and word arrays are used throughout; they
//! mirror the index algebra in the specifications these routines implement, so
//! `needless_range_loop` is allowed rather than obscuring the correspondence.
#![allow(clippy::needless_range_loop)]

use ic_core::traits::internal::Digest;
use ic_core::traits::{Algorithm, SelfTest};
use ic_core::{ensure, Result, Zeroize};

// SHA-NI, where the CPU has it. Only under `std`, because the detection does:
// a `no_std` build has no way to ask, and guessing wrong is an illegal
// instruction rather than a wrong answer. Also compiled, without `std` and
// without the detection, for `ct-probes`, so `scripts/ct-audit` can read the
// HMAC compositions.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
mod x86;

// SHA-512's schedule, four words at a time. Same reasoning as `x86`: only
// under `std`, because the detection needs it.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
mod avx2_512;

// SHA-512 two blocks at a time: both schedules in `ymm` registers, `W + K`
// stored, the rounds scalar with BMI2. For runs of two blocks or more.
#[cfg(all(target_arch = "x86_64", any(feature = "std", feature = "ct-probes")))]
#[cfg_attr(not(feature = "std"), allow(dead_code))]
mod avx2_512x2;

// The guard the SHA-NI short paths hold their padded tails and pads in, so
// that the wipe is their `Drop` and cannot be skipped by a return.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
mod scratch;
#[cfg(all(target_arch = "x86_64", feature = "std"))]
use scratch::Scratch;

// The ARMv8 SHA-256 and SHA-512 instructions, behind the off-by-default
// `aarch64-crypto` feature and runtime detection. See `sha2::aarch64`. Also
// compiled, without `std` and without the detection, for `ct-probes`, so
// `scripts/ct-audit` can read the kernels.
#[cfg(all(
    target_arch = "aarch64",
    feature = "aarch64-crypto",
    any(feature = "std", feature = "ct-probes")
))]
mod aarch64;

/// The ARMv8 SHA-256 and SHA-512 kernels, and on x86-64 HMAC-SHA256's SHA-NI
/// compositions, for `scripts/ct-audit` to inspect after LTO. Not API, not
/// covered by semver; behind the `ct-probes` feature. Never executed by the
/// audit: compiled to be read.
#[cfg(all(
    feature = "ct-probes",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", feature = "aarch64-crypto")
    )
))]
#[doc(hidden)]
#[allow(missing_docs)]
pub mod ct_probes {
    /// SHA-512's compression on AVX2, of one block: what HMAC-SHA512, HKDF and
    /// Ed25519's nonce hash put secrets through.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    pub unsafe fn sha512_avx2_compress(h: &mut [u64; 8], w: &mut [u64; 80], block: &[u8; 128]) {
        // SAFETY: as the caller guarantees, and `block` is 128 bytes.
        unsafe { super::avx2_512::compress(h, w, block) }
    }

    /// The same compression compiled with BMI1 and BMI2, which is the one
    /// that runs where the CPU has them.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,bmi1,bmi2")]
    pub unsafe fn sha512_avx2_bmi2_compress(
        h: &mut [u64; 8],
        w: &mut [u64; 80],
        block: &[u8; 128],
    ) {
        // SAFETY: as the caller guarantees, and `block` is 128 bytes.
        unsafe { super::avx2_512::compress_bmi2(h, w, block) }
    }

    /// SHA-512's compression of two blocks at once, both schedules in `ymm`
    /// registers and `W + K` stored and wiped, which is what runs over a run
    /// of two blocks or more where the CPU has AVX2, BMI1 and BMI2.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,bmi1,bmi2")]
    pub unsafe fn sha512_avx2_bmi2_compress2(h: &mut [u64; 8], blocks: &[u8; 256]) {
        // SAFETY: as the caller guarantees; two whole blocks.
        unsafe { super::avx2_512x2::compress_pair_bmi2(h, blocks) }
    }

    /// One-shot SHA-512 over a fixed 64-byte message on AVX2+BMI2: in-register
    /// tail padding and single-block register-ring compression.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,bmi1,bmi2")]
    pub unsafe fn sha512_digest_bmi2(h: &mut [u64; 8], data: &[u8; 64]) {
        // SAFETY: as the caller guarantees.
        unsafe { super::avx2_512x2::digest_bmi2(h, data) }
    }

    /// One-shot HMAC-SHA-512 over a fixed 64-byte message on AVX2+BMI2: pairs
    /// `ipad` with the in-register padded tail block, runs `hmac_outer_bmi2`
    /// deriving `opad` from `ipad` in registers and `outer_block_1` straight
    /// from `inner_h`, and wipes the shared `W + K` area.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,bmi1,bmi2")]
    pub unsafe fn hmac_sha512_one_shot_bmi2(
        inner_h: &mut [u64; 8],
        outer_h: &mut [u64; 8],
        ipad: &[u8; 128],
        data: &[u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { super::avx2_512x2::hmac_one_shot_bmi2::<64>(inner_h, outer_h, ipad, data) }
    }

    /// Incremental HMAC-SHA-512 finalization over a fixed 64-byte buffered
    /// tail on AVX2+BMI2: in-register tail padding, register-ring compression
    /// on the inner tail, `outer_block_1` straight from `inner_h`, and
    /// register-ring compression on the outer state.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, BMI1 and BMI2.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,bmi1,bmi2")]
    pub unsafe fn hmac_sha512_finish_bmi2(
        inner_h: &mut [u64; 8],
        tail: &[u8; 64],
        total_len: u64,
        outer_h: &mut [u64; 8],
    ) {
        // SAFETY: as the caller guarantees; `tail.len() == 64 < 128`.
        unsafe {
            super::avx2_512x2::hmac_finish_bmi2::<64>(inner_h, tail, u128::from(total_len), outer_h)
        }
    }

    /// HMAC-SHA256's two key-pad compressions, the outer pad made from the
    /// inner in registers.
    ///
    /// # Safety
    ///
    /// The CPU must have SHA-NI and SSE4.1.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn hmac_sha256_pads(inner: &mut [u32; 8], outer: &mut [u32; 8], ipad: &[u8; 64]) {
        // SAFETY: as the caller guarantees.
        unsafe { super::x86::compress_pads(inner, outer, ipad) }
    }

    /// HMAC-SHA256's end over one whole block of message and one padding
    /// block, then the outer block from the inner digest in registers.
    ///
    /// # Safety
    ///
    /// The CPU must have SHA-NI and SSE4.1.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn hmac_sha256_tail(
        inner: &[u32; 8],
        block: &[u8; 64],
        tail: &[u8; 64],
        outer: &mut [u32; 8],
    ) {
        // SAFETY: as the caller guarantees; both are one whole block.
        unsafe { super::x86::hmac_tail(inner, block, tail, outer) }
    }

    /// SHA-256 compression over a fixed four blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have the SHA-256 instructions.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,sha2")]
    pub unsafe fn sha256_armv8_compress(state: &mut [u32; 8], blocks: &[u8; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { super::aarch64::compress256(state, blocks) }
    }

    /// SHA-512 compression over a fixed two blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have the SHA-512 instructions.
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,sha3")]
    pub unsafe fn sha512_armv8_compress(state: &mut [u64; 8], blocks: &[u8; 256]) {
        // SAFETY: as the caller guarantees.
        unsafe { super::aarch64::compress512(state, blocks) }
    }
}

// The block structure the ARMv8 backend and its model share, and the model,
// which runs on every host so the structure is checked where the instructions
// cannot run.
#[cfg(test)]
mod armv8_model;
#[cfg(any(
    test,
    all(
        target_arch = "aarch64",
        feature = "aarch64-crypto",
        any(feature = "std", feature = "ct-probes")
    )
))]
mod armv8_rounds;

/// Whether this CPU has AVX2, asked once.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
pub(crate) fn avx2() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let have = std::is_x86_feature_detected!("avx2");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

/// Whether this CPU has AVX2, BMI1 and BMI2, for
/// [`avx2_512::compress_bmi2`]. Asked once.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn avx2_bmi() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let have = std::is_x86_feature_detected!("avx2")
                && std::is_x86_feature_detected!("bmi1")
                && std::is_x86_feature_detected!("bmi2");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

/// Whether this CPU has the instructions [`x86::compress`] needs.
///
/// Asked once. `is_x86_feature_detected!` is not free, and SHA-256 is called
/// often enough on small inputs that paying for the query per block would show
/// up in exactly the workloads this is meant to help.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn sha_ni() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    // 0 not yet asked, 1 yes, 2 no.
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let have = std::is_x86_feature_detected!("sha")
                && std::is_x86_feature_detected!("sse2")
                && std::is_x86_feature_detected!("ssse3")
                && std::is_x86_feature_detected!("sse4.1");
            CACHED.store(u8::from(!have) + 1, Ordering::Relaxed);
            have
        }
    }
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// The shared 32-bit SHA-2 compression core (SHA-224 / SHA-256).
#[derive(Clone)]
struct Core256 {
    h: [u32; 8],
    buf: [u8; 64],
    buffered: usize,
    len: u64,
}

impl Drop for Core256 {
    /// Wipe the chaining state and the buffered block.
    ///
    /// A hash is not a secret, but this state is not only used for hashing:
    /// `Hmac<D>` holds two of these with the key already absorbed into them,
    /// so the ipad and opad states are key-derived material. Putting the wipe
    /// here rather than on `Hmac` means every consumer inherits it through
    /// ordinary field drop, with no `Zeroize` bound threaded through the
    /// `Digest` trait and no chance of a new wrapper forgetting.
    fn drop(&mut self) {
        self.h.zeroize();
        self.buf.zeroize();
        self.buffered = 0;
        self.len = 0;
    }
}

impl Core256 {
    const fn new(iv: [u32; 8]) -> Self {
        Self {
            h: iv,
            buf: [0u8; 64],
            buffered: 0,
            len: 0,
        }
    }

    fn compress(&mut self, block: &[u8]) {
        Self::compress_h(&mut self.h, block);
    }

    /// The portable round function on the chaining value `h` alone, so that
    /// a block in the state's own buffer can be compressed where it is,
    /// rather than copied out to a local first to free the borrow.
    fn compress_h(h: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let upd = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(upd[i]);
        }
        w.zeroize();
    }

    /// Compress a whole number of blocks, using the hardware path when there
    /// is one.
    ///
    /// Taking a run rather than a block at a time is the point: the SHA-NI
    /// backend shuffles the state into and out of its register layout once per
    /// call, so feeding it one block at a time would pay that on every block.
    fn compress_blocks(&mut self, data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(64));
        if data.is_empty() {
            return;
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if sha_ni() {
            // SAFETY: `sha_ni()` is exactly the feature test this requires, and
            // the length is a multiple of the block size by the assertion above.
            unsafe { x86::compress(&mut self.h, data) };
            return;
        }
        #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
        if aarch64::sha256_available() {
            // PSTATE.DIT for the kernel; see ic_core::dit.
            let _dit = ic_core::dit::Guard::enter();
            // SAFETY: `sha256_available()` is exactly the feature test this
            // requires, and the length is a whole number of blocks.
            unsafe { aarch64::compress256(&mut self.h, data) };
            return;
        }
        for block in data.chunks_exact(64) {
            self.compress(block);
        }
    }

    /// Compress the buffered block in place.
    ///
    /// Every backend takes the chaining value and the block as separate
    /// fields, so the block is never copied out of the state. The portable
    /// path used to copy it to a local first, and that copy, which holds the
    /// end of the message (for HMAC's outer hash, the inner digest), was
    /// left in the dead frame (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and
    /// HPKE residue").
    fn compress_buffer(&mut self) {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if sha_ni() {
            // SAFETY: `sha_ni()` is exactly the feature test this requires, and
            // the buffer is one whole block.
            unsafe { x86::compress(&mut self.h, &self.buf) };
            return;
        }
        #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
        if aarch64::sha256_available() {
            // PSTATE.DIT for the kernel; see ic_core::dit.
            let _dit = ic_core::dit::Guard::enter();
            // SAFETY: as above; the buffer is one whole block.
            unsafe { aarch64::compress256(&mut self.h, &self.buf) };
            return;
        }
        Self::compress_h(&mut self.h, &self.buf);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let need = 64 - self.buffered;
            let take = core::cmp::min(need, data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 64 {
                // The whole input fit in the partial block; nothing to compress.
                return;
            }
            // Through the dispatcher, not `compress`: that is the portable
            // round function, and calling it here sent every block assembled
            // in the buffer -- the tail of any message not a multiple of 64
            // bytes, and every final padding block -- past SHA-NI. Short
            // messages are mostly such blocks, so a 200-byte hash ran at a
            // third of the bulk rate and HMAC, which finishes two hashes per
            // tag, at about a quarter of what SHA-NI allows.
            self.compress_buffer();
            self.buffered = 0;
        }
        let whole = data.len() - data.len() % 64;
        self.compress_blocks(&data[..whole]);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    /// Finish, and write the digest's first `out.len()` bytes (at most 32)
    /// into `out`, big-endian, straight from the chaining value.
    ///
    /// Through `&mut self`, not by value: a state moved into a finalizer can
    /// be copied on the way, and nothing drops the copy left behind. The
    /// state is spent afterwards; its owner's drop wipes it.
    fn finalize_into(&mut self, out: &mut [u8]) {
        let bit_len = self.len.wrapping_mul(8);
        // The padding is written into the block buffer where it goes, rather
        // than assembled in a buffer of its own and fed through `update`: the
        // 0x80, zeros to byte 56, and the length, with one extra block when
        // fewer than nine bytes are left. Short messages -- every HMAC tag
        // finishes two -- spent a fair part of their time in that detour.
        let n = self.buffered;
        self.buf[n] = 0x80;
        self.buf[n + 1..].fill(0);
        if n >= 56 {
            self.compress_buffer();
            self.buf = [0u8; 64];
        }
        self.buf[56..].copy_from_slice(&bit_len.to_be_bytes());
        self.compress_buffer();
        // The digest goes from `h` to `out` with no copy of `h` between:
        // returned by value, `h` was a local in two frames that nothing
        // wiped. `h` and `buf` are wiped by `Drop` when the owner drops the
        // state. They used to be wiped here as well, so every hash wiped its
        // state twice; HMAC finishes two hashes per tag, so that was four
        // wipes of 96 bytes where two do the same job.
        be32_into(&self.h, out);
        scrub_conversion();
    }
}

// Unoptimised, `to_be_bytes` and the functions it calls are not inlined, and
// each conversion leaves the bytes it made in temporaries and dead frames:
// after a finalizer, the digest's last word. Without `std`, where nothing
// else scrubs the stack, that was the last eight bytes of HKDF-SHA-384's
// final block of output, wherever no later frame happened to land on them
// (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue"). The temporaries
// were in the finalizer's own frame, beyond the reach of a scrub it runs,
// so the finalizers convert in `be32_into` and `be64_into`, which are not
// inlined there, and then scrub the stack below them. Writing the bytes by
// shifting instead only left the whole word in a spill slot. Optimised, the
// conversions are inlined to byte swaps and no scrub is compiled.

/// The words' bytes, most significant first, into `out`, as many as it
/// holds (a truncated digest takes fewer). See above.
#[cfg_attr(debug_assertions, inline(never))]
#[cfg_attr(not(debug_assertions), inline(always))]
fn be32_into(words: &[u32], out: &mut [u8]) {
    for (o, w) in out.chunks_mut(4).zip(words) {
        o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
    }
}

/// As [`be32_into`], for 64-bit words.
#[cfg_attr(debug_assertions, inline(never))]
#[cfg_attr(not(debug_assertions), inline(always))]
fn be64_into(words: &[u64], out: &mut [u8]) {
    for (o, w) in out.chunks_mut(8).zip(words) {
        o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
    }
}

/// Unoptimised, clear the stack a conversion just used. See above.
#[inline(always)]
fn scrub_conversion() {
    #[cfg(debug_assertions)]
    ic_core::stack_scrub::<1024>();
}

/// The padded final block or two of a SHA-256 message: `rest`, the bytes
/// after its last whole block, then `0x80`, zeros and the length in bits of
/// the whole message, `total` bytes, into the front of `out`. Returns how
/// many bytes that is, 64 or 128.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline(always)]
fn pad256(rest: &[u8], total: u64, out: &mut [u8; 128]) -> usize {
    debug_assert!(rest.len() < 64);
    out[..rest.len()].copy_from_slice(rest);
    out[rest.len()] = 0x80;
    let end = if rest.len() < 56 { 64 } else { 128 };
    out[end - 8..end].copy_from_slice(&total.wrapping_mul(8).to_be_bytes());
    end
}

/// SHA-256's starting value, FIPS 180-4 section 5.3.3.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
const IV256: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// HMAC-SHA256 (FIPS 198-1) of `data` under `key`, in one pass on SHA-NI, or
/// `None` where this CPU has no SHA-NI or the key is longer than a block --
/// the caller then takes the generic path, which gives the same tag. Not API:
/// `ic_mac::HmacSha256::mac` calls it.
///
/// Three calls into the SHA-NI code where the generic path makes six: the two
/// key-pad blocks together, as two independent chains the CPU overlaps; and
/// the message's blocks, its padding, and the outer block -- which is the
/// inner digest, so it goes from registers into the outer compression without
/// being stored or swapped to bytes and back.
///
/// The padded key, both chaining values and the message's padded tail are
/// wiped before it returns.
#[doc(hidden)]
pub fn hmac_sha256_one_shot(key: &[u8], data: &[u8]) -> Option<[u8; 32]> {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if key.len() <= 64 && sha_ni() {
        let mut ipad = Scratch::new([0x36u8; 64]);
        for (p, k) in ipad.iter_mut().zip(key) {
            *p ^= k;
        }
        let mut inner = Scratch::new(IV256);
        let mut outer = Scratch::new(IV256);
        // SAFETY: `sha_ni()` is the feature test these require.
        unsafe { x86::compress_pads(&mut inner, &mut outer, &ipad) };

        let whole = data.len() - data.len() % 64;
        let mut tail = Scratch::new([0u8; 128]);
        // The inner hash's message is the 64-byte pad, then `data`.
        let end = pad256(&data[whole..], 64 + data.len() as u64, &mut tail);
        // SAFETY: as above; both lengths are whole blocks.
        unsafe { x86::hmac_tail(&inner, &data[..whole], &tail[..end], &mut outer) };

        let mut tag = [0u8; 32];
        for (t, w) in tag.chunks_exact_mut(4).zip(*outer) {
            t.copy_from_slice(&w.to_be_bytes());
        }
        // `ipad`, `tail`, `inner` and `outer` are wiped as they drop here.
        return Some(tag);
    }
    let _ = (key, data);
    None
}

/// HMAC-SHA256's tag from its two keyed states, `inner` having absorbed the
/// message, on SHA-NI; or `None` where the CPU has no SHA-NI or `outer` is
/// not a state that has absorbed exactly one block, the outer pad -- the
/// caller then finishes the generic way, which gives the same tag. Not API:
/// `ic_mac::HmacSha256`'s `finalize` calls it, as HKDF's expansion does once
/// per block of output.
///
/// The inner hash's padding and the outer block are one call, the outer block
/// built from the inner digest in registers ([`hmac_sha256_one_shot`] has the
/// same end). The states themselves are the caller's, and wiped when it drops
/// them; the padded tail and the outer chaining value copied here are wiped
/// before this returns.
#[doc(hidden)]
pub fn hmac_sha256_finish(inner: &Sha256, outer: &Sha256) -> Option<[u8; 32]> {
    let mut tag = [0u8; 32];
    if hmac_sha256_finish_into(inner, outer, &mut tag) {
        let out = Some(tag);
        // This frame's copy; the caller has its own.
        tag.zeroize();
        return out;
    }
    None
}

/// [`hmac_sha256_finish`], the tag written into `out`, which must be 32
/// bytes, rather than returned: `false`, having written nothing, where that
/// returns `None` or `out` is another length. Not API: `ic_mac::HmacSha256`
/// finishes through it into its caller's buffer. Returned in an `Option`,
/// the tag -- for HKDF a block of output -- was copied through the frames
/// that passed it on, and left there (docs/CONSTANT_TIME.md, "Keyed in
/// place").
#[doc(hidden)]
pub fn hmac_sha256_finish_into(inner: &Sha256, outer: &Sha256, out: &mut [u8]) -> bool {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if out.len() == 32 && outer.0.buffered == 0 && outer.0.len == 64 && sha_ni() {
        let core = &inner.0;
        let mut tail = Scratch::new([0u8; 128]);
        let end = pad256(&core.buf[..core.buffered], core.len, &mut tail);
        let mut h = Scratch::new(outer.0.h);
        // SAFETY: `sha_ni()` is the feature test this requires; there are no
        // whole blocks, and the tail is one or two.
        unsafe { x86::hmac_tail(&core.h, &[], &tail[..end], &mut h) };
        for (t, w) in out.chunks_exact_mut(4).zip(h.iter()) {
            t.copy_from_slice(&w.to_be_bytes());
        }
        // `tail` and `h` are wiped as they drop here.
        return true;
    }
    let _ = (inner, outer, out);
    false
}

/// PBKDF2-HMAC-SHA256's iterations after the first (RFC 8018 section 5.2),
/// on SHA-NI, from the two keyed states: `rounds` times, `U = HMAC(P, U)`
/// and `acc ^= U`. Returns `false`, having changed nothing, where the CPU
/// has no SHA-NI or either state is not one that has absorbed exactly one
/// block, its pad; the caller then iterates the generic way, which gives the
/// same result. Not API: `ic_kdf::pbkdf2` calls it through `ic_mac`.
///
/// Each iteration is one call of the HMAC end [`hmac_sha256_finish`] makes,
/// on a block built once: `U` is always 32 bytes, so the inner hash's last
/// block is `U`, `0x80`, zeros and the length 768 bits every time, and only
/// `U` is rewritten. Through the generic path each iteration also cloned
/// both keyed states, buffered `U`, padded it into a fresh buffer, and
/// wiped the clones and the buffer. The block, which holds `U`, and the
/// chaining value are wiped before this returns.
#[doc(hidden)]
#[must_use]
pub fn pbkdf2_hmac_sha256_iterate(
    inner: &Sha256,
    outer: &Sha256,
    u: &mut [u8; 32],
    acc: &mut [u8; 32],
    rounds: u32,
) -> bool {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    if inner.0.buffered == 0
        && inner.0.len == 64
        && outer.0.buffered == 0
        && outer.0.len == 64
        && sha_ni()
    {
        // `U`, then FIPS 180-4's padding of a 96-byte message: the pad block
        // came first.
        let mut block = Scratch::new([0u8; 64]);
        block[32] = 0x80;
        block[56..].copy_from_slice(&((64u64 + 32) * 8).to_be_bytes());
        let mut h = Scratch::new([0u32; 8]);
        for _ in 0..rounds {
            block[..32].copy_from_slice(u);
            *h = outer.0.h;
            // SAFETY: `sha_ni()` is the feature test this requires; there are
            // no whole blocks, and the tail is one.
            unsafe { x86::hmac_tail(&inner.0.h, &[], &block[..], &mut h) };
            for (t, w) in u.chunks_exact_mut(4).zip(h.iter()) {
                t.copy_from_slice(&w.to_be_bytes());
            }
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        // `block` and `h` are wiped as they drop here.
        return true;
    }
    let _ = (inner, outer, u, acc, rounds);
    false
}

/// The shared 64-bit SHA-2 compression core (SHA-384 / SHA-512 / SHA-512-t).
#[derive(Clone)]
struct Core512 {
    h: [u64; 8],
    buf: [u8; 128],
    buffered: usize,
    len: u128,
    /// The message schedule, kept here rather than built on the stack.
    ///
    /// It lives in the struct so that wiping it costs once per hash instead of
    /// once per block. `Zeroize` writes element by element through
    /// `write_volatile`, which is what makes the wipe non-elidable and also
    /// what makes it expensive: eighty volatile stores cannot be merged into a
    /// `memset` or vectorised, and measured in isolation they were 159ns of a
    /// 258ns block -- 62% of SHA-512's compression spent clearing the schedule
    /// rather than computing it. `what_the_schedule_wipe_costs` is that
    /// measurement.
    ///
    /// The schedule is still wiped, on drop, beside `h` and `buf`. What
    /// changes is how often. Wiping after every block bought nothing that
    /// survived the block anyway: the next block immediately overwrites the
    /// whole array, and the material it is derived from is in the caller's
    /// input buffer, which this library neither owns nor clears.
    w: [u64; 80],
}

impl Drop for Core512 {
    /// Wipe the chaining state, the buffered block and the schedule. See
    /// [`Core256`].
    ///
    /// The schedule is wiped here rather than in `finalize`, which consumes
    /// the state and so runs this anyway: a finalized state is wiped once, as
    /// before, and one dropped unfinalized is wiped at all. That case matters
    /// for HMAC, whose keyed states compress the padded key on construction,
    /// leaving its first sixteen words, the key XOR ipad or opad, in `w`.
    fn drop(&mut self) {
        self.h.zeroize();
        self.buf.zeroize();
        self.w.zeroize();
        #[cfg(test)]
        tests::SCHEDULE_AT_DROP.with(|c| c.set(Some(self.w.iter().all(|x| *x == 0))));
        self.buffered = 0;
        self.len = 0;
    }
}

/// SHA-512's compression, and what has already been tried on it.
///
/// It runs about 1.5 times behind RustCrypto's, which has an AVX2 backend for
/// the message schedule. There is no SHA-512 instruction on x86 the way there
/// is for SHA-256, so the portable path below is what runs.
///
/// What closed the gap from 1.76x was not an optimisation of the arithmetic at
/// all: 62% of the compression was the per-block `zeroize` of the schedule,
/// whose volatile writes cannot be merged into a `memset`. The schedule now
/// lives in the struct and is wiped once per hash. See the note on `w`.
///
/// The remaining gap is not scalar slack, and it is worth saying why before
/// anyone looks for some. At 715 MiB/s this compresses a block in about 180ns,
/// which on this machine is roughly 2900 instructions in 600 cycles: close to
/// five per cycle, near what a four-wide core can retire. RustCrypto's 1070
/// MiB/s would need better than seven per cycle for the same instruction count,
/// which is not possible -- so they are executing fewer instructions, not
/// scheduling the same ones better. `sha2 0.10.9` has an AVX2 SHA-512 backend
/// in `sha512/x86.rs`, selected by runtime detection; that is the difference.
/// Matching it means writing one, not tuning this.
///
/// Two source-level optimisations were measured and reverted, and are recorded
/// so they are not tried a third time:
///
/// - **A rolling sixteen-word schedule window** instead of the eighty-word
///   array. The array is 640 bytes cleared per 128-byte block, five bytes wiped
///   per byte hashed, which looks like the cost. A controlled A/B showed it
///   *slower*: 640 bytes sits in L1, and the modulo indexing defeats whatever
///   unrolling the flat array was getting.
/// - **Unrolling the round loop by eight**, naming the working variables in
///   rotation so the eight moves per round disappear. No measurable change in
///   either direction; LLVM already renames and unrolls this shape.
///
/// Both failed the same way: the waste was visible in the source and absent
/// from the object code. What did pay elsewhere in this workspace was work the
/// compiler cannot do -- breaking a serial dependency chain, selecting a
/// hardware instruction, changing the algorithm. The remaining gap here is the
/// vectorised schedule, and even that addresses only the third or so of the
/// work the schedule represents, since the rounds are inherently serial.
///
/// Since then (2026-12-07): the AVX2 kernel is also compiled with BMI1 and
/// BMI2 (`avx2_512::compress_bmi2`), for `rorx` and `andn`, which took about
/// a tenth off a block. Two more changes were tried on that build and
/// measured, in one process, alternating, on a loaded Zen 5 with every core's
/// sibling busy, and are not in it: unrolling all eighty rounds, which took
/// the loop's spills from forty to twenty-four and changed nothing measurable;
/// and reordering the round so that `h + K + W` and `Ch` are summed before
/// `Sigma1` joins, which shortens the chain from `e` to the next `e` from
/// seven instructions to four (LLVM puts the constant last, after `Sigma1`)
/// and also changed nothing measurable. On a core shared with another thread
/// the rounds are limited by how many instructions they issue, not by that
/// chain. verified-garbage, about 1.3 times faster per block on the same
/// machine, issues fewer: OpenSSL's arrangement, the schedule of two blocks at
/// once in `ymm` registers, `W + K` stored for the rounds, and the second
/// block's rounds with no vector work at all. That is a different kernel.
///
/// It is now `avx2_512x2::compress2_bmi2`, which runs over every run of two
/// blocks or more where the CPU has AVX2, BMI1 and BMI2, leaving an odd block
/// over to the kernel above. Its module records what its rounds needed and
/// the AVX-512VL schedule that measured as parity.
impl Core512 {
    const fn new(iv: [u64; 8]) -> Self {
        Self {
            h: iv,
            buf: [0u8; 128],
            buffered: 0,
            len: 0,
            w: [0u64; 80],
        }
    }

    fn compress(&mut self, block: &[u8]) {
        Self::compress_hw(&mut self.h, &mut self.w, block);
    }

    /// One block's compression on the chaining value and the schedule
    /// alone, so that a block in the state's own buffer can be compressed
    /// where it is, rather than copied out to a local first to free the
    /// borrow: that copy held the end of the message (for HMAC's outer hash,
    /// the inner digest), and was left in the dead frame.
    fn compress_hw(h: &mut [u64; 8], w: &mut [u64; 80], block: &[u8]) {
        // The ARMv8 instructions do the whole compression, schedule and rounds
        // alike, so that backend shares nothing below.
        #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
        if aarch64::sha512_available() {
            // PSTATE.DIT for the kernel; see ic_core::dit.
            let _dit = ic_core::dit::Guard::enter();
            // SAFETY: `sha512_available()` is the feature test this requires,
            // and `block` is one block by `update`'s chunking.
            unsafe { aarch64::compress512(h, block) };
            return;
        }
        // The schedule is about a third of the work and is the only part with
        // anything to run in parallel; the rounds are a chain. So the backends
        // differ in how `w` is filled and share everything after it.
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if avx2_bmi() {
            // SAFETY: `avx2_bmi()` is the feature test this requires, and
            // `block` is one block by `update`'s chunking.
            unsafe { avx2_512::compress_bmi2(h, w, block) };
            return;
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if avx2() {
            // SAFETY: `avx2()` is the feature test this requires, and `block`
            // is one block by `update`'s chunking.
            unsafe { avx2_512::compress(h, w, block) };
            return;
        }
        Self::schedule(w, block);
        Self::rounds(h, w);
    }

    /// Compress a whole number of blocks.
    ///
    /// A run rather than a block at a time so the ARMv8 backend moves the
    /// state into its registers once per call, not once per block.
    fn compress_blocks(&mut self, data: &[u8]) {
        debug_assert!(data.len().is_multiple_of(128));
        #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
        if aarch64::sha512_available() {
            // PSTATE.DIT for the kernel; see ic_core::dit.
            let _dit = ic_core::dit::Guard::enter();
            // SAFETY: `sha512_available()` is the feature test this requires,
            // and the length is a whole number of blocks.
            unsafe { aarch64::compress512(&mut self.h, data) };
            return;
        }
        let data = Self::compress_pairs(&mut self.h, data);
        for block in data.chunks_exact(128) {
            self.compress(block);
        }
    }

    /// Compress as many whole pairs of blocks from the front of `data` as the
    /// two-block kernel can take, where the CPU has it, and return the rest.
    /// Elsewhere this compresses nothing and returns all of `data`.
    #[cfg_attr(
        not(all(target_arch = "x86_64", feature = "std")),
        allow(unused_variables)
    )]
    fn compress_pairs<'a>(h: &mut [u64; 8], data: &'a [u8]) -> &'a [u8] {
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        if data.len() >= 256 && avx2_bmi() {
            let pairs = data.len() - data.len() % 256;
            // SAFETY: `avx2_bmi()` is the feature test this requires, and
            // `pairs` is a whole number of pairs of blocks.
            unsafe { avx2_512x2::compress2_bmi2(h, &data[..pairs]) };
            return &data[pairs..];
        }
        data
    }

    /// Build the message schedule.
    ///
    /// The AVX2 backend does not call this -- it interleaves the same steps
    /// into its round loop, which is the whole reason it is faster -- but it is
    /// checked against that backend word for word.
    fn schedule(w: &mut [u64; 80], block: &[u8]) {
        for i in 0..16 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&block[i * 8..i * 8 + 8]);
            w[i] = u64::from_be_bytes(b);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
    }

    /// The eighty rounds.
    fn rounds(h: &mut [u64; 8], w: &[u64; 80]) {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let upd = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(upd[i]);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u128);
        if self.buffered > 0 {
            let need = 128 - self.buffered;
            let take = core::cmp::min(need, data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 128 {
                // The whole input fit in the partial block; nothing to compress.
                return;
            }
            Self::compress_hw(&mut self.h, &mut self.w, &self.buf);
            self.buffered = 0;
        }
        let whole = data.len() - data.len() % 128;
        self.compress_blocks(&data[..whole]);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    /// Finish, and write the digest's first `out.len()` bytes (at most 64)
    /// into `out`, big-endian, straight from the chaining value.
    ///
    /// Through `&mut self`, not by value, and the padding written into the
    /// block buffer where it goes, as [`Core256::finalize_into`] does. This
    /// used to take the state by value, pad through `update` (which copied
    /// the block out of `buf` to compress it), and return a copy of `h`;
    /// the moved state, the block and the copy were each left in a dead
    /// frame, and HMAC-SHA-384's tag and inner digest with them
    /// (docs/CONSTANT_TIME.md, "HMAC, SHA-2 and HPKE residue"). The state
    /// is spent afterwards; its owner's drop wipes `h`, `buf` and `w`.
    fn finalize_into(&mut self, out: &mut [u8]) {
        let bit_len = self.len.wrapping_mul(8);
        let n = self.buffered;
        self.buf[n] = 0x80;
        self.buf[n + 1..].fill(0);
        if n >= 112 {
            Self::compress_hw(&mut self.h, &mut self.w, &self.buf);
            self.buf.fill(0);
        }
        self.buf[112..].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress_hw(&mut self.h, &mut self.w, &self.buf);
        be64_into(&self.h, out);
        scrub_conversion();
    }

    /// The chaining value after all of `data`, padded, from the starting
    /// value in `h`: the whole blocks straight from `data`, and the padded
    /// tail from a buffer of its own. (SHA-256's, `x86::digest`, builds its
    /// tail in registers instead.)
    ///
    /// `update` and `finalize` copy a short message into `buf`, build the
    /// padding in a second buffer, copy the block out of `buf` again to
    /// compress it, and wipe `buf` and `h` once in `finalize` and again on
    /// drop. Skipping that took a 64-byte SHA-512 from about 245 ns to about
    /// 220 ns (medians of alternating runs on a loaded machine), around a
    /// compression of about 155.
    ///
    /// No `Core512` either: this used to run on one, for its chaining value
    /// and schedule, and so zeroed its 128-byte block buffer on creation and
    /// wiped it again on drop although nothing here writes to it. The
    /// schedule and the padded tail are [`Scratch`] guards, wiped when they
    /// drop; the caller wipes `h`. The tail is one block, reused for the
    /// second when the length does not fit after the message.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    fn one_shot(h: &mut [u64; 8], data: &[u8]) {
        if avx2_bmi() {
            // SAFETY: `avx2_bmi()` is the feature test this requires.
            unsafe { avx2_512x2::digest_bmi2(h, data) };
            // Optimised builds keep the register-ring and `tail_block_ymm!`
            // words in `ymm` registers and wipe `Wk` on exit; unoptimised
            // builds spill every macro local to dead stack in the
            // `#[target_feature]` callee's frame.
            #[cfg(debug_assertions)]
            ic_core::stack_scrub::<65536>();
            return;
        }
        let mut w = Scratch::new([0u64; 80]);
        let whole = data.len() - data.len() % 128;
        for block in Self::compress_pairs(h, &data[..whole]).chunks_exact(128) {
            Self::compress_hw(h, &mut w, block);
        }
        let rest = &data[whole..];
        let mut tail = Scratch::new([0u8; 128]);
        tail[..rest.len()].copy_from_slice(rest);
        tail[rest.len()] = 0x80;
        if rest.len() >= 112 {
            // No room for the length: this block, then one of zeros and it.
            Self::compress_hw(h, &mut w, &tail[..]);
            tail.fill(0);
        }
        let bits = (data.len() as u128).wrapping_mul(8);
        tail[112..].copy_from_slice(&bits.to_be_bytes());
        Self::compress_hw(h, &mut w, &tail[..]);
    }
}

/// One-shot HMAC (FIPS 198-1) over a 64-bit SHA-2 digest (`OUT` in
/// `{28, 32, 48, 64}`), using AVX2, BMI1 and BMI2; or `None` where the CPU
/// lacks them or `key` exceeds the 128-byte block.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn hmac_64_one_shot<const OUT: usize>(iv: [u64; 8], key: &[u8], data: &[u8]) -> Option<[u8; OUT]> {
    if key.len() <= 128 && avx2_bmi() {
        let mut ipad = Scratch::new([0x36u8; 128]);
        for (p, k) in ipad.iter_mut().zip(key) {
            *p ^= k;
        }
        let mut inner = Scratch::new(iv);
        let mut outer = Scratch::new(iv);
        // SAFETY: `avx2_bmi()` is the feature test this requires.
        unsafe { avx2_512x2::hmac_one_shot_bmi2::<OUT>(&mut inner, &mut outer, &ipad, data) };
        // Clear unoptimised debug spills from the `#[target_feature]` callee
        // (zero cost in release, where `tail_block_ymm!` stays in registers).
        #[cfg(debug_assertions)]
        ic_core::stack_scrub::<65536>();
        let mut tag = [0u8; OUT];
        for (o, w) in tag.chunks_mut(8).zip(outer.iter()) {
            o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
        }
        // `ipad`, `inner` and `outer` are wiped as they drop here.
        return Some(tag);
    }
    None
}

/// Finish an incremental HMAC over a 64-bit SHA-2 digest (`OUT` in
/// `{28, 32, 48, 64}`) straight into `out` (`OUT` bytes), using AVX2, BMI1
/// and BMI2; returns `false` (writing nothing) where the CPU lacks them,
/// `out` has another length, or `outer` has not absorbed exactly one pad block.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
fn hmac_64_finish_into<const OUT: usize>(inner: &Core512, outer: &Core512, out: &mut [u8]) -> bool {
    if out.len() == OUT && outer.buffered == 0 && outer.len == 128 && avx2_bmi() {
        let mut inner_h = Scratch::new(inner.h);
        let mut outer_h = Scratch::new(outer.h);
        // SAFETY: `avx2_bmi()` is the feature test this requires, and
        // `inner.buffered < 128` is a `Core512` invariant.
        unsafe {
            avx2_512x2::hmac_finish_bmi2::<OUT>(
                &mut inner_h,
                &inner.buf[..inner.buffered],
                inner.len,
                &mut outer_h,
            )
        };
        // Clear unoptimised debug spills from the `#[target_feature]` callee
        // (zero cost in release, where `tail_block_ymm!` stays in registers).
        #[cfg(debug_assertions)]
        ic_core::stack_scrub::<65536>();
        for (o, w) in out.chunks_mut(8).zip(outer_h.iter()) {
            o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
        }
        // `inner_h` and `outer_h` are wiped as they drop here.
        return true;
    }
    false
}

macro_rules! hmac_sha2_64_fast {
    ($digest:ty, $out:literal, $iv:expr, $one_shot:ident, $finish:ident, $finish_into:ident) => {
        /// One-shot HMAC over this 64-bit SHA-2 digest on AVX2+BMI2, or `None`
        /// to fall back to the generic path. Not API: `ic_mac` calls it.
        #[doc(hidden)]
        pub fn $one_shot(key: &[u8], data: &[u8]) -> Option<[u8; $out]> {
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            {
                hmac_64_one_shot::<$out>($iv, key, data)
            }
            #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
            {
                let _ = (key, data);
                None
            }
        }

        /// Finish a keyed HMAC over this 64-bit SHA-2 digest on AVX2+BMI2, or
        /// `None` to fall back to the generic path. Not API: `ic_mac` calls it.
        #[doc(hidden)]
        pub fn $finish(inner: &$digest, outer: &$digest) -> Option<[u8; $out]> {
            let mut tag = [0u8; $out];
            if $finish_into(inner, outer, &mut tag) {
                let out = Some(tag);
                tag.zeroize();
                return out;
            }
            None
        }

        /// Finish a keyed HMAC over this 64-bit SHA-2 digest straight into
        /// `out` on AVX2+BMI2. Not API: `ic_mac` calls it.
        #[doc(hidden)]
        pub fn $finish_into(inner: &$digest, outer: &$digest, out: &mut [u8]) -> bool {
            #[cfg(all(target_arch = "x86_64", feature = "std"))]
            {
                hmac_64_finish_into::<$out>(&inner.0, &outer.0, out)
            }
            #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
            {
                let _ = (inner, outer, out);
                false
            }
        }
    };
}

macro_rules! sha2_32 {
    ($name:ident, $id:literal, $disp:literal, $out:literal, $iv:expr, $kat:literal) => {
        #[doc = concat!("FIPS 180-4 ", $disp, ".")]
        #[derive(Clone)]
        pub struct $name(Core256);

        impl Default for $name {
            fn default() -> Self {
                Self(Core256::new($iv))
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Digest for $name {
            type Output = [u8; $out];
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = 64;

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            fn finalize(mut self) -> Self::Output {
                self.finalize_in_place()
            }

            /// The digest from the chaining value straight into the
            /// returned array: no copy of the chaining value, and no
            /// full-width digest to truncate, left in this frame.
            fn finalize_in_place(&mut self) -> Self::Output {
                let mut out = [0u8; $out];
                self.0.finalize_into(&mut out);
                out
            }

            fn digest(data: &[u8]) -> Self::Output {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                if sha_ni() {
                    let mut h = $iv;
                    // SAFETY: `sha_ni()` is the feature test this requires.
                    unsafe { x86::digest(&mut h, data) };
                    let mut out = [0u8; $out];
                    for (o, w) in out.chunks_mut(4).zip(h) {
                        o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
                    }
                    h.zeroize();
                    return out;
                }
                // Finished in place: moved into `finalize`, the state was
                // copied, and the copy, the end of the message in its buffer,
                // was left where nothing dropped it (docs/CONSTANT_TIME.md,
                // "Residue follow-ups").
                let mut h = Self::default();
                h.update(data);
                h.finalize_in_place()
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

macro_rules! sha2_64 {
    ($name:ident, $id:literal, $disp:literal, $out:literal, $iv:expr, $kat:literal) => {
        #[doc = concat!("FIPS 180-4 ", $disp, ".")]
        #[derive(Clone)]
        pub struct $name(Core512);

        impl Default for $name {
            fn default() -> Self {
                Self(Core512::new($iv))
            }
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Digest for $name {
            type Output = [u8; $out];
            const OUTPUT_LEN: usize = $out;
            const BLOCK_LEN: usize = 128;

            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }

            fn finalize(mut self) -> Self::Output {
                self.finalize_in_place()
            }

            /// As SHA-256's: the digest from the chaining value straight
            /// into the returned array.
            fn finalize_in_place(&mut self) -> Self::Output {
                let mut out = [0u8; $out];
                self.0.finalize_into(&mut out);
                out
            }

            fn digest(data: &[u8]) -> Self::Output {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    let mut h = $iv;
                    Core512::one_shot(&mut h, data);
                    let mut out = [0u8; $out];
                    for (o, w) in out.chunks_mut(8).zip(h) {
                        o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
                    }
                    h.zeroize();
                    out
                }
                #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
                {
                    // Finished in place: moved into `finalize`, the state was
                    // copied, and the copy, the end of the message in its buffer,
                    // was left where nothing dropped it (docs/CONSTANT_TIME.md,
                    // "Residue follow-ups").
                    let mut h = Self::default();
                    h.update(data);
                    h.finalize_in_place()
                }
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

sha2_32!(
    Sha224,
    "sha2-224",
    "SHA-224",
    28,
    [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
        0xbefa4fa4
    ],
    "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
);

sha2_32!(
    Sha256,
    "sha2-256",
    "SHA-256",
    32,
    [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19
    ],
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
);

sha2_64!(
    Sha384,
    "sha2-384",
    "SHA-384",
    48,
    [
        0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
        0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4
    ],
    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
);

sha2_64!(
    Sha512,
    "sha2-512",
    "SHA-512",
    64,
    [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ],
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
);

sha2_64!(
    Sha512_224,
    "sha2-512-224",
    "SHA-512/224",
    28,
    [
        0x8c3d37c819544da2,
        0x73e1996689dcd4d6,
        0x1dfab7ae32ff9c82,
        0x679dd514582f9fcf,
        0x0f6d2b697bd44da8,
        0x77e36f7304c48942,
        0x3f9d85a86a1d36c8,
        0x1112e6ad91d692a1
    ],
    "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
);

sha2_64!(
    Sha512_256,
    "sha2-512-256",
    "SHA-512/256",
    32,
    [
        0x22312194fc2bf72c,
        0x9f555fa3c84c64c2,
        0x2393b86b6f53b151,
        0x963877195940eabd,
        0x96283ee2a88effe3,
        0xbe5e1e2553863992,
        0x2b0199fc2c85b8aa,
        0x0eb72ddc81c52ca2
    ],
    "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
);

hmac_sha2_64_fast!(
    Sha384,
    48,
    [
        0xcbbb9d5dc1059ed8,
        0x629a292a367cd507,
        0x9159015a3070dd17,
        0x152fecd8f70e5939,
        0x67332667ffc00b31,
        0x8eb44a8768581511,
        0xdb0c2e0d64f98fa7,
        0x47b5481dbefa4fa4
    ],
    hmac_sha384_one_shot,
    hmac_sha384_finish,
    hmac_sha384_finish_into
);

hmac_sha2_64_fast!(
    Sha512,
    64,
    [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179
    ],
    hmac_sha512_one_shot,
    hmac_sha512_finish,
    hmac_sha512_finish_into
);

hmac_sha2_64_fast!(
    Sha512_224,
    28,
    [
        0x8c3d37c819544da2,
        0x73e1996689dcd4d6,
        0x1dfab7ae32ff9c82,
        0x679dd514582f9fcf,
        0x0f6d2b697bd44da8,
        0x77e36f7304c48942,
        0x3f9d85a86a1d36c8,
        0x1112e6ad91d692a1
    ],
    hmac_sha512_224_one_shot,
    hmac_sha512_224_finish,
    hmac_sha512_224_finish_into
);

hmac_sha2_64_fast!(
    Sha512_256,
    32,
    [
        0x22312194fc2bf72c,
        0x9f555fa3c84c64c2,
        0x2393b86b6f53b151,
        0x963877195940eabd,
        0x96283ee2a88effe3,
        0xbe5e1e2553863992,
        0x2b0199fc2c85b8aa,
        0x0eb72ddc81c52ca2
    ],
    hmac_sha512_256_one_shot,
    hmac_sha512_256_finish,
    hmac_sha512_256_finish_into
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::{println, vec::Vec};

    std::thread_local! {
        /// Whether the last `Core512` dropped on this thread left its schedule
        /// all zero, as its `Drop` saw it after wiping.
        pub(super) static SCHEDULE_AT_DROP: core::cell::Cell<Option<bool>> =
            const { core::cell::Cell::new(None) };
    }

    /// A SHA-512 state dropped unfinalized wipes its schedule. HMAC's keyed
    /// states are that case: they compress the padded key on construction
    /// and may never finalize, and the schedule's first sixteen words are
    /// then the key XOR the pad. Checked: with the wipe removed from `Drop`,
    /// this fails.
    #[test]
    fn an_unfinalized_sha512_state_wipes_its_schedule_on_drop() {
        let mut core = Core512::new([1, 2, 3, 4, 5, 6, 7, 8]);
        core.update(&[0x5cu8; 128]);
        if core.w.iter().all(|x| *x == 0) {
            println!("this backend does not use the schedule array; nothing to wipe");
            return;
        }
        SCHEDULE_AT_DROP.with(|c| c.set(None));
        drop(core);
        assert_eq!(SCHEDULE_AT_DROP.with(|c| c.get()), Some(true));
    }

    /// Bytes that vary in every position: a counter through a multiply and a
    /// rotate, seeded so two calls need not agree.
    fn pattern(len: usize, seed: u64) -> std::vec::Vec<u8> {
        (0..len)
            .map(|i| {
                ((i as u64 ^ seed)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .rotate_left(23)
                    >> 7) as u8
            })
            .collect()
    }

    /// Block counts a SHA-256 kernel is held to: every count up to ten, and
    /// two large runs, from several starting states.
    const KERNEL_BLOCKS: [usize; 13] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 257, 1024];

    /// Hold a SHA-256 block kernel to the portable compression.
    ///
    /// Shared by the ARMv8 model, which runs everywhere, and the ARMv8 backend,
    /// which runs where the instructions exist. Starting states other than the
    /// IV, because an error in how the state is loaded into or stored out of
    /// vector lanes can be symmetric enough to survive the IV.
    pub(super) fn check_sha256_kernel(kernel: impl Fn(&mut [u32; 8], &[u8])) {
        let mut checked = 0;
        for (seed, blocks) in KERNEL_BLOCKS.iter().enumerate() {
            let data = pattern(blocks * 64, seed as u64);
            let start: [u32; 8] = core::array::from_fn(|i| {
                (seed as u32 + 1).wrapping_mul(0x0101_0101) ^ (K256[i] << (i % 5))
            });
            let mut want = Core256::new(start);
            for block in data.chunks_exact(64) {
                want.compress(block);
            }
            let mut got = start;
            kernel(&mut got, &data);
            assert_eq!(got, want.h, "{blocks} blocks");
            checked += 1;
        }
        assert_eq!(checked, KERNEL_BLOCKS.len());
    }

    /// Hold a SHA-512 block kernel to the portable compression, as above.
    pub(super) fn check_sha512_kernel(kernel: impl Fn(&mut [u64; 8], &[u8])) {
        let mut checked = 0;
        for (seed, blocks) in KERNEL_BLOCKS.iter().enumerate() {
            let data = pattern(blocks * 128, seed as u64 + 100);
            let start: [u64; 8] = core::array::from_fn(|i| {
                (seed as u64 + 1).wrapping_mul(0x0101_0101_0101_0101) ^ K512[i + 8]
            });
            // `schedule` and `rounds` directly: the portable path on every
            // target, whatever `compress` dispatches to.
            let mut want = start;
            let mut w = [0u64; 80];
            for block in data.chunks_exact(128) {
                Core512::schedule(&mut w, block);
                Core512::rounds(&mut want, &w);
            }
            let mut got = start;
            kernel(&mut got, &data);
            assert_eq!(got, want, "{blocks} blocks");
            checked += 1;
        }
        assert_eq!(checked, KERNEL_BLOCKS.len());
    }

    /// SHA-256 of `msg` by the portable compression alone: FIPS 180-4 section
    /// 5.1.1 padding built separately, then block by block.
    fn portable_sha256(msg: &[u8]) -> [u8; 32] {
        const IV: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut padded = msg.to_vec();
        padded.push(0x80);
        while padded.len() % 64 != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
        let mut core = Core256::new(IV);
        for block in padded.chunks_exact(64) {
            core.compress(block);
        }
        let mut out = [0u8; 32];
        for (i, w) in core.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// SHA-512 of `msg` by the portable compression alone, section 5.1.2.
    fn portable_sha512(msg: &[u8]) -> [u8; 64] {
        const IV: [u64; 8] = [
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ];
        let mut padded = msg.to_vec();
        padded.push(0x80);
        while padded.len() % 128 != 112 {
            padded.push(0);
        }
        padded.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes());
        let mut h = IV;
        let mut w = [0u64; 80];
        for block in padded.chunks_exact(128) {
            Core512::schedule(&mut w, block);
            Core512::rounds(&mut h, &w);
        }
        let mut out = [0u8; 64];
        for (i, v) in h.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// Whatever backend this build dispatches to, against the portable
    /// compression, at every message length from 0 to 600 bytes and at two
    /// large ones, whole and in two pieces.
    ///
    /// Through `Sha256` and `Sha512` themselves, so the buffered block, the
    /// padding block and the bulk run all reach the backend: an error confined
    /// to one of those entry points shows up at some length here.
    #[test]
    fn the_active_backend_matches_the_portable_compression_at_every_length() {
        let mut lengths: std::vec::Vec<usize> = (0..=600).collect();
        lengths.extend([64 * 1024 + 7, 1 << 20]);
        for &len in &lengths {
            let msg = pattern(len, len as u64);
            let want256 = portable_sha256(&msg);
            let want512 = portable_sha512(&msg);
            assert_eq!(Sha256::digest(&msg), want256, "sha-256, {len} bytes");
            assert_eq!(Sha512::digest(&msg), want512, "sha-512, {len} bytes");

            let (a, b) = msg.split_at(len / 3);
            let mut h = Sha256::new();
            h.update(a);
            h.update(b);
            assert_eq!(h.finalize(), want256, "sha-256, {len} bytes in two pieces");
            let mut h = Sha512::new();
            h.update(a);
            h.update(b);
            assert_eq!(h.finalize(), want512, "sha-512, {len} bytes in two pieces");
        }
    }

    /// The one-shot `digest`, which on SHA-NI builds its padded tail in
    /// registers and compresses in one call, against `new`, `update` and
    /// `finalize` on the portable round function, for SHA-224 and SHA-256,
    /// at every length to 1024 bytes from an unaligned start.
    #[test]
    fn the_one_shot_digest_matches_the_portable_streaming_one() {
        fn portable<const N: usize>(iv: [u32; 8], msg: &[u8]) -> [u8; N] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 64 != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
            let mut core = Core256::new(iv);
            for block in padded.chunks_exact(64) {
                core.compress(block);
            }
            let mut out = [0u8; N];
            for (o, w) in out.chunks_mut(4).zip(core.h) {
                o.copy_from_slice(&w.to_be_bytes()[..o.len()]);
            }
            out
        }
        let source = pattern(1027, 9);
        for len in 0..=1024usize {
            let msg = &source[3..3 + len];
            assert_eq!(
                Sha256::digest(msg),
                portable::<32>(Sha256::default().0.h, msg),
                "sha-256, {len} bytes"
            );
            assert_eq!(
                Sha224::digest(msg),
                portable::<28>(Sha224::default().0.h, msg),
                "sha-224, {len} bytes"
            );
        }
    }

    /// The SHA-512 family's one-shot `digest`, which pads into a buffer of its
    /// own, against the portable schedule and rounds over a message padded by
    /// hand, at every length to 1024 bytes from an unaligned start: both
    /// sides of the 112-byte boundary where the padding takes a second block,
    /// for every output length, and on this CPU's SHA-512 kernel.
    #[test]
    fn the_sha512_one_shot_digest_matches_the_portable_streaming_one() {
        fn portable<const N: usize>(iv: [u64; 8], msg: &[u8]) -> [u8; N] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 128 != 112 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes());
            let mut h = iv;
            let mut w = [0u64; 80];
            for block in padded.chunks_exact(128) {
                Core512::schedule(&mut w, block);
                Core512::rounds(&mut h, &w);
            }
            let mut out = [0u8; N];
            for (o, v) in out.chunks_mut(8).zip(h) {
                o.copy_from_slice(&v.to_be_bytes()[..o.len()]);
            }
            out
        }
        let source = pattern(1027, 11);
        for len in 0..=1024usize {
            let msg = &source[3..3 + len];
            assert_eq!(
                Sha512::digest(msg),
                portable::<64>(Sha512::default().0.h, msg),
                "sha-512, {len} bytes"
            );
            assert_eq!(
                Sha384::digest(msg),
                portable::<48>(Sha384::default().0.h, msg),
                "sha-384, {len} bytes"
            );
            assert_eq!(
                Sha512_256::digest(msg),
                portable::<32>(Sha512_256::default().0.h, msg),
                "sha-512/256, {len} bytes"
            );
            assert_eq!(
                Sha512_224::digest(msg),
                portable::<28>(Sha512_224::default().0.h, msg),
                "sha-512/224, {len} bytes"
            );
        }
    }

    /// The SHA-384, SHA-512, SHA-512/224 and SHA-512/256 digests, one-shot
    /// and incremental, against the portable compression alone, at every
    /// length to 2048 bytes and at random lengths to 64 KiB.
    ///
    /// Runs of two blocks or more go through the two-block kernel where the
    /// CPU has it, and what is left over through the one-block kernel, so the
    /// lengths cover every count of pairs to eight with and without a block
    /// over, and the buffered block in front of them. The incremental hashes
    /// are fed in random pieces, so a run of pairs starts after a buffered
    /// partial block and at every alignment of the input.
    #[test]
    fn every_sha512_variant_matches_the_portable_path_at_every_length() {
        fn portable<const N: usize>(iv: [u64; 8], msg: &[u8]) -> [u8; N] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 128 != 112 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes());
            let mut h = iv;
            let mut w = [0u64; 80];
            for block in padded.chunks_exact(128) {
                Core512::schedule(&mut w, block);
                Core512::rounds(&mut h, &w);
            }
            let mut out = [0u8; N];
            for (o, v) in out.chunks_mut(8).zip(h) {
                o.copy_from_slice(&v.to_be_bytes()[..o.len()]);
            }
            out
        }
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // `msg` in random pieces, some empty, through `update`.
        fn pieces<D: Digest>(msg: &[u8], next: &mut impl FnMut() -> u64) -> D::Output {
            let mut d = D::new();
            let mut rest = msg;
            while !rest.is_empty() {
                let cut = match next() % 4 {
                    0 => 0,
                    1 => (next() % 130) as usize,
                    _ => (next() % (rest.len() as u64 + 1)) as usize,
                };
                let (a, b) = rest.split_at(cut.min(rest.len()));
                d.update(a);
                rest = b;
            }
            d.finalize()
        }
        let source = pattern(64 * 1024 + 7, 5);
        let mut lengths: Vec<usize> = (0..=2048).collect();
        for _ in 0..48 {
            lengths.push((next() % (64 * 1024 + 1)) as usize);
        }
        for len in lengths {
            let off = len % 7;
            let msg = &source[off..off + len];
            macro_rules! check {
                ($t:ty, $n:literal, $name:literal) => {{
                    let want = portable::<$n>(<$t>::default().0.h, msg);
                    assert_eq!(<$t>::digest(msg), want, "{}, {len} bytes", $name);
                    assert_eq!(
                        pieces::<$t>(msg, &mut next),
                        want,
                        "{}, {len} bytes in pieces",
                        $name
                    );
                }};
            }
            check!(Sha384, 48, "sha-384");
            check!(Sha512, 64, "sha-512");
            check!(Sha512_224, 28, "sha-512/224");
            check!(Sha512_256, 32, "sha-512/256");
        }
    }

    /// HMAC-SHA256's one-pass SHA-NI path against HMAC built by hand from the
    /// portable round function, FIPS 198-1 section 4, at every message length
    /// to 600 bytes and every key length to the block's 64, from unaligned
    /// starts; and `None`, for the generic path, for a longer key. The RFC
    /// 4231 vectors reach it through `ic_mac` and pin it to published values;
    /// this pins it everywhere between them, the length of the padding block
    /// above all, and the outer block that never exists in memory.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_one_pass_hmac_matches_hmac_by_hand() {
        if !sha_ni() {
            println!("no SHA-NI on this CPU; the one-pass HMAC was not exercised");
            return;
        }
        fn hash(msg: &[u8]) -> [u8; 32] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 64 != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
            let mut core = Core256::new(IV256);
            for block in padded.chunks_exact(64) {
                core.compress(block);
            }
            let mut out = [0u8; 32];
            for (o, w) in out.chunks_mut(4).zip(core.h) {
                o.copy_from_slice(&w.to_be_bytes());
            }
            out
        }
        fn by_hand(key: &[u8], msg: &[u8]) -> [u8; 32] {
            let mut k = key.to_vec();
            k.resize(64, 0);
            let mut inner: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(msg);
            let mut outer: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
            outer.extend_from_slice(&hash(&inner));
            hash(&outer)
        }
        let source = pattern(700, 3);
        let mut checked = 0;
        for key_len in 0..=64usize {
            let key = &source[1..1 + key_len];
            let lengths: std::vec::Vec<usize> = if key_len % 8 == 0 || key_len > 60 {
                (0..=600).collect()
            } else {
                (0..=600).step_by(7).chain(50..=70).collect()
            };
            for len in lengths {
                let msg = &source[5..5 + len];
                let want = by_hand(key, msg);
                assert_eq!(
                    hmac_sha256_one_shot(key, msg),
                    Some(want),
                    "one pass, key {key_len}, message {len}"
                );

                // The finish from keyed states, the message absorbed in two
                // pieces so the inner state's buffer is reached both ways.
                let mut k = key.to_vec();
                k.resize(64, 0);
                let ipad: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
                let opad: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
                let mut inner = Sha256::default();
                inner.update(&ipad);
                let (a, b) = msg.split_at(len / 3);
                inner.update(a);
                inner.update(b);
                let mut outer = Sha256::default();
                outer.update(&opad);
                assert_eq!(
                    hmac_sha256_finish(&inner, &outer),
                    Some(want),
                    "finish, key {key_len}, message {len}"
                );
                // Into a buffer: the same tag, and only into 32 bytes.
                let mut got = [0u8; 33];
                assert!(hmac_sha256_finish_into(&inner, &outer, &mut got[..32]));
                assert_eq!(got[..32], want, "finish_into, key {key_len}, message {len}");
                assert!(!hmac_sha256_finish_into(&inner, &outer, &mut got[..31]));
                assert!(!hmac_sha256_finish_into(&inner, &outer, &mut got));
                checked += 1;
            }
        }
        assert!(checked > 10_000, "the comparison did not run");
        assert_eq!(hmac_sha256_one_shot(&source[..65], b"m"), None);
        // An outer state that is not one block of pad is refused.
        let mut outer = Sha256::default();
        outer.update(&source[..65]);
        assert_eq!(hmac_sha256_finish(&Sha256::default(), &outer), None);
        let mut outer = Sha256::default();
        outer.update(&source[..128]);
        assert_eq!(hmac_sha256_finish(&Sha256::default(), &outer), None);
    }

    /// `x86::digest`, which reads a message's whole blocks in place and
    /// builds its padded tail in registers, against padding by hand and the
    /// portable compression: every length to 1024 bytes, so every way the
    /// tail splits into whole sixteen-byte loads, a part of one, the `0x80`
    /// and zeros, on both sides of the 56-byte point where the length takes
    /// a second block; from three alignments, from the IV and from arbitrary
    /// starting states, since the kernel takes any chaining value.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_sha_ni_digest_matches_the_portable_path_at_every_length() {
        if !sha_ni() {
            println!("no SHA-NI; x86::digest was not exercised");
            return;
        }
        fn portable(start: [u32; 8], msg: &[u8]) -> [u32; 8] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 64 != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
            let mut core = Core256::new(start);
            for block in padded.chunks_exact(64) {
                core.compress(block);
            }
            core.h
        }
        let lengths: std::vec::Vec<usize> = (0..=1024).collect();
        for edge in [
            55, 56, 63, 64, 119, 120, 127, 128, 183, 184, 191, 192, 1023, 1024,
        ] {
            assert!(lengths.contains(&edge));
        }
        let source = pattern(1024 + 16, 21);
        let mut checked = 0;
        for &len in &lengths {
            for offset in [0, 1, 7] {
                let msg = &source[offset..offset + len];
                let random: [u32; 8] = core::array::from_fn(|i| {
                    (len as u32 ^ ((offset as u32) << 16)).wrapping_mul(0x9e37_79b9) ^ K256[i * 7]
                });
                for start in [IV256, random] {
                    let mut got = start;
                    // SAFETY: `sha_ni()` is the feature test this requires.
                    unsafe { x86::digest(&mut got, msg) };
                    assert_eq!(got, portable(start, msg), "{len} bytes at offset {offset}");
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, lengths.len() * 3 * 2);
    }

    /// The SHA-NI short paths wipe their padded tails and pads when they
    /// return. Each guard is observed at its drop: if the wipe is removed from
    /// `Scratch`'s `Drop`, the padding's `0x80` or the key pad is still in the
    /// array and `dirty` is non-zero, so this fails. Checked: with the wipe
    /// deleted, the SHA-512 one-shot's assertion fails.
    ///
    /// SHA-256's one-shot digest has no guard to observe: it builds the
    /// padded tail in registers (`x86::digest`) and stores none of it.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_sha_ni_short_paths_wipe_their_scratch() {
        use scratch::probe;
        if !sha_ni() {
            println!("no SHA-NI; the short paths were not exercised");
            return;
        }
        let msg = pattern(100, 9);

        probe::reset();
        let _ = <Sha512 as Digest>::digest(&msg);
        // On AVX2+BMI2, SHA-512 builds its padded tail and single-block
        // schedule in registers (`avx2_512x2::digest_bmi2`) and stores none
        // of it; without them, the fallback keeps schedule and tail in Scratch.
        let want_sha512 = if avx2_bmi() { (0, 0) } else { (2, 0) };
        assert_eq!(
            probe::snapshot(),
            want_sha512,
            "sha-512 one-shot: schedule and padded tail"
        );

        if avx2_bmi() {
            probe::reset();
            assert!(hmac_sha512_one_shot(b"key", &msg).is_some());
            // ipad, inner state and outer state.
            assert_eq!(probe::snapshot(), (3, 0), "one-pass HMAC-SHA-512");

            probe::reset();
            let mut inner512 = Sha512::default();
            inner512.update(&msg[..70]);
            let mut outer512 = Sha512::default();
            outer512.update(&[0x5c; 128]);
            assert!(hmac_sha512_finish(&inner512, &outer512).is_some());
            // Copies of the inner and outer chaining states.
            assert_eq!(probe::snapshot(), (2, 0), "HMAC-SHA-512 finish");
        }

        probe::reset();
        assert!(hmac_sha256_one_shot(b"key", &msg).is_some());
        // ipad, the padded tail, the inner state and the outer state.
        assert_eq!(probe::snapshot(), (4, 0), "one-pass HMAC");

        probe::reset();
        let mut inner = Sha256::default();
        inner.update(&msg[..70]);
        let mut outer = Sha256::default();
        outer.update(&[0x5c; 64]);
        assert!(hmac_sha256_finish(&inner, &outer).is_some());
        // The padded tail and a copy of the outer state.
        assert_eq!(probe::snapshot(), (2, 0), "HMAC finish");
    }

    /// HMAC over every 64-bit SHA-2 variant (`Sha384`, `Sha512`, `Sha512/224`,
    /// `Sha512/256`) on the AVX2+BMI2 one-shot and finish paths, against
    /// hand-rolled portable FIPS 198-1 at every message length up to 600 bytes
    /// (covering 0, 1, 2, 3, 4+ whole blocks and both sides of the 112-byte
    /// padding edge) and keys up to 128 bytes from unaligned starts, plus
    /// `None` / `false` refusals for oversized keys, wrong output lengths, and
    /// non-pad outer states.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_one_pass_hmac512_matches_hmac_by_hand() {
        if !avx2_bmi() {
            println!("no AVX2+BMI2 on this CPU; the one-pass HMAC-SHA-512 was not exercised");
            return;
        }
        fn hash<const N: usize>(iv: [u64; 8], msg: &[u8]) -> [u8; N] {
            let mut padded = msg.to_vec();
            padded.push(0x80);
            while padded.len() % 128 != 112 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes());
            let mut h = iv;
            let mut w = [0u64; 80];
            for block in padded.chunks_exact(128) {
                Core512::schedule(&mut w, block);
                Core512::rounds(&mut h, &w);
            }
            let mut out = [0u8; N];
            for (o, v) in out.chunks_mut(8).zip(h) {
                o.copy_from_slice(&v.to_be_bytes()[..o.len()]);
            }
            out
        }
        fn by_hand<const N: usize>(iv: [u64; 8], key: &[u8], msg: &[u8]) -> [u8; N] {
            let mut k = key.to_vec();
            k.resize(128, 0);
            let mut inner: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(msg);
            let mut outer: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
            outer.extend_from_slice(&hash::<N>(iv, &inner));
            hash::<N>(iv, &outer)
        }
        let source = pattern(700, 17);
        macro_rules! check_variant {
            ($name:literal, $d:ty, $n:literal, $one:ident, $fin:ident, $fin_into:ident) => {{
                let iv = <$d>::default().0.h;
                let mut checked = 0usize;
                for key_len in [0usize, 1, 7, 20, 32, 64, 111, 112, 127, 128] {
                    let key = &source[1..1 + key_len];
                    let lengths: std::vec::Vec<usize> = if key_len == 32 || key_len == 128 {
                        (0..=600).collect()
                    } else {
                        [
                            0, 1, 31, 32, 64, 111, 112, 127, 128, 129, 200, 239, 240, 255, 256,
                            367, 368, 384, 495, 496, 512, 600,
                        ]
                        .into_iter()
                        .collect()
                    };
                    for len in lengths {
                        let msg = &source[5..5 + len];
                        let want = by_hand::<$n>(iv, key, msg);
                        assert_eq!(
                            $one(key, msg),
                            Some(want),
                            "{} one_shot key {key_len} msg {len}",
                            $name
                        );

                        let mut k = key.to_vec();
                        k.resize(128, 0);
                        let ipad: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
                        let opad: std::vec::Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
                        let mut inner = <$d>::default();
                        inner.update(&ipad);
                        let (a, b) = msg.split_at(len / 3);
                        inner.update(a);
                        inner.update(b);
                        let mut outer = <$d>::default();
                        outer.update(&opad);
                        assert_eq!(
                            $fin(&inner, &outer),
                            Some(want),
                            "{} finish key {key_len} msg {len}",
                            $name
                        );
                        let mut got = [0u8; $n + 1];
                        assert!($fin_into(&inner, &outer, &mut got[..$n]));
                        assert_eq!(
                            got[..$n],
                            want,
                            "{} finish_into key {key_len} msg {len}",
                            $name
                        );
                        assert!(!$fin_into(&inner, &outer, &mut got[..$n - 1]));
                        assert!(!$fin_into(&inner, &outer, &mut got));
                        checked += 1;
                    }
                }
                assert!(checked > 1000, "{} comparison did not run", $name);
                assert_eq!($one(&source[..129], b"m"), None);
                let mut bad_outer = <$d>::default();
                bad_outer.update(&source[..129]);
                assert_eq!($fin(&<$d>::default(), &bad_outer), None);
                let mut bad_outer = <$d>::default();
                bad_outer.update(&source[..256]);
                assert_eq!($fin(&<$d>::default(), &bad_outer), None);
            }};
        }
        check_variant!(
            "hmac-sha384",
            Sha384,
            48,
            hmac_sha384_one_shot,
            hmac_sha384_finish,
            hmac_sha384_finish_into
        );
        check_variant!(
            "hmac-sha512",
            Sha512,
            64,
            hmac_sha512_one_shot,
            hmac_sha512_finish,
            hmac_sha512_finish_into
        );
        check_variant!(
            "hmac-sha512/224",
            Sha512_224,
            28,
            hmac_sha512_224_one_shot,
            hmac_sha512_224_finish,
            hmac_sha512_224_finish_into
        );
        check_variant!(
            "hmac-sha512/256",
            Sha512_256,
            32,
            hmac_sha512_256_one_shot,
            hmac_sha512_256_finish,
            hmac_sha512_256_finish_into
        );
    }

    /// The ARMv8 SHA-256 backend against the portable compression.
    ///
    /// Reports a skip rather than failing where the CPU lacks the
    /// instructions, as the AES backend's tests do.
    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    #[test]
    fn the_armv8_sha256_backend_agrees_with_the_portable_one() {
        if !aarch64::sha256_available() {
            println!("no ARMv8 SHA-256 instructions; the backend was not exercised");
            return;
        }
        // SAFETY: guarded by the detection above, and every input the check
        // passes is a whole number of blocks.
        check_sha256_kernel(|h, d| unsafe { aarch64::compress256(h, d) });
    }

    /// The ARMv8 SHA-512 backend against the portable compression.
    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    #[test]
    fn the_armv8_sha512_backend_agrees_with_the_portable_one() {
        if !aarch64::sha512_available() {
            println!("no ARMv8 SHA-512 instructions; the backend was not exercised");
            return;
        }
        // SAFETY: guarded by the detection above, and every input the check
        // passes is a whole number of blocks.
        check_sha512_kernel(|h, d| unsafe { aarch64::compress512(h, d) });
    }

    /// The hardware path must agree with the portable one, block for block.
    ///
    /// The published vectors above do not establish this. They pass whichever
    /// path runs, so on a machine with SHA-NI they check the backend and on one
    /// without they check the fallback -- and either way they cannot notice
    /// that the two disagree, which is the failure a second implementation
    /// introduces. This runs both over the same input and compares the states.
    ///
    /// It reports which path it took rather than asserting one, because a CPU
    /// without the instructions is a legitimate machine to run the suite on.
    /// What it does assert is that the comparison happened when it could.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_sha_ni_backend_agrees_with_the_portable_one() {
        if !sha_ni() {
            println!("no SHA-NI on this CPU; the backend was not exercised");
            return;
        }

        // Lengths either side of the block boundary, and long enough to run the
        // message schedule over several blocks.
        let mut checked = 0;
        for blocks in [1usize, 2, 3, 4, 7, 16] {
            let mut data = vec![0u8; blocks * 64];
            // Not random, but not uniform either: a counter through a couple of
            // multiplications, so every byte position varies between cases.
            for (i, b) in data.iter_mut().enumerate() {
                *b = ((i as u64).wrapping_mul(0x9e37_79b9).rotate_left(7) & 0xff) as u8;
            }

            // FIPS 180-4 section 5.3.3, the same value the macro below passes.
            const IV: [u32; 8] = [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ];
            let mut portable = Core256::new(IV);
            for block in data.chunks_exact(64) {
                portable.compress(block);
            }

            let mut hardware = Core256::new(IV);
            // SAFETY: guarded by the `sha_ni()` check above.
            unsafe { x86::compress(&mut hardware.h, &data) };

            assert_eq!(
                portable.h, hardware.h,
                "SHA-NI and portable disagree after {blocks} blocks"
            );
            checked += 1;
        }
        assert_eq!(checked, 6, "the comparison did not run");
    }

    /// `finalize` writes the padding into the block buffer itself, branching
    /// on whether the length still fits. Against the padding of FIPS 180-4
    /// section 5.1.1 built separately -- the message, 0x80, zeros to 56 mod
    /// 64, the 64-bit bit length -- and compressed block by block with the
    /// portable round function, at every length either side of one and two
    /// blocks, and fed whole and in two pieces so the bytes reach the buffer
    /// both ways.
    #[test]
    fn padding_matches_fips_180_4_at_every_short_length() {
        const IV: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for len in 0..=200usize {
            let msg: std::vec::Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let mut padded = msg.clone();
            padded.push(0x80);
            while padded.len() % 64 != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&((len as u64) * 8).to_be_bytes());
            let mut reference = Core256::new(IV);
            for block in padded.chunks_exact(64) {
                reference.compress(block);
            }
            let mut want = [0u8; 32];
            for (i, w) in reference.h.iter().enumerate() {
                want[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
            }

            assert_eq!(Sha256::digest(&msg), want, "{len} bytes");
            let mut h = Sha256::new();
            let (a, b) = msg.split_at(len / 3);
            h.update(a);
            h.update(b);
            assert_eq!(h.finalize(), want, "{len} bytes in two pieces");
        }
    }

    /// Say which path this build will take, so a benchmark or a vector run is
    /// not silently measuring the fallback.
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    #[test]
    fn the_active_sha256_path_is_reported() {
        println!(
            "sha-256 backend: {}; sha-512 backend: {}",
            if sha_ni() { "SHA-NI" } else { "portable" },
            if avx2_bmi() {
                "AVX2 with BMI2"
            } else if avx2() {
                "AVX2"
            } else {
                "portable"
            },
        );
    }

    /// The same report on aarch64, where the backend is feature-gated.
    #[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto", feature = "std"))]
    #[test]
    fn the_active_armv8_paths_are_reported() {
        println!(
            "sha-256 backend: {}; sha-512 backend: {}",
            if aarch64::sha256_available() {
                "ARMv8 SHA2"
            } else {
                "portable"
            },
            if aarch64::sha512_available() {
                "ARMv8 SHA512"
            } else {
                "portable"
            },
        );
    }

    #[test]
    fn nist_abc_vectors() {
        assert_eq!(
            ic_core::codec::hex(Sha256::digest(b"abc").as_ref()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            ic_core::codec::hex(Sha224::digest(b"abc").as_ref()),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            ic_core::codec::hex(Sha512::digest(b"abc").as_ref()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            ic_core::codec::hex(Sha384::digest(b"abc").as_ref()),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn empty_input_vectors() {
        assert_eq!(
            ic_core::codec::hex(Sha256::digest(b"").as_ref()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            ic_core::codec::hex(Sha512::digest(b"").as_ref()),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
    }

    /// The 448-bit boundary case: input length forces an extra padding block.
    #[test]
    fn two_block_vector() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            ic_core::codec::hex(Sha256::digest(msg).as_ref()),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn million_a_vector() {
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            ic_core::codec::hex(h.finalize().as_ref()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_matches_one_shot() {
        let data: [u8; 300] = core::array::from_fn(|i| i as u8);
        for split in [0usize, 1, 63, 64, 65, 127, 128, 200, 300] {
            let mut h = Sha512::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize(), Sha512::digest(&data), "split at {split}");
        }
    }

    #[test]
    fn truncated_variants() {
        assert_eq!(
            ic_core::codec::hex(Sha512_224::digest(b"abc").as_ref()),
            "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
        );
        assert_eq!(
            ic_core::codec::hex(Sha512_256::digest(b"abc").as_ref()),
            "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"
        );
    }

    #[test]
    fn all_self_tests_pass() {
        Sha224::self_test().unwrap();
        Sha256::self_test().unwrap();
        Sha384::self_test().unwrap();
        Sha512::self_test().unwrap();
        Sha512_224::self_test().unwrap();
        Sha512_256::self_test().unwrap();
    }

    /// The ARMv8 probe wrappers, executed on fixed inputs against the portable
    /// compression (`ct_probes`, which the audit only reads). Needs the SHA
    /// instructions, so it runs under QEMU via `scripts/test-aarch64.sh`; it
    /// asserts the detection rather than skipping, since a probe that never ran
    /// is not a pass.
    #[cfg(all(
        test,
        target_arch = "aarch64",
        feature = "aarch64-crypto",
        feature = "ct-probes"
    ))]
    mod armv8_probe_tests {
        use super::*;

        #[test]
        fn sha256_probe_matches_the_portable_compression() {
            assert!(
                aarch64::sha256_available(),
                "no ARMv8 SHA-256 instructions: the probe was not run"
            );
            let data: [u8; 256] =
                core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3));
            let start: [u32; 8] =
                core::array::from_fn(|i| 0x6a09_e667u32.wrapping_mul(i as u32 + 1));
            let mut want = Core256::new(start);
            for block in data.chunks_exact(64) {
                want.compress(block);
            }
            let mut got = start;
            // SAFETY: guarded by the detection above.
            unsafe { ct_probes::sha256_armv8_compress(&mut got, &data) };
            assert_eq!(got, want.h, "sha256_armv8_compress");
        }

        #[test]
        fn sha512_probe_matches_the_portable_compression() {
            assert!(
                aarch64::sha512_available(),
                "no ARMv8 SHA-512 instructions: the probe was not run"
            );
            let data: [u8; 256] =
                core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(9));
            let start: [u64; 8] =
                core::array::from_fn(|i| 0x6a09_e667_f3bc_c908u64.wrapping_mul(i as u64 + 1));
            let mut want = start;
            let mut w = [0u64; 80];
            for block in data.chunks_exact(128) {
                Core512::schedule(&mut w, block);
                Core512::rounds(&mut want, &w);
            }
            let mut got = start;
            // SAFETY: guarded by the detection above.
            unsafe { ct_probes::sha512_armv8_compress(&mut got, &data) };
            assert_eq!(got, want, "sha512_armv8_compress");
        }
    }

    /// What the schedule wipe costs SHA-512, measured in one process.
    ///
    /// Ignored: a measurement. Run it with
    /// `cargo test -p ic-hash --release -- --ignored --nocapture what_the_schedule_wipe_costs`.
    ///
    /// Both variants are timed in the same binary, alternating, because this
    /// machine has other work on it: an attempt to compare across two benchmark
    /// runs had RustCrypto's own SHA-512 moving 700 -> 1087 MiB/s between them,
    /// untouched, which is larger than the effect being looked for.
    #[test]
    #[ignore = "diagnostic, not a test"]
    fn what_the_schedule_wipe_costs() {
        use std::time::Instant;

        // A copy of Core512::compress with the wipe left out, and nothing else
        // changed. Only for this measurement.
        fn compress_unwiped(h: &mut [u64; 8], block: &[u8]) {
            let mut w = [0u64; 80];
            for i in 0..16 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&block[i * 8..i * 8 + 8]);
                w[i] = u64::from_be_bytes(b);
            }
            for i in 16..80 {
                let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
                let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
            for i in 0..80 {
                let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K512[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            let upd = [a, b, c, d, e, f, g, hh];
            for i in 0..8 {
                h[i] = h[i].wrapping_add(upd[i]);
            }
        }

        let block: Vec<u8> = (0..128u32).map(|i| (i * 7 + 1) as u8).collect();
        let n = 50_000;
        let (mut best_wiped, mut best_plain) = (f64::INFINITY, f64::INFINITY);

        for _ in 0..30 {
            let mut core = Core512::new([1, 2, 3, 4, 5, 6, 7, 8]);
            let t = Instant::now();
            for _ in 0..n {
                core.compress(core::hint::black_box(&block));
            }
            best_wiped = best_wiped.min(t.elapsed().as_secs_f64() / n as f64 * 1e9);

            let mut h = [1u64, 2, 3, 4, 5, 6, 7, 8];
            let t = Instant::now();
            for _ in 0..n {
                compress_unwiped(&mut h, core::hint::black_box(&block));
            }
            best_plain = best_plain.min(t.elapsed().as_secs_f64() / n as f64 * 1e9);
        }
        println!(
            "
  sha-512 compress, with w.zeroize()   {best_wiped:>8.1} ns/block"
        );
        println!("  sha-512 compress, without            {best_plain:>8.1} ns/block");
        println!(
            "  the wipe costs                       {:>8.1} ns/block ({:.0}%)",
            best_wiped - best_plain,
            (best_wiped - best_plain) / best_wiped * 100.0
        );
    }
}
