//! The x86-64 ChaCha20, Poly1305 and AES-GCM kernels, and the ARMv8 AES and
//! `PMULL` GHASH backends, for `scripts/ct-audit` to inspect after LTO. Not API, not covered by semver; behind the
//! `ct-probes` feature.
//!
//! The ChaCha20 and Poly1305 ones are a sixteen-block keystream group, one
//! four-lane Poly1305 step, the lanes' final multiplication and folding, and
//! the eight-lane IFMA Poly1305 over four groups; the last loops over its
//! groups, as the keystream's kernel does over its, on a public count. The AES-GCM ones are the 128- and
//! 256-bit bulk loops over a fixed count of groups. What the library composes
//! from them adds only loops and choices over the message length, which is
//! public. Never executed: they need AVX-512F, AVX2, VAES or AES-NI, and are
//! compiled to be read.

#[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
pub use aesni::*;
#[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto"))]
pub use armv8::*;
#[cfg(target_arch = "x86_64")]
pub use gcm::*;
#[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
pub use vaes_modes::*;
#[cfg(target_arch = "x86_64")]
pub use x86::*;

/// The AES-NI backend at AES-256, and the short path of AES-GCM on it: what
/// a message runs outside the bulk loops below, on every x86-64 CPU. Each
/// fixes the round count by loading the keys here.
#[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
mod aesni {
    use crate::aes::portable::Schedule;
    use crate::aes::x86::{self as aes, Keys};
    use crate::gcm_x86::{self, HashKey};

    /// The per-key table of powers, opaque to the harness.
    pub struct GcmKey(pub(crate) HashKey);

    /// The round keys into `Keys`, and the inverse cipher's through
    /// `AESIMC`, with the schedule they came from. Read inlined into the
    /// probes: returning the keys would copy them out with a call to
    /// `memcpy`. The schedule is returned, not dropped here, so that its
    /// wipe, which ends in a compiler fence, comes after the kernel: before
    /// it, the fence made the compiler read the round count back from
    /// `Keys`, which the assembly kernels need in memory, and the probes
    /// kept all three round counts' code and the branches between them.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    #[inline]
    unsafe fn load(round_keys: &[u8; 240]) -> (Schedule, Keys) {
        let sched = Schedule::from_aes256_round_keys(round_keys);
        // SAFETY: as the caller guarantees.
        let keys = unsafe { Keys::load(&sched) };
        (sched, keys)
    }

    /// AES-NI round keys, for the expansion probes to write: opaque to the
    /// harness.
    pub struct AesniKeys(pub(crate) Keys);

    /// AES-128's key expansion on AES-NI (`aes/x86_keyexp.rs`): the
    /// encryption round keys and the inverse cipher's, written into `keys`
    /// where they lie. Straight-line; the key's length is the type's.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes128_aesni_expand(key: &[u8; 16], keys: &mut AesniKeys) {
        // SAFETY: as the caller guarantees. The length is right, so this
        // cannot fail.
        let _ = unsafe { keys.0.expand_into(key) };
    }

    /// AES-192's, likewise.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes192_aesni_expand(key: &[u8; 24], keys: &mut AesniKeys) {
        // SAFETY: as above.
        let _ = unsafe { keys.0.expand_into(key) };
    }

    /// AES-256's, likewise.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_expand(key: &[u8; 32], keys: &mut AesniKeys) {
        // SAFETY: as above.
        let _ = unsafe { keys.0.expand_into(key) };
    }

    /// One block encrypted under an AES-256 key.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_encrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            // The length is the block's, so this cannot fail.
            let _ = aes::encrypt_block(&keys, block);
        }
    }

    /// One block decrypted under an AES-256 key.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_decrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::decrypt_block(&keys, block);
        }
    }

    /// One batch of `PARALLEL_BLOCKS` (eight) blocks encrypted together.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_encrypt8(round_keys: &[u8; 240], data: &mut [u8; 128]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::encrypt_blocks(&keys, data);
        }
    }

    /// Counter mode over one batch of eight blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_ctr8(
        round_keys: &[u8; 240],
        counter: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            aes::ctr32_xor(&keys, counter, data);
        }
    }

    /// One batch of eight blocks decrypted together.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_decrypt8(round_keys: &[u8; 240], data: &mut [u8; 128]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::decrypt_blocks(&keys, data);
        }
    }

    /// CBC decryption of one batch of eight blocks from a chaining value.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_cbc_decrypt8(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::cbc_decrypt(&keys, chain, data);
        }
    }

    /// CBC encryption of four blocks: the serial chain, in a register.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_cbc_encrypt4(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &mut [u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::cbc_encrypt(&keys, chain, data);
        }
    }

    /// The CBC-MAC chain (CMAC's, CCM's, S2V's) over four blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_cbc_mac4(
        round_keys: &[u8; 240],
        chain: &mut [u8; 16],
        data: &[u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::cbc_mac(&keys, chain, data);
        }
    }

    /// SP 800-38A counter mode, whole block big-endian, over one batch of
    /// eight blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_ctr128_8(
        round_keys: &[u8; 240],
        counter: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            aes::ctr_be_xor(&keys, counter, data);
        }
    }

    /// XTS over one batch of eight blocks, encrypting: the tweaks doubled
    /// in registers from the enciphered tweak, which is secret.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_xts8_encrypt(
        round_keys: &[u8; 240],
        tweak: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::xts_blocks::<false>(&keys, tweak, data);
        }
    }

    /// As [`aes256_aesni_xts8_encrypt`], decrypting.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_xts8_decrypt(
        round_keys: &[u8; 240],
        tweak: &mut [u8; 16],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let _ = aes::xts_blocks::<true>(&keys, tweak, data);
        }
    }

    /// OCB's whole blocks, one batch of eight, encrypting: the offsets from
    /// the secret `L` table, indexed by the public block number.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_ocb8_encrypt(
        round_keys: &[u8; 240],
        offset: &mut [u8; 16],
        checksum: &mut [u8; 16],
        l: &[[u8; 16]; 64],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let mut n = 0u64;
            let _ = aes::ocb_blocks::<false>(&keys, offset, checksum, &mut n, l, data);
        }
    }

    /// As [`aes256_aesni_ocb8_encrypt`], decrypting.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI.
    #[target_feature(enable = "aes")]
    pub unsafe fn aes256_aesni_ocb8_decrypt(
        round_keys: &[u8; 240],
        offset: &mut [u8; 16],
        checksum: &mut [u8; 16],
        l: &[[u8; 16]; 64],
        data: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let mut n = 0u64;
            let _ = aes::ocb_blocks::<true>(&keys, offset, checksum, &mut n, l, data);
        }
    }

    /// POLYVAL's eight-block absorb over three groups, in POLYVAL's byte
    /// order, and its one-block multiply.
    ///
    /// # Safety
    ///
    /// The CPU must have PCLMULQDQ and SSSE3.
    #[target_feature(enable = "pclmulqdq,ssse3")]
    pub unsafe fn polyval_clmul_absorb8(
        acc: &mut [u8; 16],
        powers: &[[u8; 16]; 8],
        blocks: &[u8; 384],
    ) {
        // SAFETY: as the caller guarantees; 384 is three groups of 128.
        unsafe { crate::clmul::polyval_absorb8(acc, powers, blocks) }
    }

    /// As [`polyval_clmul_absorb8`], one block.
    ///
    /// # Safety
    ///
    /// The CPU must have PCLMULQDQ and SSSE3.
    #[target_feature(enable = "pclmulqdq,ssse3")]
    pub unsafe fn polyval_clmul_mul(acc: &mut [u8; 16], block: &[u8; 16], h: &[u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe { crate::clmul::polyval_mul(acc, block, h) }
    }

    /// A 31-byte message sealed with 13 bytes of AAD, shorter than a group:
    /// the AAD's and the tail's GHASH, the partial block, the length block,
    /// and the tag.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI, `PCLMULQDQ` and SSSE3.
    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub unsafe fn gcm_short_seal(
        round_keys: &[u8; 240],
        hk: &GcmKey,
        j0: &[u8; 16],
        aad: &[u8; 13],
        data: &mut [u8; 31],
    ) -> [u8; 16] {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let (rk, rounds) = keys.enc_round_keys();
            gcm_x86::probe_short(rk, rounds, &hk.0, j0, aad, data, true)
        }
    }

    /// The same message opened: GHASH reads the input, not the output.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI, `PCLMULQDQ` and SSSE3.
    #[target_feature(enable = "aes,pclmulqdq,ssse3")]
    pub unsafe fn gcm_short_open(
        round_keys: &[u8; 240],
        hk: &GcmKey,
        j0: &[u8; 16],
        aad: &[u8; 13],
        data: &mut [u8; 31],
    ) -> [u8; 16] {
        // SAFETY: as the caller guarantees.
        unsafe {
            let (_sched, keys) = load(round_keys);
            let (rk, rounds) = keys.enc_round_keys();
            gcm_x86::probe_short(rk, rounds, &hk.0, j0, aad, data, false)
        }
    }
}

// The probes are read, not run, by the gate; these run them on the CPU they
// were compiled for, so that what the gate reads is the code that does the job.
#[cfg(all(test, target_arch = "x86_64", feature = "std", not(ic_approved_only)))]
mod aesni_probe_tests {
    use super::aesni::*;
    use super::vaes_modes::*;
    use crate::aes::{portable, x86};
    use crate::gcm_x86::{self, HashKey, Kernel};

    /// FIPS 197, Appendix C.3: AES-256, key 00 01 .. 1f, plaintext
    /// 00 11 22 .. ff, ciphertext 8e a2 b7 ca 51 67 45 bf ea fc 49 90 4b 49 60 89.
    const C3_CIPHERTEXT: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60,
        0x89,
    ];

    fn setup() -> Option<(portable::Schedule, [u8; 240])> {
        let have = std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
            && std::arch::is_x86_feature_detected!("ssse3");
        if !have {
            return None;
        }
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let sched = portable::Schedule::expand(&key).unwrap();
        let mut rk = [0u8; 240];
        for (r, chunk) in rk.chunks_exact_mut(16).enumerate() {
            chunk.copy_from_slice(sched.round_key(r));
        }
        Some((sched, rk))
    }

    #[test]
    fn aes_probes_match_fips197_and_the_portable_backend() {
        let Some((sched, rk)) = setup() else { return };
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x11));

        let mut enc = plain;
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_encrypt(&rk, &mut enc) };
        assert_eq!(enc, C3_CIPHERTEXT);
        let mut dec = C3_CIPHERTEXT;
        // SAFETY: as above.
        unsafe { aes256_aesni_decrypt(&rk, &mut dec) };
        assert_eq!(dec, plain);

        let mut batch: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(7));
        let mut want = batch;
        for block in want.chunks_exact_mut(16) {
            portable::encrypt_block(&sched, block).unwrap();
        }
        // SAFETY: as above.
        unsafe { aes256_aesni_encrypt8(&rk, &mut batch) };
        assert_eq!(batch, want);

        let start: [u8; 16] = core::array::from_fn(|i| 0xf0 + i as u8);
        let (mut counter, mut data) = (start, [0u8; 128]);
        // SAFETY: as above.
        unsafe { aes256_aesni_ctr8(&rk, &mut counter, &mut data) };
        for (i, ks) in data.chunks_exact(16).enumerate() {
            let mut want = start;
            let n = u32::from_be_bytes([start[12], start[13], start[14], start[15]]);
            want[12..].copy_from_slice(&n.wrapping_add(i as u32).to_be_bytes());
            portable::encrypt_block(&sched, &mut want).unwrap();
            assert_eq!(ks, want, "keystream block {i}");
        }
    }

    #[test]
    fn mode_probes_match_the_portable_backend() {
        let Some((sched, rk)) = setup() else { return };
        let enc = |b: &[u8; 16]| {
            let mut b = *b;
            portable::encrypt_block(&sched, &mut b).unwrap();
            b
        };
        let plain: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5c);
        let iv: [u8; 16] = core::array::from_fn(|i| 0x30 + i as u8);

        // Eight blocks out and back.
        let mut d = plain;
        // SAFETY: `setup` found AES-NI (here and below).
        unsafe { aes256_aesni_encrypt8(&rk, &mut d) };
        unsafe { aes256_aesni_decrypt8(&rk, &mut d) };
        assert_eq!(d, plain);

        // CBC: the serial encryption checked block by block, its chain the
        // MAC's, and the parallel decryption back.
        let mut chain = iv;
        let mut want = [0u8; 64];
        let mut c = iv;
        for (i, out) in want.chunks_exact_mut(16).enumerate() {
            let mut x = [0u8; 16];
            for j in 0..16 {
                x[j] = plain[i * 16 + j] ^ c[j];
            }
            c = enc(&x);
            out.copy_from_slice(&c);
        }
        let mut d4: [u8; 64] = plain[..64].try_into().unwrap();
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_cbc_encrypt4(&rk, &mut chain, &mut d4) };
        assert_eq!((d4, chain), (want, c));
        let mut mac = iv;
        let p4: [u8; 64] = plain[..64].try_into().unwrap();
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_cbc_mac4(&rk, &mut mac, &p4) };
        assert_eq!(mac, c);
        let mut d8 = plain;
        let mut ch = iv;
        // CBC decryption of anything is the inverse of the encryption of its
        // output; encrypt with the four-block probe twice.
        let (a, b) = d8.split_at_mut(64);
        let a: &mut [u8; 64] = a.try_into().unwrap();
        let b: &mut [u8; 64] = b.try_into().unwrap();
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_cbc_encrypt4(&rk, &mut ch, a) };
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_cbc_encrypt4(&rk, &mut ch, b) };
        let mut ch2 = iv;
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_cbc_decrypt8(&rk, &mut ch2, &mut d8) };
        assert_eq!((d8, ch2), (plain, ch));

        // Whole-block counter, across the carry out of the low 64 bits.
        let mut ctr = iv;
        ctr[8..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd]);
        let start = ctr;
        let mut ks = [0u8; 128];
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_ctr128_8(&rk, &mut ctr, &mut ks) };
        for (i, got) in ks.chunks_exact(16).enumerate() {
            let c = (u128::from_be_bytes(start).wrapping_add(i as u128)).to_be_bytes();
            assert_eq!(got, enc(&c), "ctr block {i}");
        }
        assert_eq!(
            ctr,
            u128::from_be_bytes(start).wrapping_add(8).to_be_bytes()
        );

        // XTS and OCB, each out and back with the same starting state.
        let (mut t1, mut t2) = (iv, iv);
        let mut d = plain;
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_xts8_encrypt(&rk, &mut t1, &mut d) };
        assert_ne!(d, plain);
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_xts8_decrypt(&rk, &mut t2, &mut d) };
        assert_eq!((d, t1), (plain, t2));
        let l: [[u8; 16]; 64] = core::array::from_fn(|i| [i as u8 ^ 0xa5; 16]);
        let (mut o1, mut s1, mut o2, mut s2) = (iv, [0u8; 16], iv, [0u8; 16]);
        let mut d = plain;
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_ocb8_encrypt(&rk, &mut o1, &mut s1, &l, &mut d) };
        // SAFETY: `setup` found AES-NI.
        unsafe { aes256_aesni_ocb8_decrypt(&rk, &mut o2, &mut s2, &l, &mut d) };
        assert_eq!((d, o1, s1), (plain, o2, s2));
    }

    /// The expansion probes write what `Keys::load` of the portable
    /// schedule holds, both schedules, at each key length.
    #[test]
    fn expansion_probes_match_the_portable_schedule() {
        if setup().is_none() {
            return;
        }
        fn check(key: &[u8], expand: impl Fn(&mut AesniKeys)) {
            let mut got = AesniKeys(x86::Keys::zeroed());
            expand(&mut got);
            let sched = portable::Schedule::expand(key).unwrap();
            // SAFETY: `setup` found AES-NI.
            let want = unsafe { x86::Keys::load(&sched) };
            #[cfg(target_arch = "x86")]
            use core::arch::x86::__m128i;
            #[cfg(target_arch = "x86_64")]
            use core::arch::x86_64::__m128i;
            let bytes = |k: &x86::Keys| -> std::vec::Vec<u8> {
                let (enc, rounds) = k.enc_round_keys();
                let (dec, _) = k.dec_round_keys();
                let mut out = std::vec![rounds as u8];
                for v in enc.iter().chain(dec) {
                    // SAFETY: `__m128i` and `[u8; 16]` are the same size,
                    // and every bit pattern is a valid `[u8; 16]`.
                    out.extend(unsafe { core::mem::transmute::<__m128i, [u8; 16]>(*v) });
                }
                out
            };
            assert_eq!(bytes(&got.0), bytes(&want), "{} bytes", key.len());
        }
        let k: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0x5c);
        // SAFETY: `setup` found AES-NI (each call).
        check(&k[..16], |o| unsafe {
            aes128_aesni_expand(k[..16].try_into().unwrap(), o)
        });
        // SAFETY: as above.
        check(&k[..24], |o| unsafe {
            aes192_aesni_expand(k[..24].try_into().unwrap(), o)
        });
        // SAFETY: as above.
        check(&k, |o| unsafe { aes256_aesni_expand(&k, o) });
    }

    #[test]
    fn vaes_mode_probes_match_the_aesni_kernels() {
        let Some((sched, _)) = setup() else { return };
        if !crate::aes::vaes::available() {
            return;
        }
        // SAFETY: `setup` found AES-NI.
        let keys = unsafe { x86::Keys::load(&sched) };
        let (enc, _) = keys.enc_round_keys();
        let (dec, _) = keys.dec_round_keys();
        let plain: [u8; 1024] = core::array::from_fn(|i| (i as u8).wrapping_mul(97) ^ 0x3c);
        let iv: [u8; 16] = core::array::from_fn(|i| 0xe0 + i as u8);
        let be = |c: &mut [u8; 16]| *c = u128::from_be_bytes(*c).wrapping_add(1).to_be_bytes();
        let le = |c: &mut [u8; 16]| {
            let n = u32::from_le_bytes([c[0], c[1], c[2], c[3]]).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        };

        let (mut a, mut b) = (plain, plain);
        // SAFETY: `available()` found AVX-512F, AVX-512BW, VAES and
        // VPCLMULQDQ, and `setup` AES-NI (here and below).
        unsafe { aes256_vaes512_ctr(&mut a, enc, &iv) };
        // SAFETY: as above.
        unsafe { x86::ctr_be_xor(&keys, &mut iv.clone(), &mut b) };
        assert_eq!(a, b, "ctr");
        let (mut a, mut b) = (plain, plain);
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_le32(&mut a, enc, &iv) };
        // SAFETY: as above.
        unsafe { x86::ctr_le32_xor(&keys, &mut iv.clone(), &mut b) };
        assert_eq!(a, b, "le32 ctr");

        let (mut a, mut b) = (plain, plain);
        let (mut ta, mut tb) = (iv, iv);
        let mut s = XtsScratch([0u8; 512]);
        // SAFETY: as above.
        unsafe { aes256_vaes512_xts_encrypt(&mut a, enc, &mut ta, &mut s) };
        // SAFETY: as above.
        unsafe { x86::xts_blocks::<false>(&keys, &mut tb, &mut b).unwrap() };
        assert_eq!((a, ta), (b, tb), "xts encrypt");
        let mut tc = iv;
        // SAFETY: as above.
        unsafe { aes256_vaes512_xts_decrypt(&mut a, dec, &mut tc, &mut s) };
        assert_eq!((a, tc), (plain, tb), "xts decrypt");

        let (mut a, mut b) = (plain, plain);
        let (mut ca, mut cb) = (iv, iv);
        // SAFETY: as above.
        unsafe { aes256_vaes512_cbc_decrypt(&mut a, dec, &mut ca) };
        // SAFETY: as above.
        unsafe { x86::cbc_decrypt(&keys, &mut cb, &mut b).unwrap() };
        assert_eq!((a, ca), (b, cb), "cbc decrypt");

        // Each one-group probe is its two-group sibling run once per group.
        let halves = |x: &[u8; 1024]| -> ([u8; 512], [u8; 512]) {
            (x[..512].try_into().unwrap(), x[512..].try_into().unwrap())
        };
        let (mut a, mut b) = (plain, plain);
        // SAFETY: as above (here to the end).
        unsafe { aes256_vaes512_ctr(&mut a, enc, &iv) };
        let (mut h0, mut h1) = halves(&b);
        let mut c1 = iv;
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_g1(&mut h0, enc, &c1) };
        for _ in 0..32 {
            be(&mut c1);
        }
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_g1(&mut h1, enc, &c1) };
        b[..512].copy_from_slice(&h0);
        b[512..].copy_from_slice(&h1);
        assert_eq!(a, b, "ctr g1");

        let (mut a, mut b) = (plain, plain);
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_le32(&mut a, enc, &iv) };
        let (mut h0, mut h1) = halves(&b);
        let mut c1 = iv;
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_le32_g1(&mut h0, enc, &c1) };
        for _ in 0..32 {
            le(&mut c1);
        }
        // SAFETY: as above.
        unsafe { aes256_vaes512_ctr_le32_g1(&mut h1, enc, &c1) };
        b[..512].copy_from_slice(&h0);
        b[512..].copy_from_slice(&h1);
        assert_eq!(a, b, "le32 ctr g1");

        for dec_side in [false, true] {
            let rk = if dec_side { dec } else { enc };
            let (mut a, b) = (plain, plain);
            let (mut ta, mut tb) = (iv, iv);
            // SAFETY: as above.
            unsafe {
                if dec_side {
                    aes256_vaes512_xts_decrypt(&mut a, rk, &mut ta, &mut s)
                } else {
                    aes256_vaes512_xts_encrypt(&mut a, rk, &mut ta, &mut s)
                }
            };
            let (mut h0, mut h1) = halves(&b);
            for h in [&mut h0, &mut h1] {
                // SAFETY: as above.
                unsafe {
                    if dec_side {
                        aes256_vaes512_xts_decrypt_g1(h, rk, &mut tb, &mut s)
                    } else {
                        aes256_vaes512_xts_encrypt_g1(h, rk, &mut tb, &mut s)
                    }
                };
            }
            assert_eq!((&a[..512], &a[512..], ta), (&h0[..], &h1[..], tb), "xts g1");
        }

        let (mut a, b) = (plain, plain);
        let (mut ca, mut cb) = (iv, iv);
        // SAFETY: as above.
        unsafe { aes256_vaes512_cbc_decrypt(&mut a, dec, &mut ca) };
        let (mut h0, mut h1) = halves(&b);
        // SAFETY: as above.
        unsafe { aes256_vaes512_cbc_decrypt_g1(&mut h0, dec, &mut cb) };
        // SAFETY: as above.
        unsafe { aes256_vaes512_cbc_decrypt_g1(&mut h1, dec, &mut cb) };
        assert_eq!(
            (&a[..512], &a[512..], ca),
            (&h0[..], &h1[..], cb),
            "cbc decrypt g1"
        );

        // POLYVAL: the loop folds one group at a time into the accumulator,
        // whatever the tables hold.
        let pw = PolyvalPowers(core::array::from_fn(|i| {
            core::array::from_fn(|j| (i * 16 + j) as u8 ^ 0x5d)
        }));
        let pk = PolyvalPowers(core::array::from_fn(|i| {
            core::array::from_fn(|j| (i * 16 + j) as u8 ^ 0xa2)
        }));
        let data: [u8; 512] = plain[..512].try_into().unwrap();
        let (mut x, mut y) = ([7u8; 16], [7u8; 16]);
        // SAFETY: as above.
        unsafe { polyval_vpclmul512(&data, &mut x, &pw, &pk) };
        for g in data.chunks_exact(256) {
            // SAFETY: as above.
            unsafe { polyval_vpclmul512_g1(g.try_into().unwrap(), &mut y, &pw, &pk) };
        }
        assert_eq!(x, y, "polyval g1");
    }

    #[test]
    fn polyval_probes_match_the_portable_route() {
        if setup().is_none() {
            return;
        }
        let h: [u8; 16] = core::array::from_fn(|i| 0x91 ^ (i as u8).wrapping_mul(37));
        let blocks: [u8; 384] = core::array::from_fn(|i| (i as u8).wrapping_mul(53) ^ 0x17);
        let mut want = crate::polyval::Polyval::new_portable(h);
        want.update_padded(&blocks);
        want.update_padded(&blocks[..16]);
        let want = want.finish();

        // The GHASH key and its powers, as `Polyval` makes them.
        let mut hr = h;
        hr.reverse();
        let v = u128::from_be_bytes(hr);
        let hg = ((v >> 1) ^ (0u128.wrapping_sub(v & 1) & (0xe1u128 << 120))).to_be_bytes();
        let mut powers = [hg; 8];
        for i in 1..8 {
            let mut p = powers[i - 1];
            // SAFETY: `setup` found PCLMULQDQ and SSSE3.
            unsafe { crate::clmul::mul(&mut p, &hg) };
            powers[i] = p;
        }
        let mut acc = [0u8; 16];
        // SAFETY: as above.
        unsafe { polyval_clmul_absorb8(&mut acc, &powers, &blocks) };
        let first: [u8; 16] = blocks[..16].try_into().unwrap();
        // SAFETY: as above.
        unsafe { polyval_clmul_mul(&mut acc, &first, &hg) };
        assert_eq!(acc, want);
    }

    #[test]
    fn short_gcm_probes_match_the_shipped_path() {
        let Some((sched, rk)) = setup() else { return };
        // SAFETY: `setup` found AES-NI.
        let keys = unsafe { x86::Keys::load(&sched) };
        let (enc_rk, rounds) = keys.enc_round_keys();
        // SAFETY: `setup` found AES-NI, PCLMULQDQ and SSSE3.
        let hk = GcmKey(unsafe { HashKey::new(enc_rk, rounds, Kernel::Clmul8) });
        let j0: [u8; 16] = core::array::from_fn(|i| if i == 15 { 1 } else { 0x40 + i as u8 });
        let aad: [u8; 13] = core::array::from_fn(|i| 0xa0 + i as u8);
        let plain: [u8; 31] = core::array::from_fn(|i| (i as u8).wrapping_mul(13));

        let mut want = plain;
        // SAFETY: `hk` was made above, on this CPU.
        let want_tag =
            unsafe { gcm_x86::seal_or_open(enc_rk, rounds, &hk.0, &j0, &aad, &mut want, true) };

        let mut sealed = plain;
        // SAFETY: as `setup` found.
        let tag = unsafe { gcm_short_seal(&rk, &hk, &j0, &aad, &mut sealed) };
        assert_eq!((sealed, tag), (want, want_tag));

        let mut opened = sealed;
        // SAFETY: as `setup` found.
        let tag = unsafe { gcm_short_open(&rk, &hk, &j0, &aad, &mut opened) };
        assert_eq!((opened, tag), (plain, want_tag));
    }
}

/// The 128-, 256- and 512-bit AES-GCM loops (`gcm_x86_asm`) at AES-256, and
/// the twist of a power of `H`. Each seal and open runs its loop over a fixed
/// count of groups; the loop's back edge is the only branch, and its counter
/// is that count. What the library adds around them -- choosing the call by
/// the message length -- branches only on lengths.
/// The 512-bit VAES mode kernels (`modes_x86_asm`) at AES-256, each over two
/// groups, and POLYVAL's VPCLMULQDQ loop over two.
#[cfg(all(target_arch = "x86_64", not(ic_approved_only)))]
mod vaes_modes {
    use crate::modes_x86_asm as k;
    use core::arch::x86_64::*;

    /// POLYVAL's sixteen twisted powers, or their Karatsuba halves, aligned to
    /// a cache line as the kernel's `zmm` loads are.
    #[repr(C, align(64))]
    pub struct PolyvalPowers(pub [[u8; 16]; 16]);

    /// Thirty-two blocks' tweaks, between XTS's two XORs.
    #[repr(C, align(64))]
    pub struct XtsScratch(pub [u8; 512]);

    /// SP 800-38A CTR over two groups of thirty-two blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW and VAES.
    pub unsafe fn aes256_vaes512_ctr(data: &mut [u8; 1024], rk: &[__m128i; 15], ctr: &[u8; 16]) {
        // SAFETY: the caller has the features; `data` is two groups; `rk`
        // is AES-256's 15 round keys; `ctr` is 16 bytes (a carry out of its
        // low half is the caller's to avoid, and does not change the code).
        unsafe {
            k::ctr_groups::<14, false>(data.as_mut_ptr(), 2, ctr.as_ptr(), rk.as_ptr().cast())
        }
    }

    /// AES-GCM-SIV's counter over two groups.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_ctr`].
    pub unsafe fn aes256_vaes512_ctr_le32(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        ctr: &[u8; 16],
    ) {
        // SAFETY: as above.
        unsafe { k::ctr_groups::<14, true>(data.as_mut_ptr(), 2, ctr.as_ptr(), rk.as_ptr().cast()) }
    }

    /// XTS over two groups, encrypting.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    pub unsafe fn aes256_vaes512_xts_encrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut XtsScratch,
    ) {
        // SAFETY: the caller has the features; `data` is two groups,
        // `scratch` 512 bytes, `tweak` 16; `rk` is AES-256's.
        unsafe {
            k::xts_groups::<14, false>(
                data.as_mut_ptr(),
                2,
                tweak.as_mut_ptr(),
                scratch.0.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// XTS over two groups, decrypting, `rk` the inverse cipher's keys.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_xts_encrypt`].
    pub unsafe fn aes256_vaes512_xts_decrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut XtsScratch,
    ) {
        // SAFETY: as above.
        unsafe {
            k::xts_groups::<14, true>(
                data.as_mut_ptr(),
                2,
                tweak.as_mut_ptr(),
                scratch.0.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// CBC decryption over two groups, `rk` the inverse cipher's keys.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_ctr`].
    pub unsafe fn aes256_vaes512_cbc_decrypt(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        chain: &mut [u8; 16],
    ) {
        // SAFETY: the caller has the features; `data` is two groups, `chain`
        // 16 bytes; `rk` is AES-256's inverse cipher's.
        unsafe {
            k::cbc_decrypt_groups::<14>(
                data.as_mut_ptr(),
                2,
                chain.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// POLYVAL over two groups of sixteen blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW and VPCLMULQDQ.
    pub unsafe fn polyval_vpclmul512(
        data: &[u8; 512],
        acc: &mut [u8; 16],
        pw: &PolyvalPowers,
        pk: &PolyvalPowers,
    ) {
        // SAFETY: the caller has the features; `data` is two groups of 256
        // bytes; `acc` 16; `pw` and `pk` 256 each.
        unsafe {
            k::polyval_groups(
                data.as_ptr(),
                2,
                acc.as_mut_ptr(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
            )
        }
    }

    /// [`aes256_vaes512_ctr`] over one group, the count the constant 1 (for
    /// a proof with a fixed trip count; likewise each `_g1` below).
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_ctr`].
    pub unsafe fn aes256_vaes512_ctr_g1(data: &mut [u8; 512], rk: &[__m128i; 15], ctr: &[u8; 16]) {
        // SAFETY: as there, with `data` one group.
        unsafe {
            k::ctr_groups_g1::<14, false>(data.as_mut_ptr(), ctr.as_ptr(), rk.as_ptr().cast())
        }
    }

    /// [`aes256_vaes512_ctr_le32`] over one group.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_ctr`].
    pub unsafe fn aes256_vaes512_ctr_le32_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        ctr: &[u8; 16],
    ) {
        // SAFETY: as above.
        unsafe { k::ctr_groups_g1::<14, true>(data.as_mut_ptr(), ctr.as_ptr(), rk.as_ptr().cast()) }
    }

    /// [`aes256_vaes512_xts_encrypt`] over one group.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_xts_encrypt`].
    pub unsafe fn aes256_vaes512_xts_encrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut XtsScratch,
    ) {
        // SAFETY: as there, with `data` one group.
        unsafe {
            k::xts_groups_g1::<14, false>(
                data.as_mut_ptr(),
                tweak.as_mut_ptr(),
                scratch.0.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// [`aes256_vaes512_xts_decrypt`] over one group.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_xts_encrypt`].
    pub unsafe fn aes256_vaes512_xts_decrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        tweak: &mut [u8; 16],
        scratch: &mut XtsScratch,
    ) {
        // SAFETY: as above.
        unsafe {
            k::xts_groups_g1::<14, true>(
                data.as_mut_ptr(),
                tweak.as_mut_ptr(),
                scratch.0.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// [`aes256_vaes512_cbc_decrypt`] over one group.
    ///
    /// # Safety
    ///
    /// As [`aes256_vaes512_ctr`].
    pub unsafe fn aes256_vaes512_cbc_decrypt_g1(
        data: &mut [u8; 512],
        rk: &[__m128i; 15],
        chain: &mut [u8; 16],
    ) {
        // SAFETY: as there, with `data` one group.
        unsafe {
            k::cbc_decrypt_groups_g1::<14>(
                data.as_mut_ptr(),
                chain.as_mut_ptr(),
                rk.as_ptr().cast(),
            )
        }
    }

    /// [`polyval_vpclmul512`] over one group of sixteen blocks.
    ///
    /// # Safety
    ///
    /// As [`polyval_vpclmul512`].
    pub unsafe fn polyval_vpclmul512_g1(
        data: &[u8; 256],
        acc: &mut [u8; 16],
        pw: &PolyvalPowers,
        pk: &PolyvalPowers,
    ) {
        // SAFETY: as there, with `data` one group.
        unsafe {
            k::polyval_groups_g1(
                data.as_ptr(),
                acc.as_mut_ptr(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
            )
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod gcm {
    use crate::gcm_x86_asm as k;
    use core::arch::x86_64::*;

    /// Sixteen powers of `H` (or their Karatsuba factors), aligned as the
    /// eight-block kernel's legacy-encoded memory operands require.
    #[repr(C, align(16))]
    pub struct Powers(pub [[u8; 16]; 16]);

    /// Sixteen powers of `H` (or their Karatsuba factors) for the 512-bit
    /// kernel, aligned to a cache line as its `zmm` loads are.
    #[repr(C, align(64))]
    pub struct ZmmPowers(pub [[u8; 16]; 16]);

    /// Thirty-two powers of `H` (or their Karatsuba factors) for the 512-bit
    /// kernel's thirty-two-block loop, aligned as [`ZmmPowers`].
    #[repr(C, align(64))]
    pub struct ZmmPowers32(pub [[u8; 16]; 32]);

    /// Three groups of eight blocks sealed: one alone, two stitched
    /// iterations, the last group hashed alone. `st` is the accumulator, then
    /// the counter.
    ///
    /// # Safety
    ///
    /// The CPU must have AES-NI, `PCLMULQDQ` and SSSE3.
    pub unsafe fn gcm_clmul8_seal(
        data: &mut [u8; 384],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as the caller guarantees; every region is the size the
        // kernel's contract names.
        unsafe {
            k::x8_seal::<14>(
                data.as_mut_ptr(),
                2,
                rk.as_ptr().cast(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// Three groups of eight blocks opened, each hashed by its own iteration.
    ///
    /// # Safety
    ///
    /// As [`gcm_clmul8_seal`].
    pub unsafe fn gcm_clmul8_open(
        data: &mut [u8; 384],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::x8_open::<14>(
                data.as_mut_ptr(),
                3,
                rk.as_ptr().cast(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// One group of eight blocks sealed alone, as a one-group message is:
    /// counter mode, then GHASH.
    ///
    /// # Safety
    ///
    /// As [`gcm_clmul8_seal`].
    pub unsafe fn gcm_clmul8_group(
        data: &mut [u8; 128],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::x8_aes::<14>(data.as_mut_ptr(), rk.as_ptr().cast(), st.as_mut_ptr());
            k::x8_ghash(
                data.as_ptr(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            );
        }
    }

    /// [`gcm_clmul8_seal`] on the sixteen-block kernel: three groups.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX2, `VAES` and `VPCLMULQDQ`.
    pub unsafe fn gcm_vaes256_seal(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::y16_seal::<14>(
                data.as_mut_ptr(),
                2,
                rk.as_ptr().cast(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// [`gcm_clmul8_open`] on the sixteen-block kernel.
    ///
    /// # Safety
    ///
    /// As [`gcm_vaes256_seal`].
    pub unsafe fn gcm_vaes256_open(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::y16_open::<14>(
                data.as_mut_ptr(),
                3,
                rk.as_ptr().cast(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// [`gcm_clmul8_group`] on the sixteen-block kernel.
    ///
    /// # Safety
    ///
    /// As [`gcm_vaes256_seal`].
    pub unsafe fn gcm_vaes256_group(
        data: &mut [u8; 256],
        rk: &[__m128i; 15],
        pw: &Powers,
        pk: &Powers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::y16_aes::<14>(data.as_mut_ptr(), rk.as_ptr().cast(), st.as_mut_ptr());
            k::y16_ghash(
                data.as_ptr(),
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            );
        }
    }

    /// [`gcm_vaes256_seal`] on the 512-bit kernel: three groups of sixteen
    /// blocks.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    pub unsafe fn gcm_vaes512_seal(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &ZmmPowers,
        pk: &ZmmPowers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: the caller has the features. `data` is three 256-byte groups;
        // `rk` is the 15 round keys of AES-256 with round key 14 last, so
        // `rk_last` and `rounds` (14) are its; `pw` and `pk` are 256 bytes;
        // `st` is 32.
        unsafe {
            k::zmm_groups::<true>(
                data.as_mut_ptr(),
                3,
                rk.as_ptr().cast(),
                rk.as_ptr().add(14).cast(),
                14,
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// [`gcm_vaes256_open`] on the 512-bit kernel.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    pub unsafe fn gcm_vaes512_open(
        data: &mut [u8; 768],
        rk: &[__m128i; 15],
        pw: &ZmmPowers,
        pk: &ZmmPowers,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::zmm_groups::<false>(
                data.as_mut_ptr(),
                3,
                rk.as_ptr().cast(),
                rk.as_ptr().add(14).cast(),
                14,
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// [`gcm_vaes512_seal`] on the thirty-two-block loop: two groups of
    /// thirty-two blocks, `zmm32_groups`.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    pub unsafe fn gcm_vaes512x32_seal(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        pw: &ZmmPowers32,
        pk: &ZmmPowers32,
        st: &mut [u8; 32],
    ) {
        // SAFETY: the caller has the features. `data` is two 512-byte groups;
        // `rk` and the rounds are as in `gcm_vaes512_seal`; `pw` and `pk` are
        // 512 bytes; `st` is 32.
        unsafe {
            k::zmm32_groups::<true>(
                data.as_mut_ptr(),
                2,
                rk.as_ptr().cast(),
                rk.as_ptr().add(14).cast(),
                14,
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// [`gcm_vaes512x32_seal`] opening.
    ///
    /// # Safety
    ///
    /// The CPU must have AVX-512F, AVX-512BW, VAES and VPCLMULQDQ.
    pub unsafe fn gcm_vaes512x32_open(
        data: &mut [u8; 1024],
        rk: &[__m128i; 15],
        pw: &ZmmPowers32,
        pk: &ZmmPowers32,
        st: &mut [u8; 32],
    ) {
        // SAFETY: as above.
        unsafe {
            k::zmm32_groups::<false>(
                data.as_mut_ptr(),
                2,
                rk.as_ptr().cast(),
                rk.as_ptr().add(14).cast(),
                14,
                pw.0.as_ptr().cast(),
                pk.0.as_ptr().cast(),
                st.as_mut_ptr(),
            )
        }
    }

    /// A power of `H` multiplied by `x^-1`, as the key setup twists each one:
    /// a shift and a masked XOR, on a secret's top bit.
    pub fn gcm_twist(h: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        // SAFETY: both are 16 bytes; the load and store are unaligned. SSE2
        // is part of x86-64.
        unsafe {
            let t = k::twist(_mm_loadu_si128(h.as_ptr().cast()));
            _mm_storeu_si128(out.as_mut_ptr().cast(), t);
        }
        out
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use crate::chacha::{avx2, poly64, poly_avx2, poly_ifma, zmm};
    use core::arch::x86_64::*;
    use core::mem::ManuallyDrop;

    /// Sixteen ChaCha20 blocks from `counter`, xored into `data`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F.
    pub unsafe fn chacha20_zmm_group(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        data: &mut [u8; zmm::STRIDE],
    ) {
        // Built in place, as the library builds it. Not dropped, so the probe
        // holds the kernel and its constructor and not the wipe's loop, which
        // is over a fixed sixteen words: the state's 64 bytes stay in the
        // probe's frame, where the library's callers wipe theirs on drop.
        let mut start = ManuallyDrop::new(zmm::Start::zeroed());
        start.fill(key, nonce, counter);
        // SAFETY: as the caller guarantees.
        unsafe { zmm::group(&start, data) }
    }

    /// Thirty-two ChaCha20 blocks from `counter`, xored into `data`: two
    /// groups, so the step between groups (the counter by 16, the pointer by
    /// 1024) is compiled in, around two copies of the block.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F.
    pub unsafe fn chacha20_zmm_groups2(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        data: &mut [u8; 2 * zmm::STRIDE],
    ) {
        // As above.
        let mut start = ManuallyDrop::new(zmm::Start::zeroed());
        start.fill(key, nonce, counter);
        // SAFETY: as the caller guarantees.
        unsafe { zmm::groups2(&start, data) }
    }

    /// # Safety
    ///
    /// The CPU must support AVX2. Its only callers, `poly1305_avx2_step` and
    /// `poly1305_avx2_finish`, are `unsafe` and carry the same requirement.
    #[inline]
    #[target_feature(enable = "avx2")]
    unsafe fn limbs(h: &[[u64; 4]; 5]) -> poly_avx2::Limbs {
        // SAFETY: each row is 32 bytes, the width of the load.
        core::array::from_fn(|j| unsafe { _mm256_loadu_si256(h[j].as_ptr() as *const __m256i) })
    }

    /// One four-lane Poly1305 step: `h * r^4 + blocks`, carried.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn poly1305_avx2_step(
        h: &[[u64; 4]; 5],
        r4: &[u32; 5],
        blocks: &[u8; 64],
    ) -> [[u64; 4]; 5] {
        // SAFETY: AVX2, as the caller guarantees.
        let next = unsafe { poly_avx2::step(&limbs(h), &poly_avx2::Mul::splat(r4), blocks) };
        let mut out = [[0u64; 4]; 5];
        for (o, v) in out.iter_mut().zip(next) {
            // SAFETY: each row is 32 bytes, the width of the store.
            unsafe { _mm256_storeu_si256(o.as_mut_ptr() as *mut __m256i, v) };
        }
        out
    }

    /// The last multiplication, by a different power in each lane, and the
    /// sum of the lanes.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    pub unsafe fn poly1305_avx2_finish(h: &[[u64; 4]; 5], powers: &[[u32; 5]; 4]) -> [u64; 5] {
        let last = poly_avx2::Mul::lanes([&powers[0], &powers[1], &powers[2], &powers[3]]);
        // SAFETY: AVX2, as the caller guarantees.
        unsafe { poly_avx2::finish(&limbs(h), &last) }
    }

    /// Poly1305's eight-lane AVX-512 IFMA run over four 128-byte groups
    /// from the accumulator `acc`, under `r` and `r^2`, `r^3`, `r^4`: the
    /// table's conversions, the powers' multiplication, three steps, the last
    /// multiplication by a different power in each lane and the lane sums,
    /// and their carry back to radix `2^26`. The table's wipe on drop, a
    /// loop over fixed counts, is left out by `ManuallyDrop`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F and AVX-512 IFMA.
    pub unsafe fn poly1305_ifma(
        acc: &[u32; 5],
        r: &[u32; 5],
        powers: &[[u32; 5]; 3],
        data: &[u8; 512],
    ) -> [u64; 5] {
        let mut t = ManuallyDrop::new(poly_ifma::Table::new(acc, r, powers));
        // SAFETY: as the caller guarantees; `data` is four groups.
        let s = unsafe { poly_ifma::lanes(&mut t, data.as_ptr(), 4) };
        poly_ifma::from_lanes(s)
    }

    /// Two ChaCha20 blocks on AVX2, side by side in each register: the short
    /// messages' kernel, which gives an AEAD its Poly1305 key and its first
    /// block of keystream.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_pair(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 128],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::pair(key, nonce, counter, out) }
    }

    /// Four ChaCha20 blocks on AVX2, as two such pairs.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_two_pairs(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 256],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::two_pairs(key, nonce, counter, out) }
    }

    /// The eight-block kernel's keystream scratch, as the library holds it.
    /// The probe takes it from its caller, so the probe itself zeroes and
    /// wipes nothing; the library's wipe is `Scratch`'s, outside the kernel.
    #[repr(C, align(32))]
    pub struct Ws8(avx2::Words);

    /// Eight ChaCha20 blocks on AVX2, xored into `out`, the keystream going
    /// through `ws`: the message kernel the library runs over whole 512-byte
    /// groups.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_eight_blocks(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 512],
        ws: &mut Ws8,
    ) {
        // SAFETY: as the caller guarantees; `out` is `avx2::STRIDE` bytes.
        unsafe { avx2::eight_blocks(key, nonce, counter, out, &mut ws.0) }
    }

    /// The radix-2^64 Poly1305 state, as the stitched kernel takes it: `h`,
    /// `r` and `s`. The probe takes it from its caller, as it does `Ws8`.
    pub struct Poly64(poly64::State);

    /// The eight-block kernel with Poly1305 in radix 2^64 stitched into its
    /// rounds: eight ChaCha20 blocks xored into `out` through `ws`, and the
    /// thirty-two blocks of `mac` absorbed into `poly`. The AEAD's AVX2 path
    /// over whole groups.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_eight_blocks_mac(
        key: &[u8; 32],
        nonce: &[u8; 12],
        counter: u32,
        out: &mut [u8; 512],
        mac: &[u8; 512],
        ws: &mut Ws8,
        poly: &mut Poly64,
    ) {
        // SAFETY: as the caller guarantees; `out` and `mac` are each
        // `avx2::STRIDE` bytes, borrowed by nothing else.
        unsafe {
            avx2::eight_blocks_mac(
                key,
                nonce,
                counter,
                out.as_mut_ptr(),
                mac.as_ptr(),
                &mut ws.0,
                &mut poly.0,
            )
        }
    }

    /// Blocks 0 and 1 for the short AEAD path on AVX-512F + AVX-512VL
    /// (`zmm::short_pair_vl::<false>`): writes the 32-byte Poly1305 key and
    /// 64-byte block 1 keystream, zeroing `ymm0..ymm5` before exit.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F and AVX-512VL.
    pub unsafe fn chacha20_short_pair_vl(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { zmm::short_pair_vl::<false>(key, nonce, poly_key, block1) }
    }

    /// Blocks 0 and 1 for the exact 64-byte short AEAD seal path on AVX-512F +
    /// AVX-512VL (`zmm::short_pair_vl::<true>`): writes the 32-byte Poly1305
    /// key and XORs block 1 in place into `block1`, zeroing `ymm0..ymm5`
    /// before exit.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F and AVX-512VL.
    pub unsafe fn chacha20_short_pair_vl_xor(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { zmm::short_pair_vl::<true>(key, nonce, poly_key, block1) }
    }

    /// Blocks 0..=3 for the short AEAD path (`65..=192 B`) on AVX-512F
    /// (`zmm::short_quad`): writes the 32-byte Poly1305 key and 192-byte
    /// keystream, zeroing `zmm0..zmm5` before exit.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX-512F.
    pub unsafe fn chacha20_short_quad(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        stream: &mut [u8; 192],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { zmm::short_quad(key, nonce, poly_key, stream) }
    }

    /// Blocks 0 and 1 for the short AEAD path on AVX2
    /// (`avx2::short_pair_aead::<false>`): keystream store mode.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_short_pair(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::short_pair_aead::<false>(key, nonce, poly_key, block1) }
    }

    /// Blocks 0 and 1 for the exact 64-byte short AEAD seal path on AVX2
    /// (`avx2::short_pair_aead::<true>`): in-register XOR mode.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    pub unsafe fn chacha20_avx2_short_pair_xor(
        key: &[u8; 32],
        nonce: &[u8; 12],
        poly_key: &mut [u8; 32],
        block1: &mut [u8; 64],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { avx2::short_pair_aead::<true>(key, nonce, poly_key, block1) }
    }

    /// The AEAD's tag in radix 2^64, under the one-time key `key`, over
    /// thirteen bytes of associated data and sixty-four of ciphertext -- a
    /// TLS 1.2 record's header and a short record -- so that both the padded
    /// partial block and the whole blocks are in the code read. No feature
    /// needed: `MUL`, `ADC` and masks.
    pub fn poly1305_short(key: &[u8; 32], aad: &[u8; 13], ct: &[u8; 64]) -> [u8; 16] {
        poly64::aead_tag(key, aad, ct)
    }
}

/// The ARMv8 AES and `PMULL` GHASH backends (`aes::aarch64`, `pmull`), for
/// the `aarch64-unknown-linux-gnu` target of `scripts/check-ct.py`. AES is
/// held at AES-256, fourteen rounds, so the round count is a constant in the
/// code read; the library's own branches on it are on the key length.
/// Compiled to be read, never run by the audit.
#[cfg(all(target_arch = "aarch64", feature = "aarch64-crypto"))]
mod armv8 {
    use crate::aes::aarch64::{self as aes, Keys};
    use crate::aes::portable::Schedule;
    use crate::pmull;

    /// The ARM path's key setup after expansion: the round keys into
    /// registers and the equivalent inverse cipher's keys through `AESIMC`.
    /// Read inlined into the probes below, not on its own: returning the
    /// keys would copy them out with a call to `memcpy`.
    ///
    /// # Safety
    ///
    /// The CPU must have the AES instructions.
    #[target_feature(enable = "neon,aes")]
    #[inline]
    unsafe fn aes256_armv8_load(round_keys: &[u8; 240]) -> Keys {
        let sched = Schedule::from_aes256_round_keys(round_keys);
        // SAFETY: as the caller guarantees.
        unsafe { Keys::load(&sched) }
    }

    /// One block encrypted under an AES-256 key, loaded as above.
    ///
    /// # Safety
    ///
    /// As [`aes256_armv8_load`].
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn aes256_armv8_encrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let keys = aes256_armv8_load(round_keys);
            // The length is the block's, so this cannot fail.
            let _ = aes::encrypt_block(&keys, block);
        }
    }

    /// One block decrypted under an AES-256 key, loaded as above.
    ///
    /// # Safety
    ///
    /// As [`aes256_armv8_load`].
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn aes256_armv8_decrypt(round_keys: &[u8; 240], block: &mut [u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let keys = aes256_armv8_load(round_keys);
            let _ = aes::decrypt_block(&keys, block);
        }
    }

    /// One batch of `PARALLEL_BLOCKS` (four) blocks encrypted together, the
    /// path counter mode takes.
    ///
    /// # Safety
    ///
    /// As [`aes256_armv8_load`].
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn aes256_armv8_encrypt4(round_keys: &[u8; 240], data: &mut [u8; 64]) {
        // SAFETY: as the caller guarantees.
        unsafe {
            let keys = aes256_armv8_load(round_keys);
            let _ = aes::encrypt_blocks(&keys, data);
        }
    }

    /// One GHASH multiplication, `x = x * h`, on `PMULL`.
    ///
    /// # Safety
    ///
    /// The CPU must have `PMULL` (the `aes` feature).
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn ghash_pmull_mul(x: &mut [u8; 16], h: &[u8; 16]) {
        // SAFETY: as the caller guarantees.
        unsafe { pmull::mul(x, h) }
    }

    /// Three groups of eight blocks absorbed against eight powers of `H`.
    ///
    /// # Safety
    ///
    /// As [`ghash_pmull_mul`].
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn ghash_pmull_absorb8(
        acc: &mut [u8; 16],
        powers: &[[u8; 16]; 8],
        blocks: &[u8; 384],
    ) {
        // SAFETY: as the caller guarantees.
        unsafe { pmull::absorb8(acc, powers, blocks) }
    }
}

/// The ARMv8 probe wrappers, executed. The audit only reads them; these run
/// each one on fixed inputs and hold it to an independent answer, so a wrapper
/// that compiles but computes the wrong thing fails here. Needs the
/// instructions, so it runs under QEMU (`scripts/test-aarch64.sh`), and asserts
/// the detection rather than skipping: a probe that never ran is not a pass.
#[cfg(all(test, target_arch = "aarch64", feature = "aarch64-crypto"))]
mod armv8_probe_tests {
    use super::armv8::*;
    use crate::aes::portable;
    use crate::armv8_ghash_model::tests::check_mul;
    use crate::gcm::portable_ghash_mul;

    /// FIPS 197, Appendix C.3: AES-256, key 00 01 .. 1f, plaintext
    /// 00 11 22 .. ff, ciphertext 8e a2 b7 ca 51 67 45 bf ea fc 49 90 4b 49 60 89.
    const C3_CIPHERTEXT: [u8; 16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60,
        0x89,
    ];

    /// The expanded AES-256 schedule as the probes take it: fifteen round keys
    /// of sixteen bytes, in order.
    fn round_keys(sched: &portable::Schedule) -> [u8; 240] {
        let mut out = [0u8; 240];
        for (r, chunk) in out.chunks_exact_mut(16).enumerate() {
            chunk.copy_from_slice(sched.round_key(r));
        }
        out
    }

    #[test]
    fn aes256_probes_match_fips197_and_the_portable_backend() {
        assert!(
            crate::aes::armv8_aes_available(),
            "no ARMv8 AES instructions: the probes were not run"
        );
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let sched = portable::Schedule::expand(&key).unwrap();
        let rk = round_keys(&sched);
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x11));

        let mut enc = plain;
        // SAFETY: guarded by the detection above.
        unsafe { aes256_armv8_encrypt(&rk, &mut enc) };
        assert_eq!(
            enc, C3_CIPHERTEXT,
            "aes256_armv8_encrypt against FIPS 197 C.3"
        );

        let mut dec = C3_CIPHERTEXT;
        // SAFETY: guarded by the detection above.
        unsafe { aes256_armv8_decrypt(&rk, &mut dec) };
        assert_eq!(dec, plain, "aes256_armv8_decrypt against FIPS 197 C.3");

        // Other blocks, against the portable backend.
        for seed in 0..8u8 {
            let block: [u8; 16] =
                core::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8));
            let mut want = block;
            portable::encrypt_block(&sched, &mut want).unwrap();
            let mut got = block;
            // SAFETY: guarded by the detection above.
            unsafe { aes256_armv8_encrypt(&rk, &mut got) };
            assert_eq!(got, want, "aes256_armv8_encrypt, seed {seed}");
        }

        // The four-block batch, which takes its own path through the rounds.
        let batch: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ 0x5a);
        let mut want = batch;
        for block in want.chunks_exact_mut(16) {
            portable::encrypt_block(&sched, block).unwrap();
        }
        let mut got = batch;
        // SAFETY: guarded by the detection above.
        unsafe { aes256_armv8_encrypt4(&rk, &mut got) };
        assert_eq!(got, want, "aes256_armv8_encrypt4");
    }

    #[test]
    fn ghash_probes_match_the_portable_multiply() {
        assert!(
            ic_core::cpu::has_ghash_pmull(),
            "no PMULL: the probes were not run"
        );
        // SAFETY: guarded by the detection above.
        check_mul(|x, h| unsafe { ghash_pmull_mul(x, h) });

        // Eight powers of a fixed H, H^1 .. H^8, and three groups of eight
        // blocks, held to the serial portable absorb.
        let h: [u8; 16] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x3b) ^ 0xa5);
        let mut powers = [h; 8];
        for i in 1..8 {
            let mut p = powers[i - 1];
            portable_ghash_mul(&mut p, &h);
            powers[i] = p;
        }
        let blocks: [u8; 384] =
            core::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
        let start: [u8; 16] = core::array::from_fn(|i| 0x80 ^ i as u8);
        let mut want = start;
        for block in blocks.chunks_exact(16) {
            for (w, b) in want.iter_mut().zip(block) {
                *w ^= b;
            }
            portable_ghash_mul(&mut want, &h);
        }
        let mut got = start;
        // SAFETY: guarded by the detection above.
        unsafe { ghash_pmull_absorb8(&mut got, &powers, &blocks) };
        assert_eq!(
            got, want,
            "ghash_pmull_absorb8 against the serial portable GHASH"
        );
    }
}
