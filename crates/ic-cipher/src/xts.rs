//! AES-XTS: the tweakable mode for storage (IEEE 1619-2018, NIST SP 800-38E).
//!
//! XTS encrypts a *data unit* -- a disk sector, a page -- under two AES keys:
//! the second turns the unit's tweak (its sector number) into a starting
//! value, which is multiplied by the primitive element of GF(2^128) once per
//! block, and the first encrypts each block between two XORs with that value.
//! Because every block has its own mask, equal blocks in different places
//! encrypt differently; because there is no chaining, a sector can be read or
//! written on its own. A final partial block is handled by ciphertext
//! stealing, so a data unit need not be a multiple of 16 bytes -- but it must
//! be at least 16.
//!
//! # This is not authenticated encryption
//!
//! XTS provides confidentiality only, and a weak form of it: an attacker who
//! can see two versions of the same sector can tell which 16-byte blocks
//! changed, and can swap or roll back whole sectors undetected. A flipped
//! ciphertext bit scrambles one block of plaintext and nothing else.
//! SP 800-38E approves it for the confidentiality of data on storage devices
//! and for nothing else. Do not use it for messages, for network traffic or for
//! a database field; use an AEAD. Where it is the right tool, integrity needs
//! a separate mechanism.
//!
//! # Keys
//!
//! The key is the two AES keys back to back: 32 bytes for AES-128 and 64 for
//! AES-256. SP 800-38E requires the halves to differ, and FIPS 140-3
//! implementation guidance C.I turns that into a check the module must make,
//! so [`Aes128Xts::new`] and [`Aes256Xts::new`] refuse a key whose halves are
//! equal. IEEE 1619's own first test vector has equal halves; it is checked
//! through a path that skips the refusal, and that the refusal exists is tested
//! separately.
//!
//! # Data unit size
//!
//! SP 800-38E and IEEE 1619 recommend no more than 2^20 blocks (16 MiB) under
//! one tweak, because the mode's security bound degrades with the square of
//! it. That is enforced here.
//!
//! # Verification
//!
//! IEEE 1619 annex B vectors (as published in the Linux kernel's `testmgr.h`),
//! the ciphertext-stealing vectors of the standard, NIST CAVP XTSGenAES cases
//! and Project Wycheproof's `aes_xts_test.json`, in `testvectors/aes-xts.json`.

use crate::aes::{Aes128, Aes256, BLOCK_LEN};
use ic_core::traits::{Algorithm, BlockCipher, SelfTest};
use ic_core::{ensure, Result, Zeroize};

/// The largest data unit, in bytes: 2^20 blocks.
pub const MAX_DATA_UNIT_LEN: usize = BLOCK_LEN << 20;

/// The smallest data unit, in bytes: one block.
pub const MIN_DATA_UNIT_LEN: usize = BLOCK_LEN;

/// The usual tweak: a sector number as a little-endian 128-bit integer.
pub fn tweak_from_sector(sector: u64) -> [u8; BLOCK_LEN] {
    let mut t = [0u8; BLOCK_LEN];
    t[..8].copy_from_slice(&sector.to_le_bytes());
    t
}

/// Multiply by alpha (the polynomial `x`) in GF(2^128), in the little-endian
/// bit order IEEE 1619 uses: bytes are least significant first and within a
/// byte the low bit is the lower power, so the block is one little-endian
/// 128-bit integer. The bit shifted out of the top folds back as `0x87`,
/// branch-free.
pub(crate) fn mul_alpha(t: &mut [u8; BLOCK_LEN]) {
    let v = u128::from_le_bytes(*t);
    *t = ((v << 1) ^ (0u128.wrapping_sub(v >> 127) & 0x87)).to_le_bytes();
}

fn xor16(a: &mut [u8], b: &[u8; BLOCK_LEN]) {
    for (a, b) in a.iter_mut().zip(b.iter()) {
        *a ^= *b;
    }
}

/// A cipher that runs XTS over whole blocks itself: AES, which on AES-NI
/// makes the tweaks in registers and keeps eight blocks in flight, in both
/// directions (`aes::x86::xts_blocks`), and elsewhere batches them through
/// its block calls.
pub(crate) trait XtsCipher: BlockCipher {
    /// XTS over `data`, whole blocks, from the enciphered tweak `tweak`, which
    /// is left as the tweak of the block after the last.
    fn xts_blocks(&self, tweak: &mut [u8; BLOCK_LEN], data: &mut [u8], decrypt: bool)
        -> Result<()>;
}

/// One data unit, in place, in either direction.
pub(crate) fn crypt<C: XtsCipher>(
    data_key: &C,
    tweak_key: &C,
    tweak: &[u8],
    data: &mut [u8],
    decrypt: bool,
) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        tweak.len() == BLOCK_LEN,
        InvalidLength,
        "xts tweak must be 16 bytes"
    );
    ensure!(
        (MIN_DATA_UNIT_LEN..=MAX_DATA_UNIT_LEN).contains(&data.len()),
        InvalidLength,
        "xts data unit must be 16 bytes to 16 MiB"
    );

    let mut t = [0u8; BLOCK_LEN];
    t.copy_from_slice(tweak);
    tweak_key.encrypt_block(&mut t)?;

    let full = data.len() / BLOCK_LEN;
    let rest = data.len() % BLOCK_LEN;
    // With a partial block at the end, the last whole block and the partial
    // one are handled together by ciphertext stealing.
    let plain = if rest == 0 { full } else { full - 1 };

    // Every block has its own tweak and none depends on another block, so
    // both directions are parallel; the cipher runs the whole blocks.
    if let Err(e) = data_key.xts_blocks(&mut t, &mut data[..plain * BLOCK_LEN], decrypt) {
        t.zeroize();
        return Err(e);
    }

    if rest != 0 {
        // Ciphertext stealing runs single-block calls and byte copies on the
        // tweaks, the stolen bytes and the round keys, after the last clear
        // of `xts_blocks`; a Linux release build was seen to leave bytes of
        // the last two tweaks in `xmm1`..`xmm4`. Cleared on every way out of
        // this block (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        // t is now the tweak of block m-1, the last whole block; the partial
        // block m takes the next one.
        let mut t_prev = t;
        let mut t_next = t;
        mul_alpha(&mut t_next);
        let split = (full - 1) * BLOCK_LEN;
        let (head, tail) = data[split..].split_at_mut(BLOCK_LEN);

        let mut cc = [0u8; BLOCK_LEN];
        if decrypt {
            // The whole block in position m-1 was made with the later tweak.
            // Undo it to get the partial plaintext plus the stolen tail, then
            // rebuild the block that was encrypted first.
            cc.copy_from_slice(head);
            xor16(&mut cc, &t_next);
            data_key.decrypt_block(&mut cc)?;
            xor16(&mut cc, &t_next);
            // cc = P_m || stolen
            let mut b = [0u8; BLOCK_LEN];
            b[..rest].copy_from_slice(tail);
            b[rest..].copy_from_slice(&cc[rest..]);
            tail.copy_from_slice(&cc[..rest]);
            xor16(&mut b, &t_prev);
            data_key.decrypt_block(&mut b)?;
            xor16(&mut b, &t_prev);
            head.copy_from_slice(&b);
            b.zeroize();
        } else {
            cc.copy_from_slice(head);
            xor16(&mut cc, &t_prev);
            data_key.encrypt_block(&mut cc)?;
            xor16(&mut cc, &t_prev);
            // cc = C_m || stolen: the partial ciphertext is the front, and the
            // rest pads the partial plaintext into one more block.
            let mut b = [0u8; BLOCK_LEN];
            b[..rest].copy_from_slice(tail);
            b[rest..].copy_from_slice(&cc[rest..]);
            tail.copy_from_slice(&cc[..rest]);
            xor16(&mut b, &t_next);
            data_key.encrypt_block(&mut b)?;
            xor16(&mut b, &t_next);
            head.copy_from_slice(&b);
            b.zeroize();
        }
        cc.zeroize();
        t_prev.zeroize();
        t_next.zeroize();
    }
    t.zeroize();
    Ok(())
}

/// Declare an AES-XTS over one AES key size.
macro_rules! xts {
    ($name:ident, $cipher:ident, $key_len:literal, $half:literal, $id:literal,
     $disp:literal, [$(($kat_key:literal, $kat_tweak:literal, $kat_pt:literal,
     $kat_ct:literal)),+], $kat_source:literal) => {
        #[doc = concat!("SP 800-38E ", $disp, ", for data at rest. Not authenticated; see the module docs.")]
        pub struct $name {
            data: $cipher,
            tweak: $cipher,
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl $name {
            /// The key length in bytes: two AES keys.
            pub const KEY_LEN: usize = $key_len;

            /// Bind a key: the data-encryption key followed by the tweak key.
            ///
            /// Refuses a key whose two halves are equal (SP 800-38E, FIPS
            /// 140-3 IG C.I).
            pub fn new(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $key_len, InvalidLength, $id);
                // Equal halves are a property of the key, not a secret about
                // it: the answer is a refusal either way, and the comparison
                // is constant time regardless.
                ensure!(
                    !ic_core::ct::verify(&key[..$half], &key[$half..]),
                    InvalidParameter,
                    "xts key halves must differ"
                );
                Self::new_unchecked(key)
            }

            /// As [`new`](Self::new) without the refusal, for IEEE 1619's own
            /// vector 1, which has equal halves.
            fn new_unchecked(key: &[u8]) -> Result<Self> {
                Ok(Self {
                    data: <$cipher as BlockCipher>::new(&key[..$half])?,
                    tweak: <$cipher as BlockCipher>::new(&key[$half..])?,
                })
            }

            /// Encrypt one data unit in place. `tweak` is 16 bytes, usually
            /// [`tweak_from_sector`]; `data` is 16 bytes to 16 MiB, any
            /// length in between.
            pub fn encrypt(&self, tweak: &[u8], data: &mut [u8]) -> Result<()> {
                crypt(&self.data, &self.tweak, tweak, data, false)
            }

            /// Decrypt one data unit in place.
            pub fn decrypt(&self, tweak: &[u8], data: &mut [u8]) -> Result<()> {
                crypt(&self.data, &self.tweak, tweak, data, true)
            }
        }

        impl SelfTest for $name {
            #[doc = concat!("Published known answers, ", $kat_source, ", in both directions, then the refusal of equal key halves.")]
            fn self_test() -> Result<()> {
                $(
                    let mut key = [0u8; $key_len];
                    ic_core::codec::hex_decode($kat_key, &mut key)?;
                    let mut tweak = [0u8; 16];
                    ic_core::codec::hex_decode($kat_tweak, &mut tweak)?;
                    let mut pt = [0u8; $kat_pt.len() / 2];
                    ic_core::codec::hex_decode($kat_pt, &mut pt)?;
                    let mut ct = [0u8; $kat_ct.len() / 2];
                    ic_core::codec::hex_decode($kat_ct, &mut ct)?;
                    let c = Self::new(&key)?;
                    let mut buf = pt;
                    c.encrypt(&tweak, &mut buf)?;
                    ensure!(ic_core::ct::verify(&ct, &buf), SelfTestFailed, $id);
                    c.decrypt(&tweak, &mut buf)?;
                    ensure!(ic_core::ct::verify(&pt, &buf), SelfTestFailed, $id);
                )+
                ensure!(
                    Self::new(&[0x42u8; $key_len]).is_err(),
                    SelfTestFailed,
                    $id
                );
                Ok(())
            }
        }
    };
}

xts!(
    Aes128Xts,
    Aes128,
    32,
    16,
    "aes-128-xts",
    "AES-128-XTS",
    [
        // IEEE 1619-2018 annex B vector 2 (full blocks).
        (
            b"1111111111111111111111111111111122222222222222222222222222222222",
            b"33333333330000000000000000000000",
            b"4444444444444444444444444444444444444444444444444444444444444444",
            b"c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0"
        ),
        // IEEE 1619 vector 15 as transcribed by Botan (a 17-byte data unit,
        // so ciphertext stealing).
        (
            b"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0",
            b"9a785634120000000000000000000000",
            b"000102030405060708090a0b0c0d0e0f10",
            b"6c1625db4671522d3d7599601de7ca09ed"
        )
    ],
    "IEEE 1619 annex B vector 2 and the 17-byte ciphertext-stealing vector"
);

xts!(
    Aes256Xts,
    Aes256,
    64,
    32,
    "aes-256-xts",
    "AES-256-XTS",
    [
        // Project Wycheproof aes_xts_test.json tcId 54: a 17-byte data unit.
        (
            b"2f247ad2e9fd78c55085890ddc1fde397d12663c9afc4efbe227b2d52728068564ce42c96c30967360c9986d63ce82839c3e81d1839b800e8db5aa61980eb3ff",
            b"c09e5c393303a1690000000000000000",
            b"a431693fb645d0fadd64d5ac98037a1b36",
            b"021fbfeb5d7bcec215aae0f32cbe44e9c3"
        )
    ],
    "Project Wycheproof aes_xts_test.json tcId 54 (IEEE 1619 annex B vector 10 is 512 bytes)"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::hex;

    /// IEEE 1619 vector 1, whose two key halves are equal: the standard's own
    /// all-zero case. `new` must refuse it, and the code path under it must
    /// still compute the published answer.
    #[test]
    fn ieee_1619_vector_1_only_through_the_unchecked_path() {
        let key = [0u8; 32];
        assert!(Aes128Xts::new(&key).is_err());
        let c = Aes128Xts::new_unchecked(&key).unwrap();
        let mut buf = [0u8; 32];
        c.encrypt(&[0u8; 16], &mut buf).unwrap();
        assert_eq!(
            hex(&buf),
            "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"
        );
    }

    /// The same refusal for AES-256, and for halves that differ in one bit.
    #[test]
    fn equal_halves_are_refused_and_near_equal_are_not() {
        assert!(Aes256Xts::new(&[7u8; 64]).is_err());
        let mut key = [7u8; 64];
        key[63] ^= 1;
        assert!(Aes256Xts::new(&key).is_ok());
        let mut key = [7u8; 32];
        key[16] ^= 0x80;
        assert!(Aes128Xts::new(&key).is_ok());
        assert!(Aes128Xts::new(&[1u8; 31]).is_err());
        assert!(Aes128Xts::new(&[1u8; 64]).is_err());
        assert!(Aes256Xts::new(&[1u8; 32]).is_err());
    }

    /// The tweak multiplication against its definition, as an independent
    /// transcription: treat the tweak as a 128-bit little-endian integer,
    /// double it, and reduce by `x^128 + x^7 + x^2 + x + 1`.
    #[test]
    fn mul_alpha_is_doubling_modulo_the_xts_polynomial() {
        fn reference(t: [u8; 16]) -> [u8; 16] {
            let v = u128::from_le_bytes(t);
            let r = (v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 };
            r.to_le_bytes()
        }
        let mut t = [0u8; 16];
        for round in 0..400u32 {
            let mut m = t;
            mul_alpha(&mut m);
            assert_eq!(m, reference(t), "round {round}");
            // Walk through values with and without the top bit set.
            t = m;
            t[(round % 16) as usize] ^= (round as u8).wrapping_mul(37) | 1;
        }
        let mut top = [0u8; 16];
        top[15] = 0x80;
        mul_alpha(&mut top);
        let mut want = [0u8; 16];
        want[0] = 0x87;
        assert_eq!(top, want);
    }

    /// Every length from 16 to 80 round-trips, and the output of a partial
    /// block is as long as its input.
    #[test]
    fn every_length_round_trips() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i * 3 + 1) as u8;
        }
        let c = Aes128Xts::new(&key).unwrap();
        let tweak = tweak_from_sector(0x1234_5678);
        for len in 16..=80usize {
            let plain: Vec<u8> = (0..len as u32).map(|i| (i * 7 + 1) as u8).collect();
            let mut buf = plain.clone();
            c.encrypt(&tweak, &mut buf).unwrap();
            assert_ne!(buf, plain, "len {len}");
            c.decrypt(&tweak, &mut buf).unwrap();
            assert_eq!(buf, plain, "len {len}");
        }
    }

    /// Different tweaks give different ciphertext, and the same block at
    /// different offsets in one unit does too: the point of the mode.
    #[test]
    fn the_tweak_and_the_position_both_matter() {
        let c = Aes256Xts::new(&{
            let mut k = [0u8; 64];
            for (i, b) in k.iter_mut().enumerate() {
                *b = i as u8;
            }
            k
        })
        .unwrap();
        let mut a = [0x77u8; 64];
        let mut b = [0x77u8; 64];
        c.encrypt(&tweak_from_sector(1), &mut a).unwrap();
        c.encrypt(&tweak_from_sector(2), &mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a[..16], a[16..32]);
        assert_ne!(a[16..32], a[32..48]);
    }

    #[test]
    fn data_unit_bounds() {
        assert!(Aes128Xts::new(&[1u8; 32]).is_err());
        let mut key = [1u8; 32];
        key[0] = 2;
        let c = Aes128Xts::new(&key).unwrap();
        let t = [0u8; 16];
        assert!(c.encrypt(&t, &mut [0u8; 15]).is_err());
        assert!(c.encrypt(&t, &mut []).is_err());
        assert!(c.encrypt(&t[..15], &mut [0u8; 16]).is_err());
        assert!(c.decrypt(&t, &mut [0u8; 15]).is_err());
        let mut big = vec![0u8; MAX_DATA_UNIT_LEN + 1];
        assert!(c.encrypt(&t, &mut big).is_err());
        big.truncate(MAX_DATA_UNIT_LEN);
        c.encrypt(&t, &mut big).unwrap();
    }
}
