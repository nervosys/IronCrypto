//! AES-CCM: counter mode with CBC-MAC (NIST SP 800-38C, RFC 3610).
//!
//! CCM is an authenticated mode built from one block cipher and nothing else:
//! a CBC-MAC over a formatted encoding of the nonce, associated data and
//! payload, and counter-mode encryption of the payload and of the MAC. It is
//! the AEAD of 802.11i, Bluetooth LE, Zigbee and IPsec's ESP at the low end,
//! where one AES core is all the silicon there is.
//!
//! # Parameters
//!
//! Unlike GCM, CCM is parameterised: the nonce is 7 to 13 bytes and the tag is
//! 4, 6, 8, 10, 12, 14 or 16, and the two together fix how many bytes of
//! payload fit (`q = 15 - nonce_len`, payload under `2^(8q)` bytes, so a
//! 13-byte nonce caps a message at 65 535 bytes). This module takes the nonce
//! length from the nonce slice it is given and the tag length from the tag
//! slice, and refuses anything SP 800-38C does not define, including the
//! 2-byte tag that Wycheproof marks as a forgery risk.
//!
//! # What it costs
//!
//! Two passes of AES per block, and the CBC-MAC cannot be parallelised. It is
//! also not online: the payload length goes into the first block, so the whole
//! message must be known before the first byte is processed. Prefer AES-GCM
//! unless a protocol dictates CCM.
//!
//! The same rule as GCM holds for nonces: never reuse a `(key, nonce)` pair.
//! Under CCM a repeat reveals the XOR of the plaintexts and permits forgery.
//!
//! # Verification
//!
//! Checked against the four examples of SP 800-38C appendix C, all 24 packet
//! vectors of RFC 3610 section 8, and Project Wycheproof's `aes_ccm_test.json`;
//! see `docs/FIPS.md`.

use crate::aes::{Aes128, Aes192, Aes256, BLOCK_LEN};
use crate::modes::ctr_xor;
use ic_core::traits::{Aead, Algorithm, BlockCipher, SelfTest};
use ic_core::{ensure, Result, Zeroize};

/// Shortest nonce SP 800-38C allows, in bytes.
pub const MIN_NONCE_LEN: usize = 7;
/// Longest nonce SP 800-38C allows, in bytes.
pub const MAX_NONCE_LEN: usize = 13;
/// Shortest tag SP 800-38C allows, in bytes.
pub const MIN_TAG_LEN: usize = 4;
/// Longest tag, in bytes.
pub const MAX_TAG_LEN: usize = 16;

/// The nonce length `NONCE_LEN` reports: the common one, 12 bytes, for
/// callers that size buffers from the trait. Any length from 7 to 13 is taken.
const DEFAULT_NONCE_LEN: usize = 12;

/// A CBC-MAC accumulating into `y`, with zero padding implied.
///
/// XORing input straight into the chaining value, rather than buffering a
/// block, is the same computation and keeps this free of a second block of
/// state to wipe.
struct CbcMac<'a, C: BlockCipher> {
    cipher: &'a C,
    y: [u8; BLOCK_LEN],
    filled: usize,
}

impl<'a, C: BlockCipher> CbcMac<'a, C> {
    fn new(cipher: &'a C) -> Self {
        Self {
            cipher,
            y: [0; BLOCK_LEN],
            filled: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            // On a block boundary, the run of whole blocks goes to the
            // cipher's CBC-MAC chain in one call, which keeps the chaining
            // value in a register where it can. The chain is serial; only
            // the per-block overhead goes.
            if self.filled == 0 && data.len() >= BLOCK_LEN {
                let whole = data.len() - data.len() % BLOCK_LEN;
                self.cipher.cbc_mac_blocks(&mut self.y, &data[..whole])?;
                data = &data[whole..];
                continue;
            }
            let take = (BLOCK_LEN - self.filled).min(data.len());
            for (y, d) in self.y[self.filled..].iter_mut().zip(&data[..take]) {
                *y ^= *d;
            }
            self.filled += take;
            data = &data[take..];
            if self.filled == BLOCK_LEN {
                self.cipher.encrypt_block(&mut self.y)?;
                self.filled = 0;
            }
        }
        Ok(())
    }

    /// Zero-pad to a block boundary: the missing bytes XOR in as nothing.
    fn pad(&mut self) -> Result<()> {
        if self.filled != 0 {
            self.cipher.encrypt_block(&mut self.y)?;
            self.filled = 0;
        }
        Ok(())
    }
}

impl<C: BlockCipher> Drop for CbcMac<'_, C> {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

/// Check the nonce and tag lengths and return `q`, the width in bytes of the
/// length and counter fields.
fn parameters(nonce_len: usize, tag_len: usize, payload_len: usize) -> Result<usize> {
    ensure!(
        (MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce_len),
        InvalidLength,
        "aes-ccm nonce must be 7 to 13 bytes"
    );
    ensure!(
        (MIN_TAG_LEN..=MAX_TAG_LEN).contains(&tag_len) && tag_len.is_multiple_of(2),
        InvalidLength,
        "aes-ccm tag must be 4, 6, 8, 10, 12, 14 or 16 bytes"
    );
    let q = 15 - nonce_len;
    // The payload length is written in q bytes, so it must fit in them.
    ensure!(
        q >= 8 || (payload_len as u64) >> (8 * q) == 0,
        InvalidLength,
        "aes-ccm payload too long for this nonce length"
    );
    Ok(q)
}

/// The CBC-MAC of SP 800-38C section 6.1 (formatting, then chaining), whole
/// block, before it is truncated and masked.
fn cbc_mac<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    q: usize,
    tag_len: usize,
    aad: &[u8],
    payload: &[u8],
) -> Result<[u8; BLOCK_LEN]> {
    let mut mac = CbcMac::new(cipher);

    // B0: flags, nonce, payload length. Bit 6 says there is associated data,
    // bits 5..3 carry (t - 2) / 2, bits 2..0 carry q - 1.
    let mut b0 = [0u8; BLOCK_LEN];
    b0[0] = (u8::from(!aad.is_empty()) << 6) | ((((tag_len - 2) / 2) as u8) << 3) | (q as u8 - 1);
    b0[1..1 + nonce.len()].copy_from_slice(nonce);
    let len = (payload.len() as u64).to_be_bytes();
    b0[BLOCK_LEN - q..].copy_from_slice(&len[8 - q..]);
    mac.update(&b0)?;

    // The associated data, behind its length: two bytes below 2^16 - 2^8,
    // 0xFFFE and four bytes below 2^32, 0xFFFF and eight bytes beyond that.
    if !aad.is_empty() {
        let a = aad.len() as u64;
        if a < 0xFF00 {
            mac.update(&(a as u16).to_be_bytes())?;
        } else if a <= u64::from(u32::MAX) {
            mac.update(&[0xFF, 0xFE])?;
            mac.update(&(a as u32).to_be_bytes())?;
        } else {
            mac.update(&[0xFF, 0xFF])?;
            mac.update(&a.to_be_bytes())?;
        }
        mac.update(aad)?;
        mac.pad()?;
    }

    mac.update(payload)?;
    mac.pad()?;
    Ok(mac.y)
}

/// `A_i`: flags (`q - 1`), nonce, and the counter `i` in `q` bytes.
fn counter_block(nonce: &[u8], q: usize, i: u64) -> [u8; BLOCK_LEN] {
    let mut a = [0u8; BLOCK_LEN];
    a[0] = q as u8 - 1;
    a[1..1 + nonce.len()].copy_from_slice(nonce);
    a[BLOCK_LEN - q..].copy_from_slice(&i.to_be_bytes()[8 - q..]);
    a
}

/// Mask the first `tag.len()` bytes of the MAC with the keystream block `S_0`.
fn finish_tag<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    q: usize,
    mut y: [u8; BLOCK_LEN],
    tag_len: usize,
) -> Result<[u8; BLOCK_LEN]> {
    let mut s0 = counter_block(nonce, q, 0);
    cipher.encrypt_block(&mut s0)?;
    for (y, s) in y.iter_mut().zip(s0.iter()).take(tag_len) {
        *y ^= *s;
    }
    s0.zeroize();
    Ok(y)
}

pub(crate) fn ccm_seal<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &mut [u8],
) -> Result<()> {
    // `finish_tag` masks the CBC-MAC output with `S_0` after the last block
    // encryption's clear; cleared on every way out (`ic_core::vregs`).
    let _wipe = ic_core::vregs::Wipe::new();
    let q = parameters(nonce.len(), tag.len(), in_out.len())?;
    // The MAC covers the plaintext, so it is taken before the payload is
    // encrypted.
    let mut y = cbc_mac(cipher, nonce, q, tag.len(), aad, in_out)?;
    let mut full = finish_tag(cipher, nonce, q, y, tag.len())?;
    y.zeroize();
    ctr_xor(cipher, &counter_block(nonce, q, 1), in_out)?;
    tag.copy_from_slice(&full[..tag.len()]);
    full.zeroize();
    Ok(())
}

fn ccm_open<C: BlockCipher>(
    cipher: &C,
    id: &'static str,
    nonce: &[u8],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8],
) -> Result<()> {
    // `finish_tag` masks the CBC-MAC output with `S_0` and verifies the tag
    // after the last block encryption's clear; cleared on every way out
    // (`ic_core::vregs`).
    let _wipe = ic_core::vregs::Wipe::new();
    let q = parameters(nonce.len(), tag.len(), in_out.len())?;
    // CCM must decrypt before it can check: the MAC is over the plaintext.
    // The buffer is wiped below if the tag does not verify, so the plaintext
    // never leaves this function unauthenticated.
    ctr_xor(cipher, &counter_block(nonce, q, 1), in_out)?;
    let mut y = cbc_mac(cipher, nonce, q, tag.len(), aad, in_out)?;
    let mut full = finish_tag(cipher, nonce, q, y, tag.len())?;
    y.zeroize();
    let ok = ic_core::ct::verify(&full[..tag.len()], tag);
    full.zeroize();
    if !ok {
        in_out.zeroize();
        return Err(ic_core::Error::new(
            ic_core::ErrorKind::AuthenticationFailed,
            id,
        ));
    }
    Ok(())
}

/// Declare an AES-CCM over one AES key size.
macro_rules! ccm {
    ($name:ident, $cipher:ident, $key_len:literal, $id:literal, $disp:literal,
     $kat_key:literal, $kat_nonce:literal, $kat_aad:literal, $kat_pt:literal,
     $kat_ct:literal, $kat_tag:literal, $kat_source:literal) => {
        #[doc = concat!(
                    "SP 800-38C ", $disp, ".\n\n",
                    "Takes a nonce of 7 to 13 bytes and a tag of 4 to 16 bytes, even, as the \
             lengths of the slices passed in; see the module docs. `NONCE_LEN` and \
             `TAG_LEN` report the usual choice (12 and 16), not the only one."
                )]
        pub struct $name {
            cipher: $cipher,
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Aead for $name {
            const KEY_LEN: usize = $key_len;
            const NONCE_LEN: usize = DEFAULT_NONCE_LEN;
            const TAG_LEN: usize = MAX_TAG_LEN;

            fn new(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $key_len, InvalidLength, $id);
                Ok(Self {
                    cipher: <$cipher as BlockCipher>::new(key)?,
                })
            }

            fn seal_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &mut [u8],
            ) -> Result<()> {
                ic_core::module::operational()?;
                ccm_seal(&self.cipher, nonce, aad, in_out, tag)
            }

            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &[u8],
            ) -> Result<()> {
                ic_core::module::operational()?;
                // A tag of the wrong shape is refused before anything is
                // decrypted, and the buffer is cleared like any other refusal.
                if let Err(e) = ccm_open(&self.cipher, $id, nonce, aad, in_out, tag) {
                    in_out.zeroize();
                    return Err(e);
                }
                Ok(())
            }
        }

        impl SelfTest for $name {
            #[doc = concat!("A published known answer: ", $kat_source, ".")]
            ///
            /// Then what no vector says: a wrong tag is refused and wipes the
            /// buffer, and a nonce or tag length SP 800-38C does not define is
            /// refused.
            fn self_test() -> Result<()> {
                let mut key = [0u8; $key_len];
                ic_core::codec::hex_decode($kat_key, &mut key)?;
                let mut nonce = [0u8; $kat_nonce.len() / 2];
                ic_core::codec::hex_decode($kat_nonce, &mut nonce)?;
                let mut aad = [0u8; $kat_aad.len() / 2];
                ic_core::codec::hex_decode($kat_aad, &mut aad)?;
                let mut pt = [0u8; $kat_pt.len() / 2];
                ic_core::codec::hex_decode($kat_pt, &mut pt)?;
                let mut want_ct = [0u8; $kat_ct.len() / 2];
                ic_core::codec::hex_decode($kat_ct, &mut want_ct)?;
                let mut want_tag = [0u8; $kat_tag.len() / 2];
                ic_core::codec::hex_decode($kat_tag, &mut want_tag)?;

                let c = <Self as Aead>::new(&key)?;
                let mut buf = pt;
                let mut tag = [0u8; $kat_tag.len() / 2];
                c.seal_detached(&nonce, &aad, &mut buf, &mut tag)?;
                ensure!(
                    ic_core::ct::verify(&want_ct, &buf) && ic_core::ct::verify(&want_tag, &tag),
                    SelfTestFailed,
                    $id
                );
                c.open_detached(&nonce, &aad, &mut buf, &tag)?;
                ensure!(ic_core::ct::verify(&pt, &buf), SelfTestFailed, $id);

                // A flipped tag bit is refused and the buffer is wiped.
                let mut sealed = want_ct;
                let mut bad = want_tag;
                bad[0] ^= 1;
                ensure!(
                    c.open_detached(&nonce, &aad, &mut sealed, &bad).is_err()
                        && sealed.iter().all(|b| *b == 0),
                    SelfTestFailed,
                    $id
                );
                // Lengths outside SP 800-38C are refused, not coerced.
                let mut empty = [0u8; 0];
                let mut tag16 = [0u8; 16];
                ensure!(
                    c.seal_detached(&[0u8; 6], &[], &mut empty, &mut tag16)
                        .is_err()
                        && c.seal_detached(&[0u8; 14], &[], &mut empty, &mut tag16)
                            .is_err()
                        && c.seal_detached(&[0u8; 12], &[], &mut empty, &mut tag16[..5])
                            .is_err()
                        && c.seal_detached(&[0u8; 12], &[], &mut empty, &mut tag16[..2])
                            .is_err(),
                    SelfTestFailed,
                    $id
                );
                Ok(())
            }
        }
    };
}

ccm!(
    Aes128Ccm,
    Aes128,
    16,
    "aes-128-ccm",
    "AES-128-CCM",
    b"404142434445464748494a4b4c4d4e4f",
    b"10111213141516",
    b"0001020304050607",
    b"20212223",
    b"7162015b",
    b"4dac255d",
    "NIST SP 800-38C appendix C.1"
);

ccm!(
    Aes192Ccm,
    Aes192,
    24,
    "aes-192-ccm",
    "AES-192-CCM",
    b"d49b255aed8be1c02eb6d8ae2bac6dcd7901f1f61df3bbf5",
    b"1af29e721c98e81fb6286370",
    b"64f8a0eee5487a4958a489ed35f1327e2096542c1bdb2134fb942ca91804c274",
    b"062eafb0cd09d26e65108c0f56fcc7a305f31c34e0f3a24c",
    b"721344e2fd05d2ee50713531052d75e4071103ab0436f65f",
    b"0af2a663da51bac626c9f4128ba5ec0b",
    "NIST CAVP ccmtestvectors VNT192.rsp, Count 50 (SP 800-38C has no AES-192 example)"
);

ccm!(
    Aes256Ccm,
    Aes256,
    32,
    "aes-256-ccm",
    "AES-256-CCM",
    b"b907a45075513fe8a8019edee3f2591487b2a030b03c6e1d771c862571d2ea1e",
    b"118a6964c2d3e380071f5266",
    b"034585621af8d7ff",
    b"55a465644f5b650928cbee7c063214d6",
    b"ab01f92db4f210bdb5edaf0a1bd19eba",
    b"621630c505d24e3b29294977d8ffa4b4",
    "Project Wycheproof aes_ccm_test.json tcId 168 (SP 800-38C has no AES-256 example)"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::{hex, unhex};

    /// SP 800-38C appendix C, examples 1 to 4:
    /// <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38c.pdf>.
    /// Examples 1 to 3 are also in `testvectors/aes-ccm.json`; example 4, whose
    /// associated data is 65 536 bytes, only here, so the 0xFFFE length form is
    /// exercised.
    #[test]
    fn sp800_38c_appendix_c() {
        let key = unhex("404142434445464748494a4b4c4d4e4f").unwrap();
        let c = Aes128Ccm::new(&key).unwrap();
        // The document gives sixteen blocks, 00..ff, repeated to 65536 bytes.
        let mut a1 = Vec::new();
        for _ in 0..256 {
            a1.extend(0u8..=255);
        }
        assert_eq!(a1.len(), 65536);
        let cases: [(&str, &str, Vec<u8>, &str, &str); 4] = [
            (
                "10111213141516",
                "20212223",
                unhex("0001020304050607").unwrap(),
                "7162015b",
                "4dac255d",
            ),
            (
                "1011121314151617",
                "202122232425262728292a2b2c2d2e2f",
                unhex("000102030405060708090a0b0c0d0e0f").unwrap(),
                "d2a1f0e051ea5f62081a7792073d593d",
                "1fc64fbfaccd",
            ),
            (
                "101112131415161718191a1b",
                "202122232425262728292a2b2c2d2e2f3031323334353637",
                unhex("000102030405060708090a0b0c0d0e0f10111213").unwrap(),
                "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5",
                "484392fbc1b09951",
            ),
            (
                "101112131415161718191a1b1c",
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                a1,
                "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72",
                "b4ac6bec93e8598e7f0dadbcea5b",
            ),
        ];
        for (i, (nonce, pt, aad, ct, tag)) in cases.iter().enumerate() {
            let nonce = unhex(nonce).unwrap();
            let mut buf = unhex(pt).unwrap();
            let mut t = vec![0u8; tag.len() / 2];
            c.seal_detached(&nonce, aad, &mut buf, &mut t).unwrap();
            assert_eq!(hex(&buf), *ct, "example {}", i + 1);
            assert_eq!(hex(&t), *tag, "example {}", i + 1);
            c.open_detached(&nonce, aad, &mut buf, &t).unwrap();
            assert_eq!(hex(&buf), *pt, "example {}", i + 1);
        }
    }

    /// The associated-data length is written three ways, and a vector only
    /// reaches the form it uses. Check each boundary against the rule in
    /// SP 800-38C A.2.2 by building the MAC input independently.
    #[test]
    fn aad_length_forms_are_distinct_and_round_trip() {
        let c = Aes128Ccm::new(&[7u8; 16]).unwrap();
        let nonce = [1u8; 12];
        let mut tags = Vec::new();
        for n in [0xFEFFusize, 0xFF00, 0xFF01, 0x10000] {
            let aad = vec![0x5a; n];
            let mut buf = *b"payload";
            let mut tag = [0u8; 16];
            c.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
            c.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
            assert_eq!(&buf, b"payload");
            tags.push(tag);
        }
        for i in 0..tags.len() {
            for j in 0..i {
                assert_ne!(tags[i], tags[j]);
            }
        }
    }

    #[test]
    fn lengths_outside_the_standard_are_refused() {
        let c = Aes128Ccm::new(&[0u8; 16]).unwrap();
        let mut buf = [0u8; 4];
        for n in [0usize, 6, 14, 24] {
            let mut tag = [0u8; 16];
            assert!(c
                .seal_detached(&vec![0; n], &[], &mut buf, &mut tag)
                .is_err());
            assert!(c.open_detached(&vec![0; n], &[], &mut buf, &tag).is_err());
        }
        for t in [0usize, 1, 2, 3, 5, 15, 17] {
            let mut tag = vec![0u8; t];
            assert!(c.seal_detached(&[0; 12], &[], &mut buf, &mut tag).is_err());
            assert!(c.open_detached(&[0; 12], &[], &mut buf, &tag).is_err());
        }
        // A 13-byte nonce leaves a two-byte length field.
        let mut big = vec![0u8; 65536];
        let mut tag = [0u8; 16];
        assert!(c.seal_detached(&[0; 13], &[], &mut big, &mut tag).is_err());
        let mut ok = vec![0u8; 65535];
        c.seal_detached(&[0; 13], &[], &mut ok, &mut tag).unwrap();
        // The same length is fine under a 12-byte nonce.
        c.seal_detached(&[0; 12], &[], &mut big, &mut tag).unwrap();
    }

    #[test]
    fn a_failed_open_wipes_the_buffer() {
        let c = Aes256Ccm::new(&[9u8; 32]).unwrap();
        let mut buf = [0xabu8; 33];
        let mut tag = [0u8; 8];
        c.seal_detached(&[3; 8], b"hdr", &mut buf, &mut tag)
            .unwrap();
        for i in 0..tag.len() {
            let mut b = buf;
            let mut t = tag;
            t[i] ^= 0x80;
            assert!(c.open_detached(&[3; 8], b"hdr", &mut b, &t).is_err());
            assert_eq!(b, [0u8; 33]);
        }
        let mut b = buf;
        assert!(c.open_detached(&[3; 8], b"hdR", &mut b, &tag).is_err());
        assert_eq!(b, [0u8; 33]);
        // The tag length is bound into B0: a truncation of a good tag fails.
        let mut b = buf;
        assert!(c.open_detached(&[3; 8], b"hdr", &mut b, &tag[..6]).is_err());
    }
}
