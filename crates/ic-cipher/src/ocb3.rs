//! AES-OCB3: offset codebook authenticated encryption (RFC 7253).
//!
//! OCB encrypts and authenticates in a single pass with one block-cipher call
//! per block of data and one per block of associated data, plus two more per
//! message. Each block is whitened with an offset that depends on the nonce and
//! the block's position, which is what lets the blocks be processed in any
//! order, and the tag is the encryption of the XOR of all the plaintext blocks.
//!
//! # Status
//!
//! OCB3 is an IETF RFC and not a NIST mode, so it is not FIPS-approved. Its
//! patents were abandoned in 2021 and the reference implementation is now
//! under permissive terms, so nothing stops its use; the registry marks it
//! not approved for the first reason only.
//!
//! # Parameters
//!
//! The nonce is 1 to 15 bytes, which the length of the slice passed in
//! settles; unlike GCM it is not hashed, so the length is part of what the
//! cipher authenticates (through the nonce block) and 12 bytes is the usual
//! choice. The tag is 16, 12 or 8 bytes, the three that RFC 7253 section 3.1
//! defines, taken from the length of the tag slice. The tag length is mixed
//! into the first offset, so a tag truncated by a caller does not verify.
//!
//! The usual rule for nonces holds: never reuse a `(key, nonce)` pair. Under
//! OCB a repeat reveals plaintext XORs and permits forgery.
//!
//! # Constant time
//!
//! Three things in here are indexed or shifted by something other than the
//! key, and none of them is secret:
//!
//! * The "bottom" shift of the nonce stretch (RFC 7253 section 4.2) is the low
//!   six bits of the nonce block, and the nonce is public by construction.
//! * The table of `L_i` values is indexed by `ntz(i)`, the number of trailing
//!   zero bits of the *block number* `i`, which is a position in the message
//!   and public.
//! * Branches on whether a trailing partial block exists depend on message
//!   lengths, which are public.
//!
//! Everything that touches the key or the data goes through AES, which is
//! constant time here, and XORs.
//!
//! # Verification
//!
//! All sixteen sample tuples of RFC 7253 appendix A, the 96-bit-tag tuple, the
//! internal values the RFC prints for the last sample (`Ktop`, `Stretch`,
//! `Offset_0`...), and the iterated check at the end of appendix A for all nine
//! combinations of key size and tag size. Block number `i` reaches `ntz(i)` of
//! 0 to 63 only on messages far beyond this module's reach; the table is sized
//! for it regardless.

use crate::aes::{Aes128, Aes192, Aes256, BLOCK_LEN};
use crate::siv::dbl;
use ic_core::traits::{Aead, Algorithm, BlockCipher, SelfTest};
use ic_core::{ensure, Result, Zeroize};

/// Longest nonce RFC 7253 allows, in bytes (120 bits).
pub const MAX_NONCE_LEN: usize = 15;

/// Table size: `ntz(i)` of a 64-bit block index is at most 63.
const L_ENTRIES: usize = 64;

/// The keyed state: the cipher and the `L` values derived from it.
pub(crate) struct Ocb<C: OcbCipher> {
    cipher: C,
    l_star: [u8; BLOCK_LEN],
    l_dollar: [u8; BLOCK_LEN],
    /// `L_0 ..= L_63`. Indexed by `ntz(i)`; see the module docs.
    l: [[u8; BLOCK_LEN]; L_ENTRIES],
}

impl<C: OcbCipher> Drop for Ocb<C> {
    fn drop(&mut self) {
        self.l_star.zeroize();
        self.l_dollar.zeroize();
        for l in self.l.iter_mut() {
            l.zeroize();
        }
    }
}

fn xor_into(dst: &mut [u8; BLOCK_LEN], src: &[u8; BLOCK_LEN]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn xor_in(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// XOR every block of `blocks` into `checksum`.
fn fold_checksum(checksum: &mut [u8; BLOCK_LEN], blocks: &[u8]) {
    for block in blocks.chunks_exact(BLOCK_LEN) {
        xor_in(checksum, block);
    }
}

/// Blocks per call into the cipher: four of the AES-NI backend's
/// eight-block groups.
const BATCH: usize = 32;

/// A cipher that may run OCB's whole blocks itself: AES on AES-NI does,
/// with the offsets and checksum in registers (`aes::x86::ocb_blocks`).
pub(crate) trait OcbCipher: BlockCipher {
    /// Process `data` as [`Ocb::crypt_blocks`] does and return `true`, or
    /// return `false` having touched nothing, for the portable path.
    fn ocb_blocks_accelerated(
        &self,
        offset: &mut [u8; BLOCK_LEN],
        checksum: &mut [u8; BLOCK_LEN],
        block_no: &mut u64,
        l: &[[u8; BLOCK_LEN]; L_ENTRIES],
        data: &mut [u8],
        decrypt: bool,
    ) -> Result<bool>;
}

/// Check a tag length and return it in bits modulo 128, as the nonce block
/// carries it.
fn tag_bits(tag_len: usize) -> Result<u8> {
    ensure!(
        matches!(tag_len, 8 | 12 | 16),
        InvalidLength,
        "aes-ocb3 tag must be 8, 12 or 16 bytes"
    );
    Ok(((tag_len * 8) % 128) as u8)
}

/// A running HASH of the associated data (RFC 7253 section 4.1).
struct AadHash<'a, C: OcbCipher> {
    ocb: &'a Ocb<C>,
    offset: [u8; BLOCK_LEN],
    sum: [u8; BLOCK_LEN],
    block: u64,
    buf: [u8; BLOCK_LEN],
    filled: usize,
}

impl<'a, C: OcbCipher> AadHash<'a, C> {
    fn new(ocb: &'a Ocb<C>) -> Self {
        Self {
            ocb,
            offset: [0; BLOCK_LEN],
            sum: [0; BLOCK_LEN],
            block: 0,
            buf: [0; BLOCK_LEN],
            filled: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let take = (BLOCK_LEN - self.filled).min(data.len());
            self.buf[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled == BLOCK_LEN {
                self.block += 1;
                xor_into(
                    &mut self.offset,
                    &self.ocb.l[self.block.trailing_zeros() as usize],
                );
                let mut t = self.buf;
                xor_into(&mut t, &self.offset);
                self.ocb.cipher.encrypt_block(&mut t)?;
                xor_into(&mut self.sum, &t);
                self.filled = 0;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<[u8; BLOCK_LEN]> {
        if self.filled > 0 {
            xor_into(&mut self.offset, &self.ocb.l_star);
            let mut t = [0u8; BLOCK_LEN];
            t[..self.filled].copy_from_slice(&self.buf[..self.filled]);
            t[self.filled] = 0x80;
            xor_into(&mut t, &self.offset);
            self.ocb.cipher.encrypt_block(&mut t)?;
            xor_into(&mut self.sum, &t);
        }
        Ok(self.sum)
    }
}

impl<C: OcbCipher> Drop for AadHash<'_, C> {
    fn drop(&mut self) {
        self.offset.zeroize();
        self.sum.zeroize();
        self.buf.zeroize();
    }
}

impl<C: OcbCipher> Ocb<C> {
    fn new(key: &[u8]) -> Result<Self> {
        Self::with_cipher(C::new(key)?)
    }

    /// From a keyed cipher; the tests pass a portable-backend one.
    pub(crate) fn with_cipher(cipher: C) -> Result<Self> {
        let mut l_star = [0u8; BLOCK_LEN];
        cipher.encrypt_block(&mut l_star)?;
        let mut l_dollar = l_star;
        dbl(&mut l_dollar);
        let mut l = [[0u8; BLOCK_LEN]; L_ENTRIES];
        l[0] = l_dollar;
        dbl(&mut l[0]);
        for i in 1..L_ENTRIES {
            l[i] = l[i - 1];
            dbl(&mut l[i]);
        }
        Ok(Self {
            cipher,
            l_star,
            l_dollar,
            l,
        })
    }

    /// `Offset_0`, from the nonce and the tag length (RFC 7253 section 4.2).
    fn initial_offset(&self, nonce: &[u8], tag_bits: u8) -> Result<[u8; BLOCK_LEN]> {
        ensure!(
            (1..=MAX_NONCE_LEN).contains(&nonce.len()),
            InvalidLength,
            "aes-ocb3 nonce must be 1 to 15 bytes"
        );
        // num2str(TAGLEN mod 128, 7) || 0* || 1 || N, in 128 bits.
        let mut block = [0u8; BLOCK_LEN];
        block[0] = tag_bits << 1;
        block[BLOCK_LEN - nonce.len() - 1] |= 1;
        block[BLOCK_LEN - nonce.len()..].copy_from_slice(nonce);
        let bottom = (block[15] & 0x3f) as usize;
        block[15] &= 0xc0;
        let mut ktop = block;
        self.cipher.encrypt_block(&mut ktop)?;

        // Stretch = Ktop || (Ktop[1..64] xor Ktop[9..72]), 24 bytes.
        let mut stretch = [0u8; BLOCK_LEN + 8];
        stretch[..BLOCK_LEN].copy_from_slice(&ktop);
        for i in 0..8 {
            stretch[BLOCK_LEN + i] = ktop[i] ^ ktop[i + 1];
        }
        // Offset_0 = Stretch[1+bottom .. 128+bottom]: a left shift by `bottom`
        // bits across the 24 bytes.
        let (bytes, bits) = (bottom / 8, bottom % 8);
        let mut offset = [0u8; BLOCK_LEN];
        for (i, o) in offset.iter_mut().enumerate() {
            let hi = stretch[i + bytes];
            let lo = stretch[i + bytes + 1];
            *o = if bits == 0 {
                hi
            } else {
                (hi << bits) | (lo >> (8 - bits))
            };
        }
        ktop.zeroize();
        stretch.zeroize();
        Ok(offset)
    }

    fn hash(&self, aad: &[u8]) -> Result<[u8; BLOCK_LEN]> {
        let mut h = AadHash::new(self);
        h.update(aad)?;
        h.finish()
    }

    /// Encrypt in place and write the first `tag.len()` bytes of the tag, with
    /// the associated data already hashed.
    fn seal_hashed(
        &self,
        nonce: &[u8],
        aad_hash: &[u8; BLOCK_LEN],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        let mut offset = self.initial_offset(nonce, tag_bits(tag.len())?)?;
        let mut checksum = [0u8; BLOCK_LEN];
        let whole = in_out.len() - in_out.len() % BLOCK_LEN;
        let (body, rest) = in_out.split_at_mut(whole);
        self.crypt_blocks(&mut offset, &mut checksum, body, false)?;
        if !rest.is_empty() {
            xor_into(&mut offset, &self.l_star);
            let mut pad = offset;
            self.cipher.encrypt_block(&mut pad)?;
            let mut last = [0u8; BLOCK_LEN];
            last[..rest.len()].copy_from_slice(rest);
            last[rest.len()] = 0x80;
            xor_into(&mut checksum, &last);
            for (r, p) in rest.iter_mut().zip(pad.iter()) {
                *r ^= *p;
            }
            pad.zeroize();
            last.zeroize();
        }
        let mut full = self.finish_tag(checksum, offset, aad_hash)?;
        tag.copy_from_slice(&full[..tag.len()]);
        full.zeroize();
        checksum.zeroize();
        offset.zeroize();
        Ok(())
    }

    /// The whole blocks of a message, in place, from `offset` (left as the
    /// last block's), adding the plaintext into `checksum`.
    ///
    /// Each block's offset depends only on the block number, so the blocks
    /// are independent: a batch's offsets are computed in order, XORed in,
    /// the batch goes through the cipher in one call, and the offsets are
    /// XORed in again. The table index is the block number's trailing zeros,
    /// which is public.
    fn crypt_blocks(
        &self,
        offset: &mut [u8; BLOCK_LEN],
        checksum: &mut [u8; BLOCK_LEN],
        body: &mut [u8],
        decrypt: bool,
    ) -> Result<()> {
        let mut block_no = 0u64;
        if self.cipher.ocb_blocks_accelerated(
            offset,
            checksum,
            &mut block_no,
            &self.l,
            body,
            decrypt,
        )? {
            return Ok(());
        }
        let mut offsets = [0u8; BLOCK_LEN * BATCH];
        let mut result = Ok(());
        for chunk in body.chunks_mut(BLOCK_LEN * BATCH) {
            let offs = &mut offsets[..chunk.len()];
            for slot in offs.chunks_exact_mut(BLOCK_LEN) {
                block_no += 1;
                xor_into(offset, &self.l[block_no.trailing_zeros() as usize]);
                slot.copy_from_slice(offset);
            }
            if !decrypt {
                fold_checksum(checksum, chunk);
            }
            xor_in(chunk, offs);
            let r = if decrypt {
                self.cipher.decrypt_blocks(chunk)
            } else {
                self.cipher.encrypt_blocks(chunk)
            };
            if let Err(e) = r {
                result = Err(e);
                break;
            }
            xor_in(chunk, offs);
            if decrypt {
                fold_checksum(checksum, chunk);
            }
        }
        offsets.zeroize();
        result
    }

    /// `ENCIPHER(K, Checksum xor Offset xor L_$) xor HASH(A)`.
    fn finish_tag(
        &self,
        mut checksum: [u8; BLOCK_LEN],
        offset: [u8; BLOCK_LEN],
        aad_hash: &[u8; BLOCK_LEN],
    ) -> Result<[u8; BLOCK_LEN]> {
        xor_into(&mut checksum, &offset);
        xor_into(&mut checksum, &self.l_dollar);
        self.cipher.encrypt_block(&mut checksum)?;
        xor_into(&mut checksum, aad_hash);
        Ok(checksum)
    }

    pub(crate) fn seal(
        &self,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &mut [u8],
    ) -> Result<()> {
        // `finish_tag` XORs `aad_hash` after the last block encryption's clear;
        // cleared on every way out (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        let mut h = self.hash(aad)?;
        let r = self.seal_hashed(nonce, &h, in_out, tag);
        h.zeroize();
        r
    }

    /// Decrypt in place, then check the tag; the buffer is wiped on failure.
    pub(crate) fn open(
        &self,
        id: &'static str,
        nonce: &[u8],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8],
    ) -> Result<()> {
        // `finish_tag` XORs `aad_hash` and `open_inner` verifies the tag after
        // the last block encryption's clear; cleared on every way out
        // (`ic_core::vregs`).
        let _wipe = ic_core::vregs::Wipe::new();
        let r = self.open_inner(nonce, aad, in_out, tag);
        match r {
            Ok(true) => Ok(()),
            Ok(false) => {
                in_out.zeroize();
                Err(ic_core::Error::new(
                    ic_core::ErrorKind::AuthenticationFailed,
                    id,
                ))
            }
            Err(e) => {
                in_out.zeroize();
                Err(e)
            }
        }
    }

    fn open_inner(&self, nonce: &[u8], aad: &[u8], in_out: &mut [u8], tag: &[u8]) -> Result<bool> {
        let mut offset = self.initial_offset(nonce, tag_bits(tag.len())?)?;
        let mut h = self.hash(aad)?;
        let mut checksum = [0u8; BLOCK_LEN];
        let whole = in_out.len() - in_out.len() % BLOCK_LEN;
        let (body, rest) = in_out.split_at_mut(whole);
        self.crypt_blocks(&mut offset, &mut checksum, body, true)?;
        if !rest.is_empty() {
            xor_into(&mut offset, &self.l_star);
            let mut pad = offset;
            self.cipher.encrypt_block(&mut pad)?;
            for (r, p) in rest.iter_mut().zip(pad.iter()) {
                *r ^= *p;
            }
            let mut last = [0u8; BLOCK_LEN];
            last[..rest.len()].copy_from_slice(rest);
            last[rest.len()] = 0x80;
            xor_into(&mut checksum, &last);
            pad.zeroize();
            last.zeroize();
        }
        let mut full = self.finish_tag(checksum, offset, &h)?;
        let ok = ic_core::ct::verify(&full[..tag.len()], tag);
        full.zeroize();
        checksum.zeroize();
        offset.zeroize();
        h.zeroize();
        Ok(ok)
    }
}

/// RFC 7253 appendix A's iterated check, as a function of key and tag size:
/// 128 rounds of three encryptions each, folded into one final tag.
///
/// The ciphertexts are hashed as they are produced rather than collected, so
/// this needs a few kilobytes of stack and no allocation. Returns the tag,
/// `tag_len` bytes of it, in the front of a block.
fn iterated_check<C: OcbCipher>(key_len: usize, tag_len: usize) -> Result<[u8; BLOCK_LEN]> {
    // K = zeros(KEYLEN-8) || num2str(TAGLEN, 8)
    let mut key = [0u8; 32];
    key[key_len - 1] = (tag_len * 8) as u8;
    let ocb = Ocb::<C>::new(&key[..key_len])?;
    key.zeroize();

    let nonce = |n: u32| {
        let mut b = [0u8; 12];
        b[8..].copy_from_slice(&n.to_be_bytes());
        b
    };
    let mut c = AadHash::new(&ocb);
    let zeros = [0u8; 127];
    let mut buf = [0u8; 127];
    let mut tag = [0u8; BLOCK_LEN];
    for i in 0..128u32 {
        let n = i as usize;
        // OCB-ENCRYPT(K, N, S, S), then (K, N, empty, S), then (K, N, S, empty),
        // where S is `zeros(8i)`, 8i bits, which is i bytes. Each appends ciphertext then tag to C.
        for (step, with_aad, with_pt) in [(1u32, true, true), (2, false, true), (3, true, false)] {
            let aad = if with_aad { &zeros[..n] } else { &[][..] };
            let len = if with_pt { n } else { 0 };
            buf[..len].fill(0);
            ocb.seal(
                &nonce(3 * i + step),
                aad,
                &mut buf[..len],
                &mut tag[..tag_len],
            )?;
            c.update(&buf[..len])?;
            c.update(&tag[..tag_len])?;
        }
    }
    // OCB-ENCRYPT(K, num2str(385, 96), C, empty): C is the associated data.
    let mut h = c.finish()?;
    let mut out = [0u8; BLOCK_LEN];
    ocb.seal_hashed(&nonce(385), &h, &mut [], &mut out[..tag_len])?;
    h.zeroize();
    Ok(out)
}

/// Declare an AES-OCB3 over one AES key size.
macro_rules! ocb3 {
    ($name:ident, $cipher:ident, $key_len:literal, $id:literal, $disp:literal,
     $iter_want:literal) => {
        #[doc = concat!("RFC 7253 ", $disp, ". See the module docs.")]
        pub struct $name {
            ocb: Ocb<$cipher>,
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl Aead for $name {
            const KEY_LEN: usize = $key_len;
            /// Any length from 1 to 15 is taken; this is the usual one.
            const NONCE_LEN: usize = 12;
            const TAG_LEN: usize = 16;

            fn new(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $key_len, InvalidLength, $id);
                Ok(Self {
                    ocb: Ocb::new(key)?,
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
                self.ocb.seal(nonce, aad, in_out, tag)
            }

            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &[u8],
            ) -> Result<()> {
                ic_core::module::operational()?;
                self.ocb.open($id, nonce, aad, in_out, tag)
            }
        }

        impl SelfTest for $name {
            /// The iterated check at the end of RFC 7253 appendix A for this
            /// key size with a 128-bit tag, which exercises empty and partial
            /// blocks of both associated data and plaintext and every
            /// message length up to 127 bytes; then a wrong tag, which must
            /// be refused and wipe the buffer.
            fn self_test() -> Result<()> {
                let mut want = [0u8; 16];
                ic_core::codec::hex_decode($iter_want, &mut want)?;
                let got = iterated_check::<$cipher>($key_len, 16)?;
                ensure!(ic_core::ct::verify(&want, &got), SelfTestFailed, $id);

                let c = <Self as Aead>::new(&[0x5au8; $key_len])?;
                let mut buf = *b"ocb self-test, 32 bytes of data.";
                let plain = buf;
                let mut tag = [0u8; 16];
                c.seal_detached(&[9u8; 12], b"aad", &mut buf, &mut tag)?;
                let mut bad = tag;
                bad[0] ^= 1;
                let mut copy = buf;
                ensure!(
                    c.open_detached(&[9u8; 12], b"aad", &mut copy, &bad)
                        .is_err()
                        && copy.iter().all(|b| *b == 0),
                    SelfTestFailed,
                    $id
                );
                c.open_detached(&[9u8; 12], b"aad", &mut buf, &tag)?;
                ensure!(ic_core::ct::verify(&plain, &buf), SelfTestFailed, $id);
                Ok(())
            }
        }
    };
}

ocb3!(
    Aes128Ocb3,
    Aes128,
    16,
    "aes-128-ocb3",
    "AES-128-OCB3",
    b"67e944d23256c5e0b6c61fa22fdf1ea2"
);
ocb3!(
    Aes192Ocb3,
    Aes192,
    24,
    "aes-192-ocb3",
    "AES-192-OCB3",
    b"f673f2c3e7174aae7bae986ca9f29e17"
);
ocb3!(
    Aes256Ocb3,
    Aes256,
    32,
    "aes-256-ocb3",
    "AES-256-OCB3",
    b"d90eb8e9c977c88b79dd793d7ffa161c"
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::Aes192;
    use ic_core::codec::{hex, unhex};

    /// RFC 7253 appendix A, <https://www.rfc-editor.org/rfc/rfc7253#appendix-A>:
    /// the first non-empty sample. The full set of seventeen is in
    /// `testvectors/aes-ocb3.json`.
    #[test]
    fn rfc7253_sample() {
        let c = Aes128Ocb3::new(&unhex("000102030405060708090a0b0c0d0e0f").unwrap()).unwrap();
        let nonce = unhex("bbaa99887766554433221101").unwrap();
        let aad = unhex("0001020304050607").unwrap();
        let mut buf = aad.clone();
        let mut tag = [0u8; 16];
        c.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
        assert_eq!(
            format!("{}{}", hex(&buf), hex(&tag)),
            "6820b3657b6f615a5725bda0d3b4eb3a257c9af1f8f03009"
        );
    }

    /// The internal values RFC 7253 prints for its last sample (N =
    /// BBAA9988776655443322110F, tag length 128): `L_*`, `L_$`, `L_0`, `L_1`
    /// and `Offset_0`, which comes out of `Ktop`, `Stretch` and `bottom` = 15.
    /// A ciphertext does not show the nonce stretch; these do.
    #[test]
    fn rfc7253_internal_values() {
        let ocb = Ocb::<Aes128>::new(&unhex("000102030405060708090a0b0c0d0e0f").unwrap()).unwrap();
        assert_eq!(hex(&ocb.l_star), "c6a13b37878f5b826f4f8162a1c8d879");
        assert_eq!(hex(&ocb.l_dollar), "8d42766f0f1eb704de9f02c54391b075");
        assert_eq!(hex(&ocb.l[0]), "1a84ecde1e3d6e09bd3e058a8723606d");
        assert_eq!(hex(&ocb.l[1]), "3509d9bc3c7adc137a7c0b150e46c0da");
        let nonce = unhex("bbaa9988776655443322110f").unwrap();
        let o0 = ocb.initial_offset(&nonce, 0).unwrap();
        assert_eq!(hex(&o0), "587ef72716eab6dd3219f8092d517d69");
    }

    /// The iterated check of RFC 7253 appendix A, all nine outputs it lists.
    #[test]
    fn rfc7253_iterated_check() {
        let cases: [(usize, usize, &str); 9] = [
            (16, 16, "67e944d23256c5e0b6c61fa22fdf1ea2"),
            (24, 16, "f673f2c3e7174aae7bae986ca9f29e17"),
            (32, 16, "d90eb8e9c977c88b79dd793d7ffa161c"),
            (16, 12, "77a3d8e73589158d25d01209"),
            (24, 12, "05d56ead2752c86be6932c5e"),
            (32, 12, "5458359ac23b0cba9e6330dd"),
            (16, 8, "192c9b7bd90ba06a"),
            (24, 8, "0066bc6e0ef34e24"),
            (32, 8, "7d4ea5d445501cbe"),
        ];
        for (key_len, tag_len, want) in cases {
            let got = match key_len {
                16 => iterated_check::<Aes128>(key_len, tag_len),
                24 => iterated_check::<Aes192>(key_len, tag_len),
                _ => iterated_check::<Aes256>(key_len, tag_len),
            }
            .unwrap();
            assert_eq!(hex(&got[..tag_len]), want, "key {key_len} tag {tag_len}");
        }
    }

    #[test]
    fn every_nonce_length_and_tag_length_round_trips() {
        let c = Aes256Ocb3::new(&[3u8; 32]).unwrap();
        for n in 1..=MAX_NONCE_LEN {
            for t in [8usize, 12, 16] {
                for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
                    let nonce = vec![n as u8; n];
                    let mut buf = vec![0xa5u8; len];
                    let mut tag = vec![0u8; t];
                    c.seal_detached(&nonce, b"associated", &mut buf, &mut tag)
                        .unwrap();
                    c.open_detached(&nonce, b"associated", &mut buf, &tag)
                        .unwrap();
                    assert!(buf.iter().all(|b| *b == 0xa5));
                }
            }
        }
    }

    #[test]
    fn lengths_outside_the_rfc_are_refused_and_tags_do_not_truncate() {
        let c = Aes128Ocb3::new(&[1u8; 16]).unwrap();
        let mut buf = [0u8; 20];
        let mut tag = [0u8; 16];
        assert!(c.seal_detached(&[], &[], &mut buf, &mut tag).is_err());
        assert!(c.seal_detached(&[0; 16], &[], &mut buf, &mut tag).is_err());
        assert!(c
            .seal_detached(&[0; 12], &[], &mut buf, &mut tag[..15])
            .is_err());
        assert!(c
            .seal_detached(&[0; 12], &[], &mut buf, &mut tag[..4])
            .is_err());
        // A 96-bit tag is not the front of the 128-bit one.
        let mut t128 = [0u8; 16];
        let mut t96 = [0u8; 12];
        let (mut a, mut b) = ([7u8; 20], [7u8; 20]);
        c.seal_detached(&[0; 12], &[], &mut a, &mut t128).unwrap();
        c.seal_detached(&[0; 12], &[], &mut b, &mut t96).unwrap();
        assert_ne!(t128[..12], t96);
        assert!(c.open_detached(&[0; 12], &[], &mut a, &t128[..12]).is_err());
    }

    #[test]
    fn a_failed_open_wipes_the_buffer() {
        let c = Aes128Ocb3::new(&[1u8; 16]).unwrap();
        let mut buf = [0x33u8; 47];
        let mut tag = [0u8; 16];
        c.seal_detached(&[5; 12], b"x", &mut buf, &mut tag).unwrap();
        for i in 0..16 {
            let mut b = buf;
            let mut t = tag;
            t[i] ^= 1;
            assert!(c.open_detached(&[5; 12], b"x", &mut b, &t).is_err());
            assert_eq!(b, [0u8; 47]);
        }
        let mut b = buf;
        b[46] ^= 1;
        assert!(c.open_detached(&[5; 12], b"x", &mut b, &tag).is_err());
    }
}
