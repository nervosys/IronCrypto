//! `chacha20-poly1305@openssh.com`: SSH's ChaCha20-Poly1305 packet cipher.
//!
//! Specified by OpenSSH's `PROTOCOL.chacha20poly1305` (revision 1.5,
//! 2020-02-21, read at openssh-portable commit `0001576a`; OpenSSH removed
//! the file on 2025-08-05, commit `6ebd472c`, in favour of the Internet-Draft)
//! and by draft-ietf-sshm-chacha20-poly1305-04, whose Appendix A is the
//! worked example this module is checked against.
//!
//! It is not RFC 8439's AEAD. It differs in three ways:
//!
//! - **Two keys.** The key exchange supplies 64 bytes. The first 32 key the
//!   payload cipher and the Poly1305 key; the second 32 key a separate cipher
//!   for the four-byte packet length. The two documents name the halves
//!   oppositely: OpenSSH's file calls the first half `K_2` and the second
//!   `K_1`; the draft calls the first `K_1` and the second `K_2`. The roles
//!   by position agree, and the positions are what this code uses.
//! - **The sequence number is the nonce.** djb's original ChaCha20 takes a
//!   64-bit block counter and a 64-bit nonce; the nonce is the SSH sequence
//!   number as a big-endian `uint64`. That layout is RFC 8439's 32-bit
//!   counter and 96-bit nonce with the nonce `00 00 00 00 || seq_be64`, for
//!   as long as the counter stays below 2^32 -- the counter's high word is the
//!   nonce's first word, and both are zero. A packet is far shorter than 2^32
//!   blocks, and [`chacha20_xor`] refuses one that is not, so this module runs
//!   ic_cipher's one ChaCha20 under that nonce.
//! - **The tag covers the encrypted length and the encrypted payload,** with
//!   no padding or length block: `Poly1305(K, enc_length || enc_payload)`,
//!   the one-time key being block 0 of the payload cipher. The payload is
//!   encrypted from block 1.
//!
//! # The length is read before the tag is checked
//!
//! A receiver must know how long a packet is before it can read the rest of
//! it, so [`ChaCha20Poly1305::decrypt_length`] decrypts the four length bytes
//! with no authentication at all. That is the design: the length has its own
//! key so that decrypting it reveals nothing about the payload cipher's
//! keystream. The value is attacker-controlled until [`open`] succeeds; use it
//! to decide how many bytes to read, bounded by the implementation's maximum
//! packet size, and for nothing else.
//!
//! # Nonces
//!
//! The sequence number is a nonce: never seal two packets under one key with
//! the same one. SSH increments it per packet and it is 32 bits, so a key must
//! be replaced (rekeyed) before it wraps; strict key exchange (Terrapin,
//! CVE-2023-48795) also resets it at the end of every key exchange, which the
//! draft requires. This type takes the sequence number from the caller, as
//! the protocol dictates, and keeps no state; the transport keeps the count.
//!
//! [`open`]: ChaCha20Poly1305::open

use crate::chacha::{chacha20_xor, Poly1305};
use ic_core::traits::internal::Mac;
use ic_core::traits::{Algorithm, SelfTest};
use ic_core::{ensure, Result, Zeroize, Zeroizing};

/// `chacha20-poly1305@openssh.com`, keyed with the 64 bytes the SSH key
/// exchange derives for it (`ic_kdf::ssh`, letter `C` or `D`).
pub struct ChaCha20Poly1305 {
    /// The first 32 bytes: the payload cipher, and the Poly1305 key from its
    /// block 0. OpenSSH's `K_2`, the draft's `K_1`.
    main: [u8; 32],
    /// The second 32 bytes: the cipher for the packet length alone.
    /// OpenSSH's `K_1`, the draft's `K_2`.
    header: [u8; 32],
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        self.main.zeroize();
        self.header.zeroize();
    }
}

impl Algorithm for ChaCha20Poly1305 {
    const ID: &'static str = "chacha20-poly1305-openssh";
    const NAME: &'static str = "chacha20-poly1305@openssh.com";
}

/// RFC 8439's 96-bit nonce for SSH sequence number `seq`: four zero bytes,
/// then `seq` as a big-endian `uint64` (four more zero bytes and its four).
fn nonce(seq: u32) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&u64::from(seq).to_be_bytes());
    n
}

impl ChaCha20Poly1305 {
    /// The key length: 64 bytes, the payload key then the length key.
    pub const KEY_LEN: usize = 64;
    /// The tag length.
    pub const TAG_LEN: usize = 16;
    /// The length field's length: the `uint32` packet length.
    pub const LENGTH_LEN: usize = 4;

    /// Key the cipher with the 64 bytes of key material for one direction.
    pub fn new(key: &[u8]) -> Result<Self> {
        ic_core::module::operational()?;
        ensure!(
            key.len() == Self::KEY_LEN,
            InvalidLength,
            "chacha20-poly1305@openssh.com key must be 64 bytes"
        );
        let mut main = [0u8; 32];
        let mut header = [0u8; 32];
        main.copy_from_slice(&key[..32]);
        header.copy_from_slice(&key[32..]);
        Ok(Self { main, header })
    }

    /// Decrypt the four-byte packet length of packet `seq`, before the rest of
    /// the packet has arrived.
    ///
    /// **Unauthenticated, by design** (see the [module documentation](self)):
    /// bound it by the largest packet accepted, and trust nothing about it
    /// until [`open`](Self::open) succeeds.
    pub fn decrypt_length(&self, seq: u32, encrypted: [u8; 4]) -> Result<[u8; 4]> {
        let mut length = encrypted;
        chacha20_xor(&self.header, &nonce(seq), 0, &mut length)?;
        Ok(length)
    }

    /// Encrypt packet `seq` in place and write its tag.
    ///
    /// `packet` is the whole binary packet before encryption: the four-byte
    /// length, then the padding length, payload and padding. On return it is
    /// what goes on the wire ahead of `tag`.
    ///
    /// Never call this twice with one `seq` under one key.
    pub fn seal(&self, seq: u32, packet: &mut [u8], tag: &mut [u8; 16]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            packet.len() >= Self::LENGTH_LEN,
            InvalidLength,
            "chacha20-poly1305@openssh.com packet shorter than its length field"
        );
        let n = nonce(seq);
        let (length, payload) = packet.split_at_mut(Self::LENGTH_LEN);
        chacha20_xor(&self.header, &n, 0, length)?;
        // Block 0 of the payload cipher is the Poly1305 key.
        chacha20_xor(&self.main, &n, 1, payload)?;
        *tag = self.tag(&n, packet)?;
        Ok(())
    }

    /// Check the tag of packet `seq`, then decrypt it in place.
    ///
    /// `packet` is the encrypted length followed by the encrypted rest, as
    /// received, without the tag. The tag is compared in constant time
    /// before anything is decrypted; on a mismatch `packet` is cleared and
    /// `AuthenticationFailed` returned. On success `packet` holds the whole
    /// plaintext packet, the length included.
    pub fn open(&self, seq: u32, packet: &mut [u8], tag: &[u8; 16]) -> Result<()> {
        ic_core::module::operational()?;
        ensure!(
            packet.len() >= Self::LENGTH_LEN,
            InvalidLength,
            "chacha20-poly1305@openssh.com packet shorter than its length field"
        );
        let n = nonce(seq);
        let expected = self.tag(&n, packet)?;
        if !ic_core::ct::verify(&expected, tag) {
            packet.zeroize();
            return Err(ic_core::err!(
                AuthenticationFailed,
                "chacha20-poly1305@openssh.com"
            ));
        }
        let (length, payload) = packet.split_at_mut(Self::LENGTH_LEN);
        chacha20_xor(&self.header, &n, 0, length)?;
        chacha20_xor(&self.main, &n, 1, payload)
    }

    /// Poly1305 over the encrypted packet, under the first 32 bytes of the
    /// payload cipher's block 0.
    fn tag(&self, n: &[u8; 12], ciphertext: &[u8]) -> Result<[u8; 16]> {
        let mut poly_key = Zeroizing::new([0u8; 32]);
        chacha20_xor(&self.main, n, 0, &mut poly_key[..])?;
        let mut m = Poly1305::new(&poly_key[..])?;
        m.update(ciphertext);
        Ok(m.finalize())
    }
}

impl SelfTest for ChaCha20Poly1305 {
    /// draft-ietf-sshm-chacha20-poly1305-04 Appendix A: the worked example,
    /// sealed (Figures 4 and 5 in, Figure 18 out) and opened again.
    fn self_test() -> Result<()> {
        let mut key = Zeroizing::new([0u8; 64]);
        ic_core::codec::hex_decode(
            b"8bbff6855fc102338c373e73aac0c914f076a905b2444a32eecaffeae22becc5\
              e9b7a7a5825a8249346ec1c28301cf394543fc7569887d76e168f37562ac0740",
            &mut key[..],
        )?;
        let mut packet = [0u8; 76];
        ic_core::codec::hex_decode(
            b"00000048065e00000000000000384c6f72656d20697073756d20646f6c6f7220\
              73697420616d65742c20636f6e7365637465747572206164697069736963696e\
              6720656c69744e43e804dc6c",
            &mut packet,
        )?;
        let plain = packet;
        let mut wire = [0u8; 92];
        ic_core::codec::hex_decode(
            b"2c3ecce4a5bc05895bf07a7ba956b6c68829ac7c83b780b7000ecde745afc705\
              bbc378ce03a280236b87b53bed5839662302b164b6286a48cd1e097138e3cb90\
              9b8b2b829dd18d2a35ff82d995349e855bf02c298ef775f2d1a7e8b8",
            &mut wire,
        )?;
        let c = Self::new(&key[..])?;
        let mut tag = [0u8; 16];
        c.seal(7, &mut packet, &mut tag)?;
        ensure!(
            ic_core::ct::verify(&packet, &wire[..76]) && ic_core::ct::verify(&tag, &wire[76..]),
            SelfTestFailed,
            "chacha20-poly1305-openssh"
        );
        c.open(7, &mut packet, &tag)?;
        ensure!(
            ic_core::ct::verify(&packet, &plain),
            SelfTestFailed,
            "chacha20-poly1305-openssh"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn unhex(s: &str) -> Vec<u8> {
        let s: std::string::String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // draft-ietf-sshm-chacha20-poly1305-04 Appendix A, transcribed from the
    // text at https://www.ietf.org/archive/id/draft-ietf-sshm-chacha20-poly1305-04.txt
    // (SHA-256 a8aa91696db885d22c0a64541c295f7c547fc8d025c0eca0045823266ada1de1).
    /// Figure 4: the packet before encryption.
    const FIG4_PACKET: &str = "00000048065e00000000000000384c6f72656d20697073756d20646f6c6f72\
         2073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c69744e43e8\
         04dc6c";
    /// Figure 5: the client-to-server key from the key exchange.
    const FIG5_KEY: &str = "8bbff6855fc102338c373e73aac0c914f076a905b2444a32eecaffeae22becc5\
         e9b7a7a5825a8249346ec1c28301cf394543fc7569887d76e168f37562ac0740";
    /// Figure 8: the encrypted length.
    const FIG8_LENGTH: &str = "2c3ecce4";
    /// Figure 18: the packet on the wire, the tag (Figure 17) last.
    const FIG18_WIRE: &str = "2c3ecce4a5bc05895bf07a7ba956b6c68829ac7c83b780b7000ecde745afc7\
         05bbc378ce03a280236b87b53bed5839662302b164b6286a48cd1e097138e3cb909b8b2b829dd18d2a35\
         ff82d995349e855bf02c298ef775f2d1a7e8b8";
    /// The sequence number of the example packet.
    const SEQ: u32 = 7;

    /// Figure 6: the input matrix for the length block.
    const FIG6: [u32; 16] = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0xa5a7b7e9, 0x49825a82, 0xc2c16e34,
        0x39cf0183, 0x75fc4345, 0x767d8869, 0x75f368e1, 0x4007ac62, 0x00000000, 0x00000000,
        0x00000000, 0x07000000,
    ];
    /// Figure 7: the length block's output.
    const FIG7: [u32; 16] = [
        0xaccc3e2c, 0xf62f4341, 0x94f7b07b, 0xe6f481fb, 0x75306ddf, 0x8b82a326, 0x5b1aec13,
        0x119ff043, 0x0ae8ba12, 0x1cb72290, 0xb1565876, 0xf5fee756, 0x8ea9bef4, 0x6ae96e0d,
        0x32148e17, 0xf9531ec9,
    ];
    /// Figure 10: the payload blocks 1 and 2.
    const FIG10: [u32; 32] = [
        0x8905e2a3, 0x7b7af05b, 0xa9fa6ea9, 0x5cc14cfa, 0xc2f3c7ea, 0x88a92e6d, 0x25b5c029,
        0xee0caac8, 0x57e5cf62, 0x54d6a747, 0x055c2b83, 0x11c56757, 0x2c0b08c4, 0x02606ea4,
        0xfea28051, 0xee4eabfc, 0x69c3a5f4, 0xb55efbdd, 0x80a9caea, 0xf270c0a0, 0xa45d5d78,
        0x0b44d75b, 0xf75247b7, 0xe14c0e37, 0x98039827, 0xd8b8e8de, 0xbf7035b6, 0xc90bef5b,
        0x33e3c45a, 0x51418cf6, 0xcafeae62, 0x6da70d32,
    ];
    /// Figure 15: block 0 of the payload cipher, whose first two rows are
    /// the Poly1305 key.
    const FIG15: [u32; 16] = [
        0xfba86ef6, 0x046d187a, 0xa6b4d75d, 0xa4487348, 0xebc13a8f, 0xe0be63fa, 0x65a5e1c1,
        0xdd5b9fd0, 0x95f6ca26, 0x509e2eec, 0xb9f34fe2, 0xc565e785, 0xd52da783, 0xc8f24915,
        0xb3907730, 0x1da12e04,
    ];

    // --- An independent transcription ---------------------------------------
    //
    // The ChaCha20 block function as djb defines it and RFC 8439 sections
    // 2.1 to 2.3 write it, with djb's 64-bit counter (words 12 and 13) and
    // 64-bit nonce (words 14 and 15), sharing nothing with `crate::chacha`.

    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    /// The input matrix: "expand 32-byte k", the key, the 64-bit counter
    /// little-endian in words 12 and 13, the 8-byte nonce in 14 and 15.
    fn djb_state(key: &[u8], counter: u64, nonce8: [u8; 8]) -> [u32; 16] {
        let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let mut s = [0u32; 16];
        s[0] = le(b"expa");
        s[1] = le(b"nd 3");
        s[2] = le(b"2-by");
        s[3] = le(b"te k");
        for i in 0..8 {
            s[4 + i] = le(&key[4 * i..]);
        }
        s[12] = counter as u32;
        s[13] = (counter >> 32) as u32;
        s[14] = le(&nonce8[..4]);
        s[15] = le(&nonce8[4..]);
        s
    }

    fn djb_block_words(key: &[u8], counter: u64, nonce8: [u8; 8]) -> [u32; 16] {
        let input = djb_state(key, counter, nonce8);
        let mut x = input;
        for _ in 0..10 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        for (o, i) in x.iter_mut().zip(input) {
            *o = o.wrapping_add(i);
        }
        x
    }

    fn djb_block(key: &[u8], counter: u64, nonce8: [u8; 8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        for (o, w) in out.chunks_mut(4).zip(djb_block_words(key, counter, nonce8)) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// The construction, step by step from PROTOCOL.chacha20poly1305 over the
    /// transcribed block function. Poly1305 is the library's, which RFC
    /// 8439's vectors and Wycheproof's AEAD cases check on their own.
    fn transcribed_seal(key: &[u8], seq: u32, packet: &[u8]) -> (Vec<u8>, [u8; 16]) {
        // "The first 256 bits constitute K_2 and the second 256 bits become
        // K_1." K_1 encrypts the length; K_2 the payload and the MAC key.
        let (k2, k1) = key.split_at(32);
        let iv = u64::from(seq).to_be_bytes();
        let mut ct = packet.to_vec();
        let length_stream = djb_block(k1, 0, iv);
        for (c, k) in ct[..4].iter_mut().zip(length_stream) {
            *c ^= k;
        }
        for (i, chunk) in ct[4..].chunks_mut(64).enumerate() {
            let stream = djb_block(k2, 1 + i as u64, iv);
            for (c, k) in chunk.iter_mut().zip(stream) {
                *c ^= k;
            }
        }
        let poly_key = djb_block(k2, 0, iv);
        let mut m = Poly1305::new(&poly_key[..32]).unwrap();
        m.update(&ct);
        (ct, m.finalize())
    }

    // --- The tests -------------------------------------------------------------

    /// draft-ietf-sshm-chacha20-poly1305-04 Appendix A, end to end: the
    /// length first, alone, then the packet and its tag; then opened.
    #[test]
    fn draft_appendix_a_worked_example() {
        let key = unhex(FIG5_KEY);
        let plain = unhex(FIG4_PACKET);
        let wire = unhex(FIG18_WIRE);
        let c = ChaCha20Poly1305::new(&key).unwrap();

        let enc_len: [u8; 4] = unhex(FIG8_LENGTH).try_into().unwrap();
        assert_eq!(&wire[..4], &enc_len);
        assert_eq!(c.decrypt_length(SEQ, enc_len).unwrap(), [0, 0, 0, 0x48]);

        let mut packet = plain.clone();
        let mut tag = [0u8; 16];
        c.seal(SEQ, &mut packet, &mut tag).unwrap();
        assert_eq!(packet, wire[..76]);
        assert_eq!(tag, wire[76..]);

        c.open(SEQ, &mut packet, &tag).unwrap();
        assert_eq!(packet, plain);
    }

    /// The transcribed block function reproduces the draft's matrices: the
    /// input layout (Figure 6, the sequence number byte-swapped into word 15),
    /// the length block (7), the payload blocks (10) and the MAC key block
    /// (15). That is what makes it a check on `seal` and not a second guess.
    #[test]
    fn the_transcription_reproduces_the_drafts_matrices() {
        let key = unhex(FIG5_KEY);
        let iv = u64::from(SEQ).to_be_bytes();
        assert_eq!(djb_state(&key[32..], 0, iv), FIG6);
        assert_eq!(djb_block_words(&key[32..], 0, iv), FIG7);
        assert_eq!(djb_block_words(&key[..32], 1, iv), FIG10[..16]);
        assert_eq!(djb_block_words(&key[..32], 2, iv), FIG10[16..]);
        assert_eq!(djb_block_words(&key[..32], 0, iv), FIG15);
    }

    /// `seal` against the transcription across lengths -- no payload, part of
    /// a block, whole blocks, many blocks -- and sequence numbers that use
    /// every byte of the nonce's low word.
    #[test]
    fn seal_matches_an_independent_transcription() {
        let key: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let c = ChaCha20Poly1305::new(&key).unwrap();
        for seq in [0u32, 1, 3, 0x0102_0304, 0x7fff_ffff, 0xffff_fffe, u32::MAX] {
            for len in [4usize, 5, 16, 67, 68, 132, 1028, 35000] {
                let plain: Vec<u8> = (0..len).map(|i| (i * 7 + seq as usize) as u8).collect();
                let (want_ct, want_tag) = transcribed_seal(&key, seq, &plain);
                let mut packet = plain.clone();
                let mut tag = [0u8; 16];
                c.seal(seq, &mut packet, &mut tag).unwrap();
                assert_eq!(packet, want_ct, "seq {seq} len {len}");
                assert_eq!(tag, want_tag, "seq {seq} len {len}");
                let mut first4 = [0u8; 4];
                first4.copy_from_slice(&packet[..4]);
                assert_eq!(c.decrypt_length(seq, first4).unwrap(), plain[..4]);
                c.open(seq, &mut packet, &tag).unwrap();
                assert_eq!(packet, plain);
            }
        }
    }

    /// The equivalence this module rests on: djb's block at 64-bit counter
    /// `c` and nonce `seq_be64` is RFC 8439's at 32-bit counter `c` and nonce
    /// `00000000 || seq_be64`, for every `c` below 2^32. At 2^32 the counter
    /// carries into word 13, which RFC 8439 reads as the nonce's first word:
    /// the layouts part there, which is why `chacha20_xor` refusing to cross
    /// that boundary matters.
    #[test]
    fn djb_layout_is_rfc_8439_with_a_zero_word_below_2_32_blocks() {
        let key: Vec<u8> = (0..32u8).map(|i| i ^ 0xa5).collect();
        for seq in [0u32, 7, 0x8000_0001, u32::MAX] {
            let iv = u64::from(seq).to_be_bytes();
            for counter in [0u32, 1, 2, 0x1234_5678, u32::MAX] {
                let mut ietf = [0u8; 64];
                chacha20_xor(&key, &nonce(seq), counter, &mut ietf).unwrap();
                assert_eq!(
                    ietf,
                    djb_block(&key, u64::from(counter), iv),
                    "seq {seq} counter {counter}"
                );
            }
            // Past 2^32 blocks the djb counter's high word is 1, and RFC
            // 8439 gets the same block only by moving that 1 into the nonce.
            let mut moved = [0u8; 12];
            moved[..4].copy_from_slice(&1u32.to_le_bytes());
            moved[4..].copy_from_slice(&iv);
            let mut ietf = [0u8; 64];
            chacha20_xor(&key, &moved, 0, &mut ietf).unwrap();
            assert_eq!(ietf, djb_block(&key, 1 << 32, iv));
            let mut same_nonce = [0u8; 64];
            chacha20_xor(&key, &nonce(seq), 0, &mut same_nonce).unwrap();
            assert_ne!(same_nonce, ietf);
        }
        // And the payload cipher refuses a message that would cross it,
        // rather than wrapping into another nonce's keystream.
        let mut tail = [0u8; 65];
        assert!(chacha20_xor(&key, &nonce(1), u32::MAX, &mut tail).is_err());
    }

    /// Every byte the tag covers is checked: the encrypted length, each
    /// payload byte, each tag byte, and the sequence number. A refusal clears
    /// the buffer.
    #[test]
    fn open_refuses_any_change_and_clears_the_buffer() {
        let key = unhex(FIG5_KEY);
        let wire = unhex(FIG18_WIRE);
        let c = ChaCha20Poly1305::new(&key).unwrap();
        let tag: [u8; 16] = wire[76..].try_into().unwrap();
        for i in 0..76 {
            let mut p = wire[..76].to_vec();
            p[i] ^= 0x01;
            let e = c.open(SEQ, &mut p, &tag).unwrap_err();
            assert_eq!(
                e.kind(),
                ic_core::ErrorKind::AuthenticationFailed,
                "byte {i}"
            );
            assert!(p.iter().all(|&b| b == 0), "byte {i}: not cleared");
        }
        for i in 0..16 {
            let mut t = tag;
            t[i] ^= 0x80;
            let mut p = wire[..76].to_vec();
            assert!(c.open(SEQ, &mut p, &t).is_err(), "tag byte {i}");
        }
        for seq in [SEQ - 1, SEQ + 1, SEQ | 0x0100_0000] {
            let mut p = wire[..76].to_vec();
            assert!(c.open(seq, &mut p, &tag).is_err(), "seq {seq}");
        }
        // The other direction's key, or the halves swapped, do not open it.
        let mut swapped = key[32..].to_vec();
        swapped.extend_from_slice(&key[..32]);
        let mut p = wire[..76].to_vec();
        assert!(ChaCha20Poly1305::new(&swapped)
            .unwrap()
            .open(SEQ, &mut p, &tag)
            .is_err());
    }

    #[test]
    fn refuses_wrong_key_and_short_packets() {
        for len in [0usize, 32, 63, 65, 128] {
            let e = ChaCha20Poly1305::new(&std::vec![0u8; len]).err().unwrap();
            assert_eq!(e.kind(), ic_core::ErrorKind::InvalidLength, "key {len}");
        }
        let c = ChaCha20Poly1305::new(&[1u8; 64]).unwrap();
        let mut tag = [0u8; 16];
        for len in 0..4 {
            let mut p = std::vec![0u8; len];
            assert_eq!(
                c.seal(0, &mut p, &mut tag).unwrap_err().kind(),
                ic_core::ErrorKind::InvalidLength
            );
            assert_eq!(
                c.open(0, &mut p, &tag).unwrap_err().kind(),
                ic_core::ErrorKind::InvalidLength
            );
        }
    }

    #[test]
    fn self_test_passes() {
        ChaCha20Poly1305::self_test().unwrap();
    }
}
