//! AES-SIV: deterministic authenticated encryption (RFC 5297).
//!
//! SIV computes a synthetic initialisation vector from the plaintext and the
//! associated data with S2V, a CMAC-based PRF over a *vector* of strings, then
//! encrypts the plaintext in counter mode under that vector. The vector doubles
//! as the authentication tag, so decryption recovers the plaintext, recomputes
//! the vector, and compares.
//!
//! # What it is for
//!
//! Misuse resistance, as with AES-GCM-SIV: with no nonce, or a repeated one,
//! the worst an attacker learns is whether two messages were equal. SIV is
//! also the construction RFC 5297 gives for key wrapping where a nonce is
//! unavailable, and the AES-SIV of Google's Tink DAEAD and of Miscreant. Like
//! GCM-SIV it needs two passes over the plaintext and cannot stream.
//!
//! # Key sizes
//!
//! RFC 5297 splits the key in two: the first half keys CMAC, the second keys
//! CTR. A 256-bit key is therefore two AES-128 keys ([`AesSiv256`]), a
//! 384-bit key two AES-192 keys ([`AesSiv384`]), and a 512-bit key two
//! AES-256 keys ([`AesSiv512`]).
//!
//! # Two interfaces
//!
//! RFC 5297 takes a vector of associated-data strings, up to 126 of them, and a
//! nonce is just the last string in it. The [`Aead`] trait has room for one
//! associated-data string and a nonce, so through it the vector is
//! `[aad, nonce]`, and the nonce must not be empty. For anything else,
//! including the deterministic mode of RFC 5297 A.1 and vectors of any length,
//! use [`AesSiv256::seal_ads`] and [`AesSiv256::open_ads`] (the same methods
//! exist on [`AesSiv512`]).
//!
//! The tag is the 16-byte SIV. RFC 5297 writes the output as the SIV followed
//! by the ciphertext; this API returns the SIV in `tag` and the ciphertext in
//! place, like every other AEAD here.
//!
//! # Constant time
//!
//! CMAC and CTR sit on AES, which is constant time here, and the doubling in
//! GF(2^128) is a shift and a masked XOR. The only data-dependent branches are
//! on lengths, which are public.
//!
//! # CMAC lives here too
//!
//! `ic-mac` has a CMAC, but it depends on this crate, so this crate cannot use
//! it. S2V needs only a small streaming CMAC, kept private below; `ic-mac`'s
//! is checked against the same SP 800-38B vectors and the two are equal on
//! every RFC 5297 intermediate value this module's tests compare.

use crate::aes::{Aes128, Aes192, Aes256, BLOCK_LEN};
use crate::modes::ctr_xor;
use ic_core::traits::{Aead, Algorithm, BlockCipher, SelfTest};
use ic_core::{ensure, Result, Zeroize};

/// The SIV, and so the tag, is one block.
pub const TAG_LEN: usize = BLOCK_LEN;

/// Most associated-data strings RFC 5297 section 2.4 lets a vector carry.
pub const MAX_AD_STRINGS: usize = 126;

/// Doubling in GF(2^128), as in CMAC and S2V: shift left one bit and, if a bit
/// fell off the top, XOR in `0x87`. The condition becomes a mask.
pub(crate) fn dbl(block: &mut [u8; BLOCK_LEN]) {
    let msb = block[0] >> 7;
    let mut carry = 0u8;
    for byte in block.iter_mut().rev() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
    block[BLOCK_LEN - 1] ^= 0x87 & msb.wrapping_neg();
}

/// AES-CMAC (SP 800-38B) as a streaming object over borrowed state: just
/// enough for S2V.
struct Cmac<'a, C: BlockCipher> {
    cipher: &'a C,
    k1: &'a [u8; BLOCK_LEN],
    k2: &'a [u8; BLOCK_LEN],
    x: [u8; BLOCK_LEN],
    buf: [u8; BLOCK_LEN],
    filled: usize,
}

impl<'a, C: BlockCipher> Cmac<'a, C> {
    fn new(cipher: &'a C, k1: &'a [u8; BLOCK_LEN], k2: &'a [u8; BLOCK_LEN]) -> Self {
        Self {
            cipher,
            k1,
            k2,
            x: [0; BLOCK_LEN],
            buf: [0; BLOCK_LEN],
            filled: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            // The final block is held back until more input proves it is not
            // the last, because it is treated differently.
            if self.filled == BLOCK_LEN {
                for (x, b) in self.x.iter_mut().zip(self.buf.iter()) {
                    *x ^= *b;
                }
                self.cipher.encrypt_block(&mut self.x)?;
                self.filled = 0;
            }
            // Every whole block but the last goes to the cipher's CBC-MAC
            // chain in one call.
            if self.filled == 0 && data.len() > BLOCK_LEN {
                let run = (data.len() - 1) / BLOCK_LEN * BLOCK_LEN;
                self.cipher.cbc_mac_blocks(&mut self.x, &data[..run])?;
                data = &data[run..];
            }
            let take = (BLOCK_LEN - self.filled).min(data.len());
            self.buf[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
        }
        Ok(())
    }

    fn finish(mut self) -> Result<[u8; BLOCK_LEN]> {
        let mut last = self.buf;
        let subkey = if self.filled == BLOCK_LEN {
            self.k1
        } else {
            // 10* padding.
            last[self.filled] = 0x80;
            for b in &mut last[self.filled + 1..] {
                *b = 0;
            }
            self.k2
        };
        for ((x, l), k) in self.x.iter_mut().zip(last.iter()).zip(subkey.iter()) {
            *x ^= *l ^ *k;
        }
        self.cipher.encrypt_block(&mut self.x)?;
        last.zeroize();
        Ok(self.x)
    }
}

impl<C: BlockCipher> Drop for Cmac<'_, C> {
    fn drop(&mut self) {
        self.x.zeroize();
        self.buf.zeroize();
    }
}

/// The CMAC key, expanded: the cipher and its two subkeys.
struct MacKey<C: BlockCipher> {
    cipher: C,
    k1: [u8; BLOCK_LEN],
    k2: [u8; BLOCK_LEN],
    /// `CMAC(K, 0^128)`, where every S2V starts: a function of the key alone,
    /// so taken once here rather than once a message.
    zero_mac: [u8; BLOCK_LEN],
}

impl<C: BlockCipher> MacKey<C> {
    fn new(key: &[u8]) -> Result<Self> {
        let cipher = C::new(key)?;
        let mut l = [0u8; BLOCK_LEN];
        cipher.encrypt_block(&mut l)?;
        let mut k1 = l;
        dbl(&mut k1);
        let mut k2 = k1;
        dbl(&mut k2);
        l.zeroize();
        let mut key = Self {
            cipher,
            k1,
            k2,
            zero_mac: [0u8; BLOCK_LEN],
        };
        key.zero_mac = key.mac(&[0u8; BLOCK_LEN])?;
        Ok(key)
    }

    fn cmac(&self) -> Cmac<'_, C> {
        Cmac::new(&self.cipher, &self.k1, &self.k2)
    }

    /// `CMAC(K, data)`.
    fn mac(&self, data: &[u8]) -> Result<[u8; BLOCK_LEN]> {
        let mut m = self.cmac();
        m.update(data)?;
        m.finish()
    }

    /// S2V (RFC 5297 section 2.4) over the associated-data strings and the
    /// plaintext, which is the last string.
    fn s2v(&self, ads: &[&[u8]], plaintext: &[u8]) -> Result<[u8; BLOCK_LEN]> {
        let mut d = self.zero_mac;
        for ad in ads {
            dbl(&mut d);
            let mut m = self.mac(ad)?;
            for (d, m) in d.iter_mut().zip(m.iter()) {
                *d ^= *m;
            }
            m.zeroize();
        }
        let out = if plaintext.len() >= BLOCK_LEN {
            // `xorend`: D is XORed into the last 16 bytes of the message.
            let split = plaintext.len() - BLOCK_LEN;
            let mut tail = [0u8; BLOCK_LEN];
            for ((t, p), d) in tail.iter_mut().zip(&plaintext[split..]).zip(d.iter()) {
                *t = *p ^ *d;
            }
            let mut m = self.cmac();
            m.update(&plaintext[..split])?;
            m.update(&tail)?;
            tail.zeroize();
            m.finish()?
        } else {
            // `dbl(D) xor pad(plaintext)`.
            dbl(&mut d);
            let mut t = [0u8; BLOCK_LEN];
            t[..plaintext.len()].copy_from_slice(plaintext);
            t[plaintext.len()] = 0x80;
            for (t, d) in t.iter_mut().zip(d.iter()) {
                *t ^= *d;
            }
            let r = self.mac(&t)?;
            t.zeroize();
            r
        };
        d.zeroize();
        Ok(out)
    }
}

impl<C: BlockCipher> Drop for MacKey<C> {
    fn drop(&mut self) {
        self.k1.zeroize();
        self.k2.zeroize();
        self.zero_mac.zeroize();
    }
}

/// The counter block: the SIV with bit 31 and bit 63 (from the right) cleared,
/// so a 32-bit carry in the CTR increment cannot run into the upper half of
/// either 64-bit word.
fn counter_from_siv(v: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
    let mut q = *v;
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    q
}

/// Declare an AES-SIV over one AES key size.
macro_rules! siv {
    ($name:ident, $cipher:ident, $key_len:literal, $half:literal, $id:literal,
     $disp:literal, $kat_key:literal, $kat_ad:literal, $kat_pt:literal,
     $kat_out:literal, $kat_source:literal) => {
        #[doc = concat!("RFC 5297 ", $disp, ". See the module docs.")]
        pub struct $name {
            mac: MacKey<$cipher>,
            ctr: $cipher,
        }

        impl Algorithm for $name {
            const ID: &'static str = $id;
            const NAME: &'static str = $disp;
        }

        impl $name {
            /// Encrypt `in_out` in place and write the SIV to `tag`, over a
            /// vector of associated-data strings (RFC 5297 section 2.6).
            ///
            /// `ads` may be empty. A nonce, where there is one, is the last
            /// string. At most [`MAX_AD_STRINGS`] strings.
            pub fn seal_ads(&self, ads: &[&[u8]], in_out: &mut [u8], tag: &mut [u8]) -> Result<()> {
                ic_core::module::operational()?;
                // S2V's CMAC runs single-block calls and moves its state (the
                // CBC-MAC chain value, the buffered last block) by value
                // through vector registers after the last clear; a Linux
                // release build was seen to leave them in `xmm2` and `xmm3`
                // after opening. Cleared on every way out (`ic_core::vregs`).
                let _wipe = ic_core::vregs::Wipe::new();
                ensure!(tag.len() == TAG_LEN, InvalidLength, $id);
                ensure!(ads.len() <= MAX_AD_STRINGS, InvalidLength, $id);
                let mut v = self.mac.s2v(ads, in_out)?;
                let mut q = counter_from_siv(&v);
                ctr_xor(&self.ctr, &q, in_out)?;
                q.zeroize();
                tag.copy_from_slice(&v);
                v.zeroize();
                Ok(())
            }

            /// Decrypt `in_out` in place and check it against the SIV in
            /// `tag`; on failure the buffer is wiped.
            pub fn open_ads(&self, ads: &[&[u8]], in_out: &mut [u8], tag: &[u8]) -> Result<()> {
                ic_core::module::operational()?;
                // S2V's CMAC runs single-block calls and moves its state (the
                // CBC-MAC chain value, the buffered last block) by value
                // through vector registers after the last clear; a Linux
                // release build was seen to leave them in `xmm2` and `xmm3`
                // after opening. Cleared on every way out (`ic_core::vregs`).
                let _wipe = ic_core::vregs::Wipe::new();
                ensure!(tag.len() == TAG_LEN, InvalidLength, $id);
                ensure!(ads.len() <= MAX_AD_STRINGS, InvalidLength, $id);
                let mut siv = [0u8; BLOCK_LEN];
                siv.copy_from_slice(tag);
                let mut q = counter_from_siv(&siv);
                ctr_xor(&self.ctr, &q, in_out)?;
                q.zeroize();
                // The vector is recomputed over the recovered plaintext; it
                // must equal the one received. The plaintext is not released
                // unless it does.
                let mut v = self.mac.s2v(ads, in_out)?;
                let ok = ic_core::ct::verify(&v, &siv);
                v.zeroize();
                if !ok {
                    in_out.zeroize();
                    return Err(ic_core::err!(AuthenticationFailed, $id));
                }
                Ok(())
            }
        }

        impl Aead for $name {
            const KEY_LEN: usize = $key_len;
            /// A nonce of any length but zero is taken; this is the usual size.
            const NONCE_LEN: usize = 16;
            const TAG_LEN: usize = TAG_LEN;

            fn new(key: &[u8]) -> Result<Self> {
                ic_core::module::operational()?;
                ensure!(key.len() == $key_len, InvalidLength, $id);
                Ok(Self {
                    mac: MacKey::new(&key[..$half])?,
                    ctr: <$cipher as BlockCipher>::new(&key[$half..])?,
                })
            }

            /// `nonce` joins `aad` as the last string of the vector.
            fn seal_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &mut [u8],
            ) -> Result<()> {
                ensure!(!nonce.is_empty(), InvalidLength, $id);
                self.seal_ads(&[aad, nonce], in_out, tag)
            }

            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                in_out: &mut [u8],
                tag: &[u8],
            ) -> Result<()> {
                if nonce.is_empty() || tag.len() != TAG_LEN {
                    in_out.zeroize();
                    return Err(ic_core::err!(InvalidLength, $id));
                }
                self.open_ads(&[aad, nonce], in_out, tag)
            }
        }

        impl SelfTest for $name {
            #[doc = concat!("A published known answer, ", $kat_source, ", then a wrong tag, a changed associated-data string and a nonce that moves the output.")]
            fn self_test() -> Result<()> {
                let mut key = [0u8; $key_len];
                ic_core::codec::hex_decode($kat_key, &mut key)?;
                let mut ad = [0u8; $kat_ad.len() / 2];
                ic_core::codec::hex_decode($kat_ad, &mut ad)?;
                let mut pt = [0u8; $kat_pt.len() / 2];
                ic_core::codec::hex_decode($kat_pt, &mut pt)?;
                let mut out = [0u8; $kat_out.len() / 2];
                ic_core::codec::hex_decode($kat_out, &mut out)?;

                let c = <Self as Aead>::new(&key)?;
                let mut buf = pt;
                let mut tag = [0u8; TAG_LEN];
                c.seal_ads(&[&ad], &mut buf, &mut tag)?;
                ensure!(
                    ic_core::ct::verify(&out[..TAG_LEN], &tag)
                        && ic_core::ct::verify(&out[TAG_LEN..], &buf),
                    SelfTestFailed,
                    $id
                );
                c.open_ads(&[&ad], &mut buf, &tag)?;
                ensure!(ic_core::ct::verify(&pt, &buf), SelfTestFailed, $id);

                let mut sealed = [0u8; $kat_pt.len() / 2];
                sealed.copy_from_slice(&out[TAG_LEN..]);
                let mut bad = tag;
                bad[15] ^= 1;
                ensure!(
                    c.open_ads(&[&ad], &mut sealed, &bad).is_err()
                        && sealed.iter().all(|b| *b == 0),
                    SelfTestFailed,
                    $id
                );
                sealed.copy_from_slice(&out[TAG_LEN..]);
                ensure!(
                    c.open_ads(&[&ad[..ad.len() - 1]], &mut sealed, &tag).is_err(),
                    SelfTestFailed,
                    $id
                );

                // The nonce is part of what is authenticated.
                let mut a = pt;
                let mut tag_a = [0u8; TAG_LEN];
                c.seal_detached(&[1u8; 16], &ad, &mut a, &mut tag_a)?;
                let mut b = pt;
                let mut tag_b = [0u8; TAG_LEN];
                c.seal_detached(&[2u8; 16], &ad, &mut b, &mut tag_b)?;
                ensure!(tag_a != tag_b && a != b, SelfTestFailed, $id);
                c.open_detached(&[1u8; 16], &ad, &mut a, &tag_a)?;
                ensure!(ic_core::ct::verify(&pt, &a), SelfTestFailed, $id);
                Ok(())
            }
        }
    };
}

siv!(
    AesSiv256,
    Aes128,
    32,
    16,
    "aes-siv-256",
    "AES-SIV-256",
    b"fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    b"101112131415161718191a1b1c1d1e1f2021222324252627",
    b"112233445566778899aabbccddee",
    b"85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c",
    "RFC 5297 appendix A.1"
);

siv!(
    AesSiv384,
    Aes192,
    48,
    24,
    "aes-siv-384",
    "AES-SIV-384",
    b"ca9db62214c3afab385b9086f1cb90d17195d495ef47642dbad06f4e7d0bab136c77885029ad442b30c34c8b5290e7d0",
    b"d4dbfdce11f1147e29dd062ea3bbbd17",
    b"ded5a13d759903ecd36cb238527776c6",
    b"a4e08bdd8ab8cbef46e0fdb8a7ca1097a8f963e45e554a5882496270f9fd6de8",
    "Project Wycheproof aes_siv_cmac_test.json tcId 155 (RFC 5297 has no 384-bit example)"
);

siv!(
    AesSiv512,
    Aes256,
    64,
    32,
    "aes-siv-512",
    "AES-SIV-512",
    b"c25cafc6018b98dfbb79a40ec89c575a4f88c4116489bba27707479800c0130235334a45dbe8d8dae3da8dcb45bbe5dce031b0f68ded544fda7eca30d6749442",
    b"deeb0ccf3aef47a296ed1ca8f4ae5907",
    b"beec61030fa3d670337196beade6aeaa",
    b"5865208eab9163db85cab9f96d846234a2626aae22f5c17c9aad4b501f4416e4",
    "Project Wycheproof aes_siv_cmac_test.json tcId 302 (RFC 5297 has no 512-bit example)"
);

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::codec::{hex, unhex};

    /// RFC 5297 appendix A.2, <https://www.rfc-editor.org/rfc/rfc5297#appendix-A.2>:
    /// two associated-data strings and a nonce.
    #[test]
    fn rfc5297_a2_nonce_based() {
        let hexs = |groups: &[&str]| unhex(&groups.concat()).unwrap();
        let key = hexs(&["7f7e7d7c", "7b7a7978", "77767574", "73727170"])
            .into_iter()
            .chain(hexs(&["40414243", "44454647", "48494a4b", "4c4d4e4f"]))
            .collect::<Vec<u8>>();
        let ad1 = hexs(&[
            "00112233", "44556677", "8899aabb", "ccddeeff", "deaddada", "deaddada", "ffeeddcc",
            "bbaa9988", "77665544", "33221100",
        ]);
        let ad2 = hexs(&["10203040", "50607080", "90a0"]);
        let nonce = hexs(&["09f91102", "9d74e35b", "d84156c5", "635688c0"]);
        let pt = hexs(&[
            "74686973", "20697320", "736f6d65", "20706c61", "696e7465", "78742074", "6f20656e",
            "63727970", "74207573", "696e6720", "5349562d", "414553",
        ]);
        let want = "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d";
        let c = AesSiv256::new(&key).unwrap();
        let mut buf = pt.clone();
        let mut tag = [0u8; 16];
        c.seal_ads(&[&ad1, &ad2, &nonce], &mut buf, &mut tag)
            .unwrap();
        assert_eq!(format!("{}{}", hex(&tag), hex(&buf)), want);
        c.open_ads(&[&ad1, &ad2, &nonce], &mut buf, &tag).unwrap();
        assert_eq!(buf, pt);
    }

    /// The intermediate values RFC 5297 prints for A.1 and A.2, which a
    /// vector's final output does not show: `CMAC(zero)` and the first
    /// doubling, against the RFC's own numbers.
    #[test]
    fn rfc5297_intermediates() {
        let key = unhex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0").unwrap();
        let k = MacKey::<Aes128>::new(&key).unwrap();
        let mut d = k.mac(&[0u8; 16]).unwrap();
        assert_eq!(hex(&d), "0e04dfafc1efbf040140582859bf073a");
        dbl(&mut d);
        assert_eq!(hex(&d), "1c09bf5f83df7e080280b050b37e0e74");
        let ad = unhex("101112131415161718191a1b1c1d1e1f2021222324252627").unwrap();
        assert_eq!(
            hex(&k.mac(&ad).unwrap()),
            "f1f922b7f5193ce64ff80cb47d93f23b"
        );
    }

    /// SP 800-38B appendix D.1, example 4: the CMAC underneath is the
    /// standard's, not merely RFC 5297's.
    /// <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38B.pdf>
    #[test]
    fn cmac_matches_sp800_38b() {
        let k = MacKey::<Aes128>::new(&unhex("2b7e151628aed2a6abf7158809cf4f3c").unwrap()).unwrap();
        assert_eq!(
            hex(&k.mac(&[]).unwrap()),
            "bb1d6929e95937287fa37d129b756746"
        );
        assert_eq!(
            hex(&k
                .mac(&unhex("6bc1bee22e409f96e93d7e117393172a").unwrap())
                .unwrap()),
            "070a16b46b4d4144f79bdd9dd04a287c"
        );
        let m40 = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
        )
        .unwrap();
        assert_eq!(
            hex(&k.mac(&m40).unwrap()),
            "dfa66747de9ae63030ca32611497c827"
        );
        let m64 = unhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        )
        .unwrap();
        assert_eq!(
            hex(&k.mac(&m64).unwrap()),
            "51f0bebf7e3b9d92fc49741779363cfe"
        );
    }

    #[test]
    fn the_two_halves_of_the_key_do_different_jobs() {
        let mut key = [0x11u8; 32];
        let a = AesSiv256::new(&key).unwrap();
        key[31] ^= 1; // the CTR half
        let b = AesSiv256::new(&key).unwrap();
        key[31] ^= 1;
        key[0] ^= 1; // the CMAC half
        let c = AesSiv256::new(&key).unwrap();
        let (mut x, mut y, mut z) = ([5u8; 20], [5u8; 20], [5u8; 20]);
        let (mut tx, mut ty, mut tz) = ([0u8; 16], [0u8; 16], [0u8; 16]);
        a.seal_ads(&[b"h"], &mut x, &mut tx).unwrap();
        b.seal_ads(&[b"h"], &mut y, &mut ty).unwrap();
        c.seal_ads(&[b"h"], &mut z, &mut tz).unwrap();
        // The CTR key does not touch the SIV, the CMAC key does.
        assert_eq!(tx, ty);
        assert_ne!(x, y);
        assert_ne!(tx, tz);
    }

    /// RFC 5297 section 2.5: the counter is the SIV with the 31st and 63rd
    /// bits from the right cleared. RFC 5297's own vectors have both clear, so
    /// they cannot tell this rule from none; this checks the rule itself.
    #[test]
    fn the_counter_clears_bits_31_and_63_and_nothing_else() {
        let all = [0xffu8; BLOCK_LEN];
        let q = counter_from_siv(&all);
        for (i, byte) in q.iter().enumerate() {
            let want = if i == 8 || i == 12 { 0x7f } else { 0xff };
            assert_eq!(*byte, want, "byte {i}");
        }
        let none = [0u8; BLOCK_LEN];
        assert_eq!(counter_from_siv(&none), none);
    }

    #[test]
    fn deterministic_and_tamper_evident() {
        let c = AesSiv512::new(&[0x42u8; 64]).unwrap();
        let mut a = *b"deterministic";
        let mut b = *b"deterministic";
        let (mut ta, mut tb) = ([0u8; 16], [0u8; 16]);
        c.seal_detached(b"nonce", b"ad", &mut a, &mut ta).unwrap();
        c.seal_detached(b"nonce", b"ad", &mut b, &mut tb).unwrap();
        assert_eq!((a, ta), (b, tb));
        // The vector is [ad, nonce]: swapping them is a different message.
        let mut s = *b"deterministic";
        let mut ts = [0u8; 16];
        c.seal_detached(b"ad", b"nonce", &mut s, &mut ts).unwrap();
        assert_ne!(ts, ta);
        for i in 0..16 {
            let mut x = a;
            let mut t = ta;
            t[i] ^= 1;
            assert!(c.open_detached(b"nonce", b"ad", &mut x, &t).is_err());
            assert_eq!(x, [0u8; 13]);
        }
        let mut x = a;
        c.open_detached(b"nonce", b"ad", &mut x, &ta).unwrap();
        assert_eq!(&x, b"deterministic");
        // An empty nonce, a short tag and too many strings are refused.
        let mut y = x;
        assert!(c.seal_detached(b"", b"ad", &mut y, &mut ta).is_err());
        assert!(c.seal_detached(b"n", b"ad", &mut y, &mut ta[..15]).is_err());
        let many = vec![&b"x"[..]; MAX_AD_STRINGS + 1];
        assert!(c.seal_ads(&many, &mut y, &mut ta).is_err());
        let many = vec![&b"x"[..]; MAX_AD_STRINGS];
        c.seal_ads(&many, &mut y, &mut ta).unwrap();
    }
}
