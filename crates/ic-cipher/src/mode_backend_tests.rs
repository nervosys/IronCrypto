//! The accelerated mode paths against the portable ones.
//!
//! Every mode here now hands AES whole batches, or a whole CBC chain, or a
//! counter to run, instead of one block per call, and on x86-64 each of those
//! has an AES-NI kernel. The published vectors constrain only the lengths
//! they have, so this holds each mode, as the library runs it on this CPU,
//! to a reference computed one block at a time on the portable backend:
//! straight from the standard for XTS, CBC, CTR, OCB3 and CMAC, and through
//! a cipher that offers nothing but single blocks for CCM and SIV, over many
//! random keys, IVs and lengths -- every length up to a few batches, so
//! partial blocks, batch boundaries and XTS's ciphertext stealing are all
//! crossed.

use crate::aes::{Aes128, Aes192, Aes256};
use crate::polyval::Polyval;
use ic_core::traits::{Aead, Algorithm, BlockCipher};
use ic_core::Result;

/// A small deterministic generator, so a failure is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn block(&mut self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.bytes(16));
        b
    }
}

/// The lengths each mode is checked at: everything to just past three
/// eight-block batches, then a few longer ones.
/// Every length to 400, then the edges of the 512-byte groups of the VAES
/// kernels (256 for POLYVAL's): one group, one and a partial block, two
/// groups and a tail of every kind, up to a length past 16 KiB.
fn lengths() -> impl Iterator<Item = usize> {
    (0..=400).chain([
        511,
        512,
        513,
        527,
        528,
        767,
        768,
        1000,
        1023,
        1024,
        1025,
        1535,
        1536,
        1551,
        2048 + 7,
        4096,
        4096 + 496,
        16384 + 33,
    ])
}

/// A cipher that offers single blocks only: every batch, chain and counter
/// method falls back to the trait's defaults, one `encrypt_block` at a time.
struct OneBlock<C>(C);

impl<C: BlockCipher> Algorithm for OneBlock<C> {
    const ID: &'static str = C::ID;
    const NAME: &'static str = C::NAME;
}

impl<C: BlockCipher> BlockCipher for OneBlock<C> {
    const BLOCK_LEN: usize = C::BLOCK_LEN;
    const KEY_LEN: usize = C::KEY_LEN;

    fn new(_key: &[u8]) -> Result<Self> {
        unreachable!("built from a portable cipher")
    }

    fn encrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.0.encrypt_block(block)
    }

    fn decrypt_block(&self, block: &mut [u8]) -> Result<()> {
        self.0.decrypt_block(block)
    }
}

fn xor(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= *y;
    }
}

/// Doubling in GF(2^128), big-endian as CMAC and OCB write it.
fn dbl_be(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    let out = (v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 };
    out.to_be_bytes()
}

/// Multiplication by alpha, little-endian as IEEE 1619 writes it.
fn dbl_le(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_le_bytes(*b);
    let out = (v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 };
    out.to_le_bytes()
}

fn enc<C: BlockCipher>(c: &C, b: &[u8; 16]) -> [u8; 16] {
    let mut o = *b;
    c.encrypt_block(&mut o).unwrap();
    o
}

fn dec<C: BlockCipher>(c: &C, b: &[u8; 16]) -> [u8; 16] {
    let mut o = *b;
    c.decrypt_block(&mut o).unwrap();
    o
}

fn x16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| a[i] ^ b[i])
}

fn block_at(data: &[u8], i: usize) -> [u8; 16] {
    data[i * 16..i * 16 + 16].try_into().unwrap()
}

/// IEEE 1619 sections 5.3.2 and 5.4.2, one block at a time.
fn xts_ref<C: BlockCipher>(k1: &C, k2: &C, tweak: &[u8; 16], data: &mut [u8], decrypt: bool) {
    let one = |b: &[u8; 16], t: &[u8; 16]| {
        let x = x16(b, t);
        x16(&if decrypt { dec(k1, &x) } else { enc(k1, &x) }, t)
    };
    let mut t = enc(k2, tweak);
    let m = data.len() / 16;
    let r = data.len() % 16;
    let whole = if r == 0 { m } else { m - 1 };
    for i in 0..whole {
        let out = one(&block_at(data, i), &t);
        data[i * 16..i * 16 + 16].copy_from_slice(&out);
        t = dbl_le(&t);
    }
    if r != 0 {
        // The last whole block and the partial one, with stealing. Encrypting,
        // the whole block takes the earlier tweak; decrypting, the later.
        let (first, second) = if decrypt {
            (dbl_le(&t), t)
        } else {
            (t, dbl_le(&t))
        };
        let base = (m - 1) * 16;
        let cc = one(&block_at(data, m - 1), &first);
        let mut pp = [0u8; 16];
        pp[..r].copy_from_slice(&data[base + 16..]);
        pp[r..].copy_from_slice(&cc[r..]);
        data[base + 16..].copy_from_slice(&cc[..r]);
        let out = one(&pp, &second);
        data[base..base + 16].copy_from_slice(&out);
    }
}

/// SP 800-38A CBC, one block at a time.
fn cbc_ref<C: BlockCipher>(c: &C, iv: &[u8; 16], data: &mut [u8], decrypt: bool) {
    let mut prev = *iv;
    for i in 0..data.len() / 16 {
        let b = block_at(data, i);
        let out = if decrypt {
            let p = x16(&dec(c, &b), &prev);
            prev = b;
            p
        } else {
            prev = enc(c, &x16(&b, &prev));
            prev
        };
        data[i * 16..i * 16 + 16].copy_from_slice(&out);
    }
}

/// SP 800-38A CTR with the whole block as one big-endian counter.
fn ctr_ref<C: BlockCipher>(c: &C, iv: &[u8; 16], data: &mut [u8]) {
    let mut n = u128::from_be_bytes(*iv);
    for chunk in data.chunks_mut(16) {
        let ks = enc(c, &n.to_be_bytes());
        xor(chunk, &ks);
        n = n.wrapping_add(1);
    }
}

/// SP 800-38B CMAC, one block at a time.
fn cmac_ref<C: BlockCipher>(c: &C, data: &[u8]) -> [u8; 16] {
    let k1 = dbl_be(&enc(c, &[0u8; 16]));
    let k2 = dbl_be(&k1);
    let n = data.len().div_ceil(16).max(1);
    let mut x = [0u8; 16];
    for i in 0..n - 1 {
        x = enc(c, &x16(&x, &block_at(data, i)));
    }
    let tail = &data[(n - 1) * 16..];
    let mut last = [0u8; 16];
    last[..tail.len()].copy_from_slice(tail);
    let last = if tail.len() == 16 {
        x16(&last, &k1)
    } else {
        last[tail.len()] = 0x80;
        x16(&last, &k2)
    };
    enc(c, &x16(&x, &last))
}

/// RFC 7253 OCB with a 16-byte tag, one block at a time.
fn ocb_ref<C: BlockCipher>(
    c: &C,
    nonce: &[u8],
    aad: &[u8],
    data: &mut [u8],
    decrypt: bool,
) -> [u8; 16] {
    let l_star = enc(c, &[0u8; 16]);
    let l_dollar = dbl_be(&l_star);
    let l = |i: u64| {
        let mut v = dbl_be(&l_dollar);
        for _ in 0..i.trailing_zeros() {
            v = dbl_be(&v);
        }
        v
    };
    // HASH(K, A).
    let mut sum = [0u8; 16];
    let mut off = [0u8; 16];
    let full = aad.len() / 16;
    for i in 0..full {
        off = x16(&off, &l(i as u64 + 1));
        sum = x16(&sum, &enc(c, &x16(&block_at(aad, i), &off)));
    }
    if !aad.len().is_multiple_of(16) {
        off = x16(&off, &l_star);
        let mut b = [0u8; 16];
        b[..aad.len() % 16].copy_from_slice(&aad[full * 16..]);
        b[aad.len() % 16] = 0x80;
        sum = x16(&sum, &enc(c, &x16(&b, &off)));
    }
    // Offset_0 from the nonce (tag length 128, so the top bits are zero).
    let mut nb = [0u8; 16];
    nb[15 - nonce.len()] = 1;
    nb[16 - nonce.len()..].copy_from_slice(nonce);
    let bottom = (nb[15] & 0x3f) as u32;
    nb[15] &= 0xc0;
    let ktop = enc(c, &nb);
    let mut stretch = [0u8; 24];
    stretch[..16].copy_from_slice(&ktop);
    for i in 0..8 {
        stretch[16 + i] = ktop[i] ^ ktop[i + 1];
    }
    let wide = (
        u128::from_be_bytes(stretch[..16].try_into().unwrap()),
        u64::from_be_bytes(stretch[16..].try_into().unwrap()),
    );
    let mut offset = if bottom == 0 {
        wide.0
    } else {
        (wide.0 << bottom) | (u128::from(wide.1) >> (64 - bottom))
    }
    .to_be_bytes();
    let mut checksum = [0u8; 16];
    let m = data.len() / 16;
    for i in 0..m {
        offset = x16(&offset, &l(i as u64 + 1));
        let b = block_at(data, i);
        let out = if decrypt {
            x16(&dec(c, &x16(&b, &offset)), &offset)
        } else {
            x16(&enc(c, &x16(&b, &offset)), &offset)
        };
        checksum = x16(&checksum, if decrypt { &out } else { &b });
        data[i * 16..i * 16 + 16].copy_from_slice(&out);
    }
    let rest = data.len() % 16;
    if rest != 0 {
        offset = x16(&offset, &l_star);
        let pad = enc(c, &offset);
        let tail = &mut data[m * 16..];
        let mut p = [0u8; 16];
        if !decrypt {
            p[..rest].copy_from_slice(tail);
        }
        xor(tail, &pad);
        if decrypt {
            p[..rest].copy_from_slice(tail);
        }
        p[rest] = 0x80;
        checksum = x16(&checksum, &p);
    }
    x16(&enc(c, &x16(&x16(&checksum, &offset), &l_dollar)), &sum)
}

/// RFC 5297 S2V and CTR, on two portable ciphers.
fn siv_ref<C: BlockCipher>(mac: &C, ctr: &C, ads: &[&[u8]], data: &mut [u8]) -> [u8; 16] {
    let mut d = cmac_ref(mac, &[0u8; 16]);
    for ad in ads {
        d = x16(&dbl_be(&d), &cmac_ref(mac, ad));
    }
    let v = if data.len() >= 16 {
        let mut t = data.to_vec();
        let n = t.len();
        xor(&mut t[n - 16..], &d);
        cmac_ref(mac, &t)
    } else {
        let mut p = [0u8; 16];
        p[..data.len()].copy_from_slice(data);
        p[data.len()] = 0x80;
        cmac_ref(mac, &x16(&dbl_be(&d), &p))
    };
    let mut q = v;
    q[8] &= 0x7f;
    q[12] &= 0x7f;
    ctr_ref(ctr, &q, data);
    v
}

/// RFC 8452 AES-GCM-SIV sealing, one block at a time, POLYVAL by the field
/// arithmetic of `polyval`'s tests rather than through GHASH.
fn gcm_siv_ref<C: BlockCipher>(
    key: &[u8],
    new_portable: fn(&[u8]) -> C,
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let kc = new_portable(key);
    let take = |i: u32| {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&i.to_le_bytes());
        b[4..].copy_from_slice(nonce);
        enc(&kc, &b)
    };
    let mut auth = [0u8; 16];
    auth[..8].copy_from_slice(&take(0)[..8]);
    auth[8..].copy_from_slice(&take(1)[..8]);
    let mut ek = vec![0u8; key.len()];
    for (i, chunk) in ek.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&take(2 + i as u32)[..8]);
    }
    let mc = new_portable(&ek);
    let mut acc = [0u8; 16];
    let mut absorb = |bytes: &[u8]| {
        for chunk in bytes.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            acc = crate::polyval::reference_mul(&x16(&acc, &b), &auth);
        }
    };
    absorb(aad);
    absorb(data);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64 * 8).to_le_bytes());
    lens[8..].copy_from_slice(&(data.len() as u64 * 8).to_le_bytes());
    absorb(&lens);
    let mut s = acc;
    for i in 0..12 {
        s[i] ^= nonce[i];
    }
    s[15] &= 0x7f;
    let tag = enc(&mc, &s);
    let mut ctr = tag;
    ctr[15] |= 0x80;
    for chunk in data.chunks_mut(16) {
        xor(chunk, &enc(&mc, &ctr));
        let n = u32::from_le_bytes(ctr[..4].try_into().unwrap()).wrapping_add(1);
        ctr[..4].copy_from_slice(&n.to_le_bytes());
    }
    tag
}

fn p128(k: &[u8]) -> Aes128 {
    Aes128::new_portable(k).unwrap()
}
fn p192(k: &[u8]) -> Aes192 {
    Aes192::new_portable(k).unwrap()
}
fn p256(k: &[u8]) -> Aes256 {
    Aes256::new_portable(k).unwrap()
}

#[test]
fn xts_matches_the_reference() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for len in lengths().filter(|&n| n >= 16) {
        let tweak = rng.block();
        let msg = rng.bytes(len);
        for wide in [false, true] {
            let half = if wide { 32 } else { 16 };
            let key = rng.bytes(2 * half);
            let mut want = msg.clone();
            let mut got = msg.clone();
            if wide {
                let (k1, k2) = (p256(&key[..32]), p256(&key[32..]));
                xts_ref(&k1, &k2, &tweak, &mut want, false);
                let x = crate::Aes256Xts::new(&key).unwrap();
                x.encrypt(&tweak, &mut got).unwrap();
                assert_eq!(got, want, "aes-256-xts encrypt, {len} B");
                x.decrypt(&tweak, &mut got).unwrap();
            } else {
                let (k1, k2) = (p128(&key[..16]), p128(&key[16..]));
                xts_ref(&k1, &k2, &tweak, &mut want, false);
                let x = crate::Aes128Xts::new(&key).unwrap();
                x.encrypt(&tweak, &mut got).unwrap();
                assert_eq!(got, want, "aes-128-xts encrypt, {len} B");
                x.decrypt(&tweak, &mut got).unwrap();
            }
            assert_eq!(got, msg, "xts decrypt, {len} B, wide {wide}");
            // And the reference's decryption of the library's ciphertext.
            if !wide {
                let (k1, k2) = (p128(&key[..16]), p128(&key[16..]));
                xts_ref(&k1, &k2, &tweak, &mut want, true);
                assert_eq!(want, msg, "reference xts decrypt, {len} B");
            }
        }
    }
}

#[test]
fn cbc_and_ctr_match_the_reference() {
    let mut rng = Rng(0xfeed_face_cafe_beef);
    for len in lengths() {
        let iv = rng.block();
        let msg = rng.bytes(len);
        let k = rng.bytes(32);
        let fast = <Aes256 as BlockCipher>::new(&k).unwrap();
        let slow = p256(&k);

        let mut want = msg.clone();
        let mut got = msg.clone();
        ctr_ref(&slow, &iv, &mut want);
        crate::modes::ctr_xor(&fast, &iv, &mut got).unwrap();
        assert_eq!(got, want, "ctr, {len} B");

        // A counter that carries out of its low 32 and 64 bits mid-message.
        let mut high = iv;
        high[8..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd]);
        let mut want = msg.clone();
        let mut got = msg.clone();
        ctr_ref(&slow, &high, &mut want);
        crate::modes::ctr_xor(&fast, &high, &mut got).unwrap();
        assert_eq!(got, want, "ctr across a carry, {len} B");

        // Carries out of the low 64 bits inside a later 512-byte group, and
        // exactly on a group boundary: the VAES kernel steps only the low
        // half, so these are where it hands over.
        for before in [100u64, 64, 32, 31, 33] {
            let mut iv = high;
            iv[8..].copy_from_slice(&(0u64.wrapping_sub(before)).to_be_bytes());
            let mut want = msg.clone();
            let mut got = msg.clone();
            ctr_ref(&slow, &iv, &mut want);
            crate::modes::ctr_xor(&fast, &iv, &mut got).unwrap();
            assert_eq!(got, want, "ctr carrying after {before} blocks, {len} B");
        }

        if len % 16 == 0 {
            let mut want = msg.clone();
            let mut got = msg.clone();
            cbc_ref(&slow, &iv, &mut want, false);
            crate::modes::cbc_encrypt(&fast, &iv, &mut got).unwrap();
            assert_eq!(got, want, "cbc encrypt, {len} B");
            cbc_ref(&slow, &iv, &mut want, true);
            crate::modes::cbc_decrypt(&fast, &iv, &mut got).unwrap();
            assert_eq!(got, msg, "cbc decrypt, {len} B");
            assert_eq!(want, msg, "reference cbc decrypt, {len} B");
        }
    }
}

#[test]
fn cmac_chain_matches_the_reference() {
    // CMAC itself lives in ic-mac; its chain, `cbc_mac_blocks`, is here.
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    for len in (0..=50).map(|n| n * 16) {
        let k = rng.bytes(16);
        let msg = rng.bytes(len);
        let start = rng.block();
        let mut want = start;
        for i in 0..len / 16 {
            want = enc(&p128(&k), &x16(&want, &block_at(&msg, i)));
        }
        let mut got = start;
        <Aes128 as BlockCipher>::new(&k)
            .unwrap()
            .cbc_mac_blocks(&mut got, &msg)
            .unwrap();
        assert_eq!(got, want, "cbc-mac chain, {len} B");
    }
}

#[test]
fn ocb3_matches_the_reference() {
    let mut rng = Rng(0x0cb3_0cb3_0cb3_0cb3);
    for len in lengths() {
        let nonce = rng.bytes(1 + (len % 15));
        let aad = rng.bytes(len % 37);
        let msg = rng.bytes(len);
        let k = rng.bytes(24);
        let mut want = msg.clone();
        let want_tag = ocb_ref(&p192(&k), &nonce, &aad, &mut want, false);
        let o = crate::Aes192Ocb3::new(&k).unwrap();
        let mut got = msg.clone();
        let mut tag = [0u8; 16];
        o.seal_detached(&nonce, &aad, &mut got, &mut tag).unwrap();
        assert_eq!(got, want, "ocb3 ciphertext, {len} B");
        assert_eq!(tag, want_tag, "ocb3 tag, {len} B");
        o.open_detached(&nonce, &aad, &mut got, &tag).unwrap();
        assert_eq!(got, msg, "ocb3 open, {len} B");
        let check = ocb_ref(&p192(&k), &nonce, &aad, &mut want, true);
        assert_eq!(
            (want, check),
            (msg.clone(), want_tag),
            "reference ocb3 open, {len} B"
        );
    }
}

#[test]
fn ccm_matches_the_one_block_path() {
    let mut rng = Rng(0x0ccc_0ccc_0ccc_0ccc);
    for len in lengths() {
        let nonce = rng.bytes(7 + len % 7);
        let aad = rng.bytes(len % 41);
        let msg = rng.bytes(len);
        let k = rng.bytes(16);
        let mut want = msg.clone();
        let mut want_tag = [0u8; 16];
        crate::ccm::ccm_seal(&OneBlock(p128(&k)), &nonce, &aad, &mut want, &mut want_tag).unwrap();
        let c = crate::Aes128Ccm::new(&k).unwrap();
        let mut got = msg.clone();
        let mut tag = [0u8; 16];
        c.seal_detached(&nonce, &aad, &mut got, &mut tag).unwrap();
        assert_eq!((&got, tag), (&want, want_tag), "ccm, {len} B");
        c.open_detached(&nonce, &aad, &mut got, &tag).unwrap();
        assert_eq!(got, msg, "ccm open, {len} B");
    }
}

#[test]
fn siv_matches_the_reference() {
    let mut rng = Rng(0x0517_0517_0517_0517);
    for len in lengths() {
        let ad1 = rng.bytes(len % 23);
        let ad2 = rng.bytes(16);
        let ads: [&[u8]; 2] = [&ad1, &ad2];
        let msg = rng.bytes(len);
        let k = rng.bytes(64);
        let mut want = msg.clone();
        let want_tag = siv_ref(&p256(&k[..32]), &p256(&k[32..]), &ads, &mut want);
        let s = crate::AesSiv512::new(&k).unwrap();
        let mut got = msg.clone();
        let mut tag = [0u8; 16];
        s.seal_ads(&ads, &mut got, &mut tag).unwrap();
        assert_eq!((&got, tag), (&want, want_tag), "aes-siv, {len} B");
        s.open_ads(&ads, &mut got, &tag).unwrap();
        assert_eq!(got, msg, "aes-siv open, {len} B");
    }
}

#[test]
fn gcm_siv_matches_the_reference() {
    let mut rng = Rng(0x06c3_5117_06c3_5117);
    for len in lengths() {
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let aad = rng.bytes(len % 53);
        let msg = rng.bytes(len);
        for wide in [false, true] {
            let k = rng.bytes(if wide { 32 } else { 16 });
            let mut want = msg.clone();
            let mut got = msg.clone();
            let mut tag = [0u8; 16];
            let want_tag = if wide {
                let c = crate::Aes256GcmSiv::new(&k).unwrap();
                c.seal_detached(&nonce, &aad, &mut got, &mut tag).unwrap();
                gcm_siv_ref(&k, p256, &nonce, &aad, &mut want)
            } else {
                let c = crate::Aes128GcmSiv::new(&k).unwrap();
                c.seal_detached(&nonce, &aad, &mut got, &mut tag).unwrap();
                gcm_siv_ref(&k, p128, &nonce, &aad, &mut want)
            };
            assert_eq!(
                (&got, tag),
                (&want, want_tag),
                "gcm-siv, {len} B, wide {wide}"
            );
        }
    }
}

#[test]
fn polyval_matches_the_field_arithmetic_at_every_length() {
    let mut rng = Rng(0x9017_7a19_9017_7a19);
    for len in lengths() {
        let h = rng.block();
        let data = rng.bytes(len);
        let mut want = [0u8; 16];
        for chunk in data.chunks(16) {
            let mut b = [0u8; 16];
            b[..chunk.len()].copy_from_slice(chunk);
            want = crate::polyval::reference_mul(&x16(&want, &b), &h);
        }
        // The active backend (PCLMULQDQ where present) and the portable one,
        // each in two pieces split on a block boundary, as AES-GCM-SIV feeds
        // it, and block by block.
        let split = (len / 3) / 16 * 16;
        for (name, mut p) in [
            ("active", Polyval::new(h)),
            ("portable", Polyval::new_portable(h)),
        ] {
            p.update_padded(&data[..split]);
            p.update_padded(&data[split..]);
            assert_eq!(p.finish(), want, "polyval {name}, {len} B");
        }
        let mut p = Polyval::new(h);
        for chunk in data.chunks(16) {
            p.update_padded(chunk);
        }
        assert_eq!(p.finish(), want, "polyval block by block, {len} B");
    }
}

/// The paths a CPU with AES-NI never takes, run here on the portable backend
/// against the same references: the batched fallbacks for XTS, CBC, CTR, the
/// CBC-MAC chain, OCB's whole blocks and AES-GCM-SIV's counter.
#[test]
fn portable_backend_paths_match_the_reference() {
    let mut rng = Rng(0x0b5e_55ed_0b5e_55ed);
    for len in lengths() {
        let iv = rng.block();
        let msg = rng.bytes(len);
        let k = rng.bytes(32);
        let slow = p256(&k);
        let fast = <Aes256 as BlockCipher>::new(&k).unwrap();

        let mut want = msg.clone();
        let mut got = msg.clone();
        ctr_ref(&OneBlock(p256(&k)), &iv, &mut want);
        crate::modes::ctr_xor(&slow, &iv, &mut got).unwrap();
        assert_eq!(got, want, "portable ctr, {len} B");

        // AES-GCM-SIV's counter, first word little-endian, from near a wrap.
        let mut c0 = iv;
        c0[..4].copy_from_slice(&[0xfd, 0xff, 0xff, 0xff]);
        let (mut ca, mut cb) = (c0, c0);
        let mut a = msg.clone();
        let mut b = msg.clone();
        slow.ctr_le32_xor(&mut ca, &mut a).unwrap();
        fast.ctr_le32_xor(&mut cb, &mut b).unwrap();
        let mut want = msg.clone();
        let mut c = c0;
        for chunk in want.chunks_mut(16) {
            let ks = enc(&slow, &c);
            for (d, s) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= s;
            }
            let n = u32::from_le_bytes(c[..4].try_into().unwrap()).wrapping_add(1);
            c[..4].copy_from_slice(&n.to_le_bytes());
        }
        assert_eq!((&a, ca), (&want, c), "portable le32 ctr, {len} B");
        assert_eq!((&b, cb), (&want, c), "active le32 ctr, {len} B");

        if len % 16 == 0 {
            let mut want = msg.clone();
            let mut got = msg.clone();
            cbc_ref(&OneBlock(p256(&k)), &iv, &mut want, false);
            crate::modes::cbc_encrypt(&slow, &iv, &mut got).unwrap();
            assert_eq!(got, want, "portable cbc encrypt, {len} B");
            crate::modes::cbc_decrypt(&slow, &iv, &mut got).unwrap();
            assert_eq!(got, msg, "portable cbc decrypt, {len} B");

            let mut want = iv;
            for i in 0..len / 16 {
                want = enc(&slow, &x16(&want, &block_at(&msg, i)));
            }
            let mut got = iv;
            slow.cbc_mac_blocks(&mut got, &msg).unwrap();
            assert_eq!(got, want, "portable cbc-mac chain, {len} B");
        }

        if len >= 16 {
            let k2 = rng.bytes(16);
            let k1 = &k[..16];
            let mut want = msg.clone();
            xts_ref(&p128(k1), &p128(&k2), &iv, &mut want, false);
            let mut got = msg.clone();
            crate::xts::crypt(&p128(k1), &p128(&k2), &iv, &mut got, false).unwrap();
            assert_eq!(got, want, "portable xts encrypt, {len} B");
            crate::xts::crypt(&p128(k1), &p128(&k2), &iv, &mut got, true).unwrap();
            assert_eq!(got, msg, "portable xts decrypt, {len} B");
        }

        let nonce = rng.bytes(1 + (len % 15));
        let aad = rng.bytes(len % 41);
        let mut want = msg.clone();
        let want_tag = ocb_ref(&p128(&k[..16]), &nonce, &aad, &mut want, false);
        let o = crate::ocb3::Ocb::with_cipher(p128(&k[..16])).unwrap();
        let mut got = msg.clone();
        let mut tag = [0u8; 16];
        o.seal(&nonce, &aad, &mut got, &mut tag).unwrap();
        assert_eq!(
            (&got, tag),
            (&want, want_tag),
            "portable ocb3 seal, {len} B"
        );
        o.open("ocb", &nonce, &aad, &mut got, &tag).unwrap();
        assert_eq!(got, msg, "portable ocb3 open, {len} B");
    }
}
