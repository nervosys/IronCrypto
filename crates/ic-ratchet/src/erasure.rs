//! The ML-KEM Braid's erasure code: systematic Reed-Solomon over GF(2^16).
//!
//! The Braid specification (revision 1, sections 1.3, 2.2 and 3.5) leaves the
//! code as a parameter and recommends Reed-Solomon over GF(2^16). This is that
//! code, defined here because the specification does not fix one:
//!
//! - a message of `L` bytes is zero-padded to `k = ceil(L / 64)` chunks of 64
//!   bytes, each read as 32 big-endian GF(2^16) symbols;
//! - column `c` of the chunks defines the polynomial `P_c` of degree below `k`
//!   with `P_c(i) = chunk_i[c]` for `i < k`;
//! - codeword `j` is `(j, P_0(j), ..., P_31(j))`, so codewords `0..k` are the
//!   chunks themselves (systematic) and later ones are evaluations found by
//!   Lagrange interpolation;
//! - the encoder emits `j = 0, 1, 2, ...` modulo 65536, and any `k` distinct
//!   codewords reconstruct the message.
//!
//! The field is `GF(2)[x] / (x^16 + x^12 + x^3 + x + 1)`. Everything coded here
//! is public (KEM keys, ciphertexts and their MACs), and travels inside the
//! encrypted, authenticated ratchet header, so the arithmetic need not be
//! constant time; it is branch-free anyway.

use alloc::vec::Vec;
use ic_core::{ensure, Result};

/// Bytes of message per codeword.
pub const CHUNK_LEN: usize = 64;
const SYMBOLS: usize = CHUNK_LEN / 2;
const POLY: u32 = 0x1_100b;

/// One codeword: its index and 64 bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Chunk {
    pub(crate) index: u16,
    pub(crate) data: [u8; CHUNK_LEN],
}

/// Multiplication in GF(2^16).
pub(crate) fn mul(a: u16, b: u16) -> u16 {
    let mut acc: u32 = 0;
    let a = a as u32;
    for i in 0..16 {
        acc ^= (a << i) & (0u32.wrapping_sub(((b >> i) & 1) as u32));
    }
    for i in (16..31).rev() {
        acc ^= (POLY << (i - 16)) & (0u32.wrapping_sub((acc >> i) & 1));
    }
    acc as u16
}

/// The inverse in GF(2^16): `a^(2^16 - 2)`. Zero maps to zero.
pub(crate) fn inv(a: u16) -> u16 {
    // 2^16 - 2 = 0b1111_1111_1111_1110
    let mut result: u16 = 1;
    let mut base = a;
    let mut e: u32 = 0xfffe;
    while e != 0 {
        if e & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    result
}

fn symbol(chunk: &[u8; CHUNK_LEN], c: usize) -> u16 {
    u16::from_be_bytes([chunk[2 * c], chunk[2 * c + 1]])
}

/// Lagrange weights for evaluating at `x` the polynomial through the points
/// `xs`: `w_p = prod_{q != p} (x - x_q) / (x_p - x_q)`. The points are
/// distinct and `x` is none of them.
fn weights(xs: &[u16], x: u16) -> Vec<u16> {
    xs.iter()
        .enumerate()
        .map(|(p, &xp)| {
            let mut num: u16 = 1;
            let mut den: u16 = 1;
            for (q, &xq) in xs.iter().enumerate() {
                if q != p {
                    num = mul(num, x ^ xq);
                    den = mul(den, xp ^ xq);
                }
            }
            mul(num, inv(den))
        })
        .collect()
}

/// The codeword at `x` of the polynomials through `points`.
fn evaluate(points: &[(u16, [u8; CHUNK_LEN])], x: u16) -> [u8; CHUNK_LEN] {
    if let Some((_, data)) = points.iter().find(|(i, _)| *i == x) {
        return *data;
    }
    let xs: Vec<u16> = points.iter().map(|(i, _)| *i).collect();
    let w = weights(&xs, x);
    let mut out = [0u8; CHUNK_LEN];
    for c in 0..SYMBOLS {
        let mut acc: u16 = 0;
        for (p, (_, data)) in points.iter().enumerate() {
            acc ^= mul(w[p], symbol(data, c));
        }
        out[2 * c..2 * c + 2].copy_from_slice(&acc.to_be_bytes());
    }
    out
}

fn chunk_count(len: usize) -> usize {
    len.div_ceil(CHUNK_LEN).max(1)
}

/// A stream of codewords for one message.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Encoder {
    data: Vec<[u8; CHUNK_LEN]>,
    next: u16,
}

impl Encoder {
    /// Encode `message`, which must fit in 65536 chunks (every message here
    /// is under 2 KiB).
    pub(crate) fn new(message: &[u8]) -> Self {
        let data = (0..chunk_count(message.len()))
            .map(|i| {
                let mut c = [0u8; CHUNK_LEN];
                let start = i * CHUNK_LEN;
                let end = message.len().min(start + CHUNK_LEN);
                c[..end - start].copy_from_slice(&message[start..end]);
                c
            })
            .collect();
        Self { data, next: 0 }
    }

    /// The next codeword; after 65536 the indices repeat (section 3.5).
    pub(crate) fn next_chunk(&mut self) -> Chunk {
        let index = self.next;
        self.next = self.next.wrapping_add(1);
        let points: Vec<(u16, [u8; CHUNK_LEN])> = self
            .data
            .iter()
            .enumerate()
            .map(|(i, d)| (i as u16, *d))
            .collect();
        Chunk {
            index,
            data: evaluate(&points, index),
        }
    }

    pub(crate) fn encode_state(&self, w: &mut crate::wire::Writer) {
        w.u32(self.data.len() as u32);
        for d in &self.data {
            w.raw(d);
        }
        w.u16(self.next);
    }

    pub(crate) fn decode_state(r: &mut crate::wire::Reader<'_>) -> Result<Self> {
        let n = r.count(CHUNK_LEN)?;
        ensure!(
            (1..=65536).contains(&n),
            MalformedEncoding,
            "ic-ratchet: encoder size"
        );
        let mut data = Vec::with_capacity(n);
        for _ in 0..n {
            data.push(r.array()?);
        }
        Ok(Self {
            data,
            next: r.u16()?,
        })
    }
}

/// Collects codewords of one message until it can be reconstructed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Decoder {
    len: usize,
    received: Vec<(u16, [u8; CHUNK_LEN])>,
}

impl Decoder {
    /// A decoder for a message of exactly `len` bytes.
    pub(crate) fn new(len: usize) -> Self {
        Self {
            len,
            received: Vec::new(),
        }
    }

    fn k(&self) -> usize {
        chunk_count(self.len)
    }

    /// Add a codeword. A repeated index, or any codeword once `k` are held,
    /// is ignored.
    pub(crate) fn add_chunk(&mut self, chunk: &Chunk) {
        if self.received.len() >= self.k() || self.received.iter().any(|(i, _)| *i == chunk.index) {
            return;
        }
        self.received.push((chunk.index, chunk.data));
    }

    pub(crate) fn has_message(&self) -> bool {
        self.received.len() >= self.k()
    }

    /// The message, once [`Self::has_message`] holds.
    pub(crate) fn message(&self) -> Option<Vec<u8>> {
        if !self.has_message() {
            return None;
        }
        let k = self.k();
        let mut out = Vec::with_capacity(k * CHUNK_LEN);
        for i in 0..k {
            out.extend_from_slice(&evaluate(&self.received, i as u16));
        }
        out.truncate(self.len);
        Some(out)
    }

    pub(crate) fn encode_state(&self, w: &mut crate::wire::Writer) {
        w.u32(self.len as u32).u32(self.received.len() as u32);
        for (i, d) in &self.received {
            w.u16(*i).raw(d);
        }
    }

    pub(crate) fn decode_state(
        r: &mut crate::wire::Reader<'_>,
        expected_len: usize,
    ) -> Result<Self> {
        let len = r.u32()? as usize;
        ensure!(
            len == expected_len,
            MalformedEncoding,
            "ic-ratchet: decoder size"
        );
        let n = r.count(2 + CHUNK_LEN)?;
        let mut d = Self::new(len);
        ensure!(n <= d.k(), MalformedEncoding, "ic-ratchet: decoder count");
        for _ in 0..n {
            let index = r.u16()?;
            let data = r.array()?;
            ensure!(
                !d.received.iter().any(|(i, _)| *i == index),
                MalformedEncoding,
                "ic-ratchet: decoder repeats an index"
            );
            d.received.push((index, data));
        }
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GF(2^16) is a field under this polynomial: every nonzero element times
    /// its inverse is one. That fails for some element if the polynomial is
    /// reducible, so this checks the choice, not just the code.
    #[test]
    fn every_nonzero_element_has_an_inverse() {
        for a in 1..=u16::MAX {
            assert_eq!(mul(a, inv(a)), 1, "{a:#x}");
        }
        assert_eq!(mul(0x1234, 0), 0);
        assert_eq!(mul(1, 0xbeef), 0xbeef);
        // x * x^15 = x^16 = x^12 + x^3 + x + 1
        assert_eq!(mul(2, 0x8000), 0x100b);
    }

    #[test]
    fn multiplication_is_commutative_and_distributive() {
        let mut s: u32 = 1;
        let mut next = || {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (s >> 8) as u16
        };
        for _ in 0..2000 {
            let (a, b, c) = (next(), next(), next());
            assert_eq!(mul(a, b), mul(b, a));
            assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
            assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
        }
    }

    /// Any `k` distinct codewords reconstruct the message, in any order, with
    /// any duplicates; fewer do not.
    #[test]
    fn any_k_codewords_decode() {
        for len in [1usize, 63, 64, 65, 96, 192, 1408, 1536] {
            let message: Vec<u8> = (0..len).map(|i| (i * 31 + len) as u8).collect();
            let mut enc = Encoder::new(&message);
            let k = chunk_count(len);
            let stream: Vec<Chunk> = (0..3 * k + 5).map(|_| enc.next_chunk()).collect();
            assert_eq!(
                stream[0].data[..len.min(64)],
                message[..len.min(64)],
                "systematic"
            );
            // Take every third codeword starting at an offset, so most data
            // chunks are missing, then the first k distinct.
            for offset in 0..3 {
                let mut dec = Decoder::new(len);
                let picks: Vec<&Chunk> = stream.iter().skip(offset).step_by(3).collect();
                for (n, c) in picks.iter().enumerate() {
                    assert_eq!(dec.has_message(), n >= k);
                    dec.add_chunk(c);
                    dec.add_chunk(c); // a duplicate changes nothing
                }
                assert_eq!(dec.message().unwrap(), message, "len {len} offset {offset}");
            }
            let mut dec = Decoder::new(len);
            for c in stream.iter().rev().take(k - 1) {
                dec.add_chunk(c);
            }
            assert!(dec.message().is_none());
        }
    }

    #[test]
    fn indices_wrap_after_65536() {
        let mut enc = Encoder::new(&[1, 2, 3]);
        let first = enc.next_chunk();
        enc.next = u16::MAX;
        let _ = enc.next_chunk();
        assert_eq!(enc.next_chunk(), first);
    }
}
