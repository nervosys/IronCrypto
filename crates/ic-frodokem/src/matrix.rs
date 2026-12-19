//! The FrodoPKE arithmetic, from draft-longa-cfrg-frodokem-03, cited now as
//! -04, whose sections and pseudocode are the same; one body for every
//! parameter set, `n` being the const parameter `N`.
//!
//! Section numbers below are the draft's. Every matrix entry is held in a
//! `u16` with wrapping arithmetic, which is Z_(2^16). For FrodoKEM-976 and
//! -1344, q = 2^16 and that is exactly Z_q. For FrodoKEM-640, q = 2^15: the
//! arithmetic is still done modulo 2^16, which gives the same result modulo
//! 2^15, and an entry is reduced, by dropping its top bit, only where its
//! value modulo q is read: [`pack8`], [`unpack8`], `verify` and `dc`.
//!
//! The public matrix `A` is `n x n`, 3.6 MB as `u16` for n = 1344. It is
//! never held: [`MatrixA`] generates it a few rows at a time (section 6.7
//! generates it row by row in any case) and each multiplication consumes
//! those rows before the next are made. The matrices that are held are the
//! `8 x n` ones: the secret `S` or `S'`, kept as one byte per entry (every
//! sample lies in [-12, 12]), and the product being accumulated.

use crate::params::{LEN_A, NBAR};
use ic_core::traits::internal::Xof;
use ic_core::traits::BlockCipher;
use ic_core::{Result, Zeroize};
use ic_hash::{KeccakX4, Shake128};

use ic_core::ct::value_barrier;

/// An `nbar x n` matrix, row-major, wiped as a whole by `Zeroizing`.
pub(crate) struct Mat<T, const N: usize>(pub(crate) [[T; N]; NBAR]);

impl<T: Copy + Default, const N: usize> Mat<T, N> {
    /// All zero.
    pub(crate) fn zero() -> Self {
        Self([[T::default(); N]; NBAR])
    }
}

impl<const N: usize> Zeroize for Mat<u8, N> {
    fn zeroize(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

impl<const N: usize> Zeroize for Mat<u16, N> {
    fn zeroize(&mut self) {
        self.0.as_flattened_mut().zeroize();
    }
}

/// `Sample(r)`, section 6.5, with the set's table `t_chi` (`d + 1`
/// entries): one value of the error distribution, as an element of
/// Z_(2^16).
///
/// Inversion sampling through the whole of `T_chi`, with no branch and no
/// table index that depends on `r`: `t > T_chi(i)` is the borrow out of
/// `T_chi(i) - t`, both being below 2^15, and the sign is applied as
/// `(e ^ -s) + s`. The loop's length is the table's, fixed by the parameter
/// set. The barriers stop the compiler rebuilding either step as a branch,
/// as it did for ML-KEM's compression on Cortex-M0 (docs/CONSTANT_TIME.md).
/// They are register-only barriers: `black_box` here stored the random
/// word, each comparison and the sign to the stack, where the last of each
/// outlived the call (docs/CONSTANT_TIME.md, "Register-only barriers in
/// RSA, ML-KEM and FrodoKEM").
#[inline]
pub fn sample(t_chi: &[u16], r: u16) -> u16 {
    let t = value_barrier(r) >> 1;
    let mut e: u16 = 0;
    for &bound in t_chi.iter().take(t_chi.len().saturating_sub(1)) {
        e = e.wrapping_add(value_barrier(bound.wrapping_sub(t)) >> 15);
    }
    let sign = value_barrier(r & 1);
    (e ^ sign.wrapping_neg()).wrapping_add(sign)
}

/// A one-byte entry of `S` or `S'` back in Z_(2^16): sign extension.
#[inline]
fn widen(s: u8) -> u16 {
    s as i8 as i16 as u16
}

/// `2^D - 1`, the mask that reduces an entry modulo q.
#[inline]
pub(crate) const fn q_mask(d: u32) -> u16 {
    ((1u32 << d) - 1) as u16
}

/// `dc(c)`, section 6.3: the `B` most significant bits of `c` modulo q,
/// rounded, `round(c * 2^B / q) mod 2^B`. Arithmetic only; the addition
/// wraps mod 2^16, and the bits of `c` at and above `D` are shifted to
/// positions the final mask clears, so neither changes the result mod 2^B.
#[inline]
pub fn decode_coeff(d: u32, b: u32, c: u16) -> u8 {
    ((c.wrapping_add(1 << (d - b - 1)) >> (d - b)) & ((1 << b) - 1)) as u8
}

/// `ec(val)`, section 6.3: `val * q / 2^B`, of the low `B` bits of `val`.
#[inline]
fn encode_coeff(d: u32, b: u32, val: u32) -> u16 {
    ((val & ((1 << b) - 1)) << (d - b)) as u16
}

/// `Encode(u)`, section 6.3: `nbar x nbar` entries of `B` bits each, taken
/// from `u` in the little-endian bit order of section 6.1, row by row. A row
/// of eight entries is `8B` bits, `B` whole bytes, read as one
/// little-endian integer whose lowest `B` bits are the row's first entry.
pub(crate) fn encode(d: u32, b: u32, mu: &[u8], out: &mut [u16; NBAR * NBAR]) {
    for (row, bytes) in out.chunks_exact_mut(NBAR).zip(mu.chunks_exact(b as usize)) {
        let mut word = [0u8; 4];
        word[..bytes.len()].copy_from_slice(bytes);
        let x = u32::from_le_bytes(word);
        for (k, e) in row.iter_mut().enumerate() {
            *e = encode_coeff(d, b, x >> (b * k as u32));
        }
        word.zeroize();
    }
}

/// `Decode(M)`, section 6.3: the inverse of [`encode`] on a noisy matrix.
pub(crate) fn decode(d: u32, b: u32, m: &[u16; NBAR * NBAR], mu: &mut [u8]) {
    for (bytes, row) in mu.chunks_exact_mut(b as usize).zip(m.chunks_exact(NBAR)) {
        let mut x = 0u32;
        for (k, c) in row.iter().enumerate() {
            x |= u32::from(decode_coeff(d, b, *c)) << (b * k as u32);
        }
        let mut word = x.to_le_bytes();
        bytes.copy_from_slice(&word[..bytes.len()]);
        word.zeroize();
    }
}

/// `Pack` of eight entries, section 6.4 with the bit order of section 6.2:
/// each entry modulo q as `D` bits, most significant first, the bits filling
/// each byte from its most significant end. Eight entries are `8D` bits, `D`
/// whole bytes. The entries are shifted into a 32-bit accumulator and a byte
/// taken from its top whenever eight bits are waiting; the loop's shape
/// depends only on `D`, never on the values. No `u128`: on the 32-bit
/// targets that would be multi-word shifts.
#[inline]
pub(crate) fn pack8(d: u32, entries: &[u16], out: &mut [u8]) {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut bytes = out.iter_mut();
    for c in entries {
        acc = (acc << d) | u32::from(*c & q_mask(d));
        bits += d;
        while bits >= 8 {
            bits -= 8;
            if let Some(byte) = bytes.next() {
                *byte = (acc >> bits) as u8;
            }
        }
    }
}

/// `Unpack` of eight entries: the inverse of [`pack8`], from `D` bytes.
///
/// Decapsulation compares the received ciphertext with its re-encryption
/// through this, so it is written to compile to straight-line code: entry
/// `k` is the `D` bits starting at bit `kD`, read from the three bytes that
/// hold them (`D + 7 <= 24`), a byte past the end reading as zero. Always
/// inlined, and called only with `D` a constant (the parameter set's), so
/// every index and shift is a constant and the bounds checks fold away;
/// `scripts/check-ct.py` reads the result in `ct_frodo_verify_select` and
/// `_640`.
#[inline(always)]
pub(crate) fn unpack8(d: u32, bytes: &[u8]) -> [u16; 8] {
    let byte = |i: usize| u32::from(bytes.get(i).copied().unwrap_or(0));
    let mut out = [0u16; 8];
    for (k, e) in out.iter_mut().enumerate() {
        let start = k as u32 * d;
        let i = (start >> 3) as usize;
        let window = (byte(i) << 16) | (byte(i + 1) << 8) | byte(i + 2);
        let shift = 24u32.wrapping_sub(d + (start & 7)) & 31;
        *e = (window >> shift) as u16 & q_mask(d);
    }
    out
}

/// `Pack` of a whole matrix held row-major, eight entries to `D` bytes.
pub(crate) fn pack(d: u32, m: &[u16], out: &mut [u8]) {
    for (dst, group) in out.chunks_exact_mut(d as usize).zip(m.chunks_exact(8)) {
        pack8(d, group, dst);
    }
}

/// A 16-bit string from a SHAKE output, little-endian (section 6.1).
#[inline]
fn le16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// The `r^(i)` stream of sections 7.1.1, 7.2 and 7.3: SHAKE over a domain
/// byte and `seedSE`, read 16 bits at a time, each sampled with the set's
/// table.
pub(crate) struct NoiseStream {
    reader: ic_hash::XofReader,
    t_chi: &'static [u16],
}

impl NoiseStream {
    /// `SHAKE(domain || seed_se, ...)`, SHAKE256 or SHAKE128 as the set
    /// hashes (Table 1).
    pub(crate) fn new(shake256: bool, t_chi: &'static [u16], domain: u8, seed_se: &[u8]) -> Self {
        let reader = if shake256 {
            let mut x = ic_hash::Shake256::default();
            Xof::update(&mut x, &[domain]);
            Xof::update(&mut x, seed_se);
            x.finalize_reader()
        } else {
            let mut x = Shake128::default();
            Xof::update(&mut x, &[domain]);
            Xof::update(&mut x, seed_se);
            x.finalize_reader()
        };
        Self { reader, t_chi }
    }

    /// The next `out.len()` samples, each in its one-byte form: the low
    /// byte of the value in Z_(2^16), which is the sample as an `i8`.
    pub(crate) fn sample_small(&mut self, out: &mut [u8]) {
        let mut buf = [0u8; 2 * 64];
        for chunk in out.chunks_mut(64) {
            let bytes = &mut buf[..2 * chunk.len()];
            self.reader.read_unchecked(bytes);
            for (s, r) in chunk.iter_mut().zip(bytes.chunks_exact(2)) {
                *s = sample(self.t_chi, le16(r)) as u8;
            }
        }
        buf.zeroize();
    }

    /// The next `out.len()` samples, added to `out` in Z_(2^16).
    pub(crate) fn add_samples(&mut self, out: &mut [u16]) {
        let mut buf = [0u8; 2 * 64];
        for chunk in out.chunks_mut(64) {
            let bytes = &mut buf[..2 * chunk.len()];
            self.reader.read_unchecked(bytes);
            for (c, r) in chunk.iter_mut().zip(bytes.chunks_exact(2)) {
                *c = c.wrapping_add(sample(self.t_chi, le16(r)));
            }
        }
        buf.zeroize();
    }

    /// The next `out.len()` samples, each also written to `wire` as the
    /// signed 16-bit little-endian integer of section 7.1.1 (the encoding of
    /// `S^T` in the secret key).
    pub(crate) fn sample_small_into(&mut self, out: &mut [u8], wire: &mut [u8]) {
        let mut buf = [0u8; 2 * 64];
        for (chunk, wire) in out.chunks_mut(64).zip(wire.chunks_mut(2 * 64)) {
            let bytes = &mut buf[..2 * chunk.len()];
            self.reader.read_unchecked(bytes);
            for ((s, r), w) in chunk
                .iter_mut()
                .zip(bytes.chunks_exact(2))
                .zip(wire.chunks_exact_mut(2))
            {
                let e = sample(self.t_chi, le16(r));
                *s = e as u8;
                w.copy_from_slice(&e.to_le_bytes());
            }
        }
        buf.zeroize();
    }
}

/// `Gen(seedA)`, section 6.7: the public matrix `A`, `N x N`, a run of rows
/// at a time. Entries are the 16-bit values the section reads, before its
/// reduction mod q, which the arithmetic modulo 2^16 makes unnecessary (see
/// the module documentation).
pub(crate) trait MatrixA<const N: usize>: Sized {
    /// Prepare to generate the matrix of `seed_a`.
    fn new(seed_a: &[u8; LEN_A]) -> Result<Self>;

    /// Rows `first .. first + out.len()` of `A`.
    fn rows(&mut self, first: usize, out: &mut [[u16; N]]) -> Result<()>;
}

/// `Gen` with AES128, section 6.7.1: entry `A[i, j..j+8]` is
/// `AES128(seedA, i || j || 0...)`, `i` and `j` as 16-bit little-endian
/// integers, read as eight 16-bit little-endian entries.
pub(crate) struct GenAes<const N: usize> {
    cipher: ic_cipher::Aes128,
    blocks: [[u8; 2]; N],
}

impl<const N: usize> MatrixA<N> for GenAes<N> {
    fn new(seed_a: &[u8; LEN_A]) -> Result<Self> {
        Ok(Self {
            cipher: ic_cipher::Aes128::new(seed_a)?,
            blocks: [[0u8; 2]; N],
        })
    }

    fn rows(&mut self, first: usize, out: &mut [[u16; N]]) -> Result<()> {
        let blocks = self.blocks.as_flattened_mut();
        for (offset, row) in out.iter_mut().enumerate() {
            let i = ((first + offset) as u16).to_le_bytes();
            for (block, j) in blocks.chunks_exact_mut(16).zip((0..N).step_by(8)) {
                let j = (j as u16).to_le_bytes();
                block.fill(0);
                block[..2].copy_from_slice(&i);
                block[2..4].copy_from_slice(&j);
            }
            self.cipher.encrypt_blocks(blocks)?;
            for (a, c) in row.iter_mut().zip(blocks.chunks_exact(2)) {
                *a = le16(c);
            }
        }
        Ok(())
    }
}

/// `Gen` with SHAKE128, section 6.7.2: row `i` of `A` is
/// `SHAKE128(i || seedA, 16 n)`, `i` a 16-bit little-endian integer, read as
/// `n` 16-bit little-endian entries.
///
/// Four rows go through one `KeccakX4`, whose lanes produce exactly the bytes
/// four single SHAKE128 instances would (that is `ic_hash`'s own test); a
/// shorter run uses single instances.
pub(crate) struct GenShake<const N: usize> {
    seed_a: [u8; LEN_A],
}

/// Bytes of a row squeezed per step from the four lanes: two SHAKE128
/// blocks. What is left of a row after the whole steps (`2n` is not a
/// multiple of it for n = 640 or 976) is squeezed [`TAIL`] bytes at a time.
const LANE_CHUNK: usize = 2 * 168;
/// Eight entries; `n` is a multiple of 8.
const TAIL: usize = 16;

/// Copy 16-bit little-endian entries from `bytes` into `row`.
#[inline]
fn entries(row: &mut [u16], bytes: &[u8]) {
    for (a, c) in row.iter_mut().zip(bytes.chunks_exact(2)) {
        *a = le16(c);
    }
}

impl<const N: usize> GenShake<N> {
    fn four(&self, first: usize, out: &mut [[u16; N]]) {
        let idx: [[u8; 2]; 4] = core::array::from_fn(|k| ((first + k) as u16).to_le_bytes());
        let inputs: [[&[u8]; 2]; 4] = core::array::from_fn(|k| [&idx[k][..], &self.seed_a[..]]);
        let mut x = KeccakX4::shake128([&inputs[0], &inputs[1], &inputs[2], &inputs[3]]);
        let whole = N / (LANE_CHUNK / 2) * (LANE_CHUNK / 2);
        let mut chunk = [[0u8; LANE_CHUNK]; 4];
        for at in (0..whole).step_by(LANE_CHUNK / 2) {
            x.squeeze(&mut chunk);
            for (row, bytes) in out.iter_mut().zip(chunk.iter()) {
                entries(&mut row[at..at + LANE_CHUNK / 2], bytes);
            }
        }
        let mut tail = [[0u8; TAIL]; 4];
        for at in (whole..N).step_by(TAIL / 2) {
            x.squeeze(&mut tail);
            for (row, bytes) in out.iter_mut().zip(tail.iter()) {
                entries(&mut row[at..at + TAIL / 2], bytes);
            }
        }
    }

    fn one(&self, i: usize, row: &mut [u16; N]) {
        let mut x = Shake128::default();
        Xof::update(&mut x, &(i as u16).to_le_bytes());
        Xof::update(&mut x, &self.seed_a);
        let mut reader = x.finalize_reader();
        let mut bytes = [0u8; LANE_CHUNK];
        for part in row.chunks_mut(LANE_CHUNK / 2) {
            let bytes = &mut bytes[..2 * part.len()];
            reader.read_unchecked(bytes);
            entries(part, bytes);
        }
    }
}

impl<const N: usize> MatrixA<N> for GenShake<N> {
    fn new(seed_a: &[u8; LEN_A]) -> Result<Self> {
        Ok(Self { seed_a: *seed_a })
    }

    fn rows(&mut self, first: usize, out: &mut [[u16; N]]) -> Result<()> {
        let mut at = first;
        let mut rest = out;
        while rest.len() >= 4 {
            let (four, tail) = rest.split_at_mut(4);
            self.four(at, four);
            at += 4;
            rest = tail;
        }
        for row in rest.iter_mut() {
            self.one(at, row);
            at += 1;
        }
        Ok(())
    }
}

/// `B = A * S + E` (section 7.1.1), row by row of `A`, each row of `B`
/// packed into `b` (`D` bytes a row) as soon as it is complete.
///
/// `st` is `S^T` in one-byte form, `nbar` rows of `n`; `noise` yields `E`,
/// whose entries come row by row, so `E[i, *]` is read with row `i`.
pub(crate) fn mul_add_as_plus_e<G: MatrixA<N>, const R: usize, const N: usize>(
    d: u32,
    gen: &mut G,
    st: &Mat<u8, N>,
    noise: &mut NoiseStream,
    b: &mut [u8],
) -> Result<()> {
    let row_bytes = d as usize;
    if b.len() != N * row_bytes {
        return Err(ic_core::err!(Internal, "frodokem: layout"));
    }
    let mut rows = [[0u16; N]; R];
    let mut out = [0u16; NBAR];
    let mut i = 0;
    while i < N {
        let take = R.min(N - i);
        gen.rows(i, &mut rows[..take])?;
        for (row, packed) in rows[..take]
            .iter()
            .zip(b[i * row_bytes..].chunks_exact_mut(row_bytes))
        {
            out.fill(0);
            noise.add_samples(&mut out);
            for (acc, s) in out.iter_mut().zip(st.0.iter()) {
                let mut sum = 0u16;
                for (a, s) in row.iter().zip(s.iter()) {
                    sum = sum.wrapping_add(a.wrapping_mul(widen(*s)));
                }
                *acc = acc.wrapping_add(sum);
            }
            pack8(d, &out, packed);
        }
        i += take;
    }
    out.zeroize();
    Ok(())
}

/// `B' = S' * A + E'` (sections 7.2 and 7.3): `bp` holds `E'` on entry and
/// `B'` on return, `nbar` rows of `n`; `sp` is `S'` in one-byte form, `nbar`
/// rows of `n`.
pub(crate) fn mul_add_sa_plus_e<G: MatrixA<N>, const R: usize, const N: usize>(
    gen: &mut G,
    sp: &Mat<u8, N>,
    bp: &mut Mat<u16, N>,
) -> Result<()> {
    let mut rows = [[0u16; N]; R];
    let mut i = 0;
    while i < N {
        let take = R.min(N - i);
        gen.rows(i, &mut rows[..take])?;
        for (acc, sp) in bp.0.iter_mut().zip(sp.0.iter()) {
            for (row, s) in rows[..take].iter().zip(sp[i..].iter()) {
                let s = widen(*s);
                for (c, a) in acc.iter_mut().zip(row.iter()) {
                    *c = c.wrapping_add(s.wrapping_mul(*a));
                }
            }
        }
        i += take;
    }
    Ok(())
}

/// `V = S' * B + E''` (sections 7.2 and 7.3), with `B` read straight from
/// its packed form in the public key, `D` bytes a row; `v` holds `E''` on
/// entry.
pub(crate) fn mul_add_sb_plus_e<const N: usize>(
    d: u32,
    sp: &Mat<u8, N>,
    b: &[u8],
    v: &mut [u16; NBAR * NBAR],
) {
    for (i, row) in b.chunks_exact(d as usize).take(N).enumerate() {
        let bi = unpack8(d, row);
        for (vk, sp) in v.chunks_exact_mut(NBAR).zip(sp.0.iter()) {
            let s = widen(sp[i]);
            for (v, x) in vk.iter_mut().zip(bi.iter()) {
                *v = v.wrapping_add(s.wrapping_mul(*x));
            }
        }
    }
}

/// `M = C - B' * S` (section 7.3), with `B'` and `C` read from the packed
/// ciphertext and `S^T` from its 16-bit little-endian form in the secret key
/// (`2 n` bytes a row). The secret key's `S^T` is read as any 16-bit values,
/// not assumed small, so a malformed key gives a wrong answer and not a
/// panic.
pub(crate) fn mul_bs<const N: usize>(
    d: u32,
    c1: &[u8],
    c2: &[u8],
    st: &[u8],
    m: &mut [u16; NBAR * NBAR],
) {
    let mut bp = [0u16; N];
    let row_bytes = d as usize * N / 8;
    let mut c = [0u16; NBAR * NBAR];
    for (group, bytes) in c.chunks_exact_mut(8).zip(c2.chunks_exact(d as usize)) {
        group.copy_from_slice(&unpack8(d, bytes));
    }
    for ((mk, ck), c1k) in m
        .chunks_exact_mut(NBAR)
        .zip(c.chunks_exact(NBAR))
        .zip(c1.chunks_exact(row_bytes))
    {
        for (group, bytes) in bp.chunks_exact_mut(8).zip(c1k.chunks_exact(d as usize)) {
            group.copy_from_slice(&unpack8(d, bytes));
        }
        for ((out, c), s) in mk.iter_mut().zip(ck.iter()).zip(st.chunks_exact(2 * N)) {
            let mut sum = 0u16;
            for (x, s) in bp.iter().zip(s.chunks_exact(2)) {
                sum = sum.wrapping_add(x.wrapping_mul(le16(s)));
            }
            *out = c.wrapping_sub(sum);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{Frodo1344, Frodo640, Frodo976, Params};

    const LEN_SE: usize = 64;

    /// `Sample` against the specification's loop (section 6.5) written
    /// independently, with its branches, for every 16-bit input and every
    /// set's table: all 65536, so every comparison against every table entry
    /// is exercised both ways.
    #[test]
    fn sample_matches_the_specification_loop_everywhere() {
        // The section's loop over i, as it is written.
        #[allow(clippy::needless_range_loop)]
        fn reference(t_chi: &[u16], r: u16) -> i32 {
            let d = t_chi.len() - 1;
            let t = (r >> 1) as i32;
            let mut e = 0i32;
            for i in 0..d {
                if t > t_chi[i] as i32 {
                    e += 1;
                }
            }
            if r & 1 == 1 {
                -e
            } else {
                e
            }
        }
        for t_chi in [Frodo640::T_CHI, Frodo976::T_CHI, Frodo1344::T_CHI] {
            for r in 0..=u16::MAX {
                let want = reference(t_chi, r);
                assert_eq!(sample(t_chi, r), want as i16 as u16, "r = {r}");
                assert_eq!(widen(sample(t_chi, r) as u8), want as i16 as u16, "r = {r}");
            }
        }
    }

    /// The distribution `Sample` induces is Table 4's: over all 2^15 values
    /// of `t`, value `e` (for e > 0) arises `T_chi(e) - T_chi(e-1)` times and
    /// 0 arises `T_chi(0) + 1` times, so twice that over both signs; Table 4
    /// lists the probabilities in units of 2^-16. This checks each Table 5
    /// column against the distribution the draft publishes beside it, which
    /// a transcription error in either would break.
    #[test]
    fn the_tables_give_the_published_distributions() {
        // Table 4, columns X_Frodo-640, -976 and -1344: 0, +-1, ..., +-d.
        const P640: [u32; 13] = [
            9288, 8720, 7216, 5264, 3384, 1918, 958, 422, 164, 56, 17, 4, 1,
        ];
        const P976: [u32; 11] = [11278, 10277, 7774, 4882, 2545, 1101, 396, 118, 29, 6, 1];
        const P1344: [u32; 7] = [18286, 14320, 6876, 2023, 364, 40, 2];
        for (t_chi, probs) in [
            (Frodo640::T_CHI, &P640[..]),
            (Frodo976::T_CHI, &P976[..]),
            (Frodo1344::T_CHI, &P1344[..]),
        ] {
            let d = t_chi.len() - 1;
            assert_eq!(probs.len(), d + 1);
            let mut counts = std::vec![0u32; 2 * d + 1];
            for r in 0..=u16::MAX {
                let e = sample(t_chi, r) as i16 as isize;
                counts[(e + d as isize) as usize] += 1;
            }
            for (e, want) in probs.iter().enumerate() {
                assert_eq!(counts[d + e], *want, "d = {d}: +{e}");
                assert_eq!(counts[d - e], *want, "d = {d}: -{e}");
            }
            assert_eq!(counts.iter().sum::<u32>(), 1 << 16);
        }
    }

    /// `dc(ec(v)) = v` (section 6.3) for each set's `(D, B)`, and the
    /// rounding boundary: `dc` moves to the next value exactly at the
    /// half-way point, and wraps at q. For D = 15, a set bit 15 (which is 0
    /// modulo q) changes nothing.
    #[test]
    fn decode_rounds_to_the_nearest_and_inverts_encode() {
        for (d, b) in [(15u32, 2u32), (16, 3), (16, 4)] {
            let half = 1u16 << (d - b - 1);
            let modq = |x: u16| x & q_mask(d);
            for v in 0..(1u32 << b) {
                let c = encode_coeff(d, b, v);
                let next = ((v + 1) % (1 << b)) as u8;
                let prev = ((v + (1 << b) - 1) % (1 << b)) as u8;
                assert_eq!(decode_coeff(d, b, c), v as u8);
                assert_eq!(decode_coeff(d, b, c.wrapping_add(half - 1)), v as u8);
                assert_eq!(decode_coeff(d, b, modq(c.wrapping_add(half))), next);
                assert_eq!(decode_coeff(d, b, modq(c.wrapping_sub(half))), v as u8);
                assert_eq!(decode_coeff(d, b, modq(c.wrapping_sub(half + 1))), prev);
                if d == 15 {
                    assert_eq!(decode_coeff(d, b, c | 0x8000), v as u8);
                    assert_eq!(decode_coeff(d, b, c.wrapping_sub(half + 1)), prev);
                }
            }
        }
    }

    /// `Encode` against section 6.3's loop, transcribed with its bit indices:
    /// `val = sum_k b[(i * nbar + j) B + k] 2^k`, `b` the little-endian bits
    /// of `u` (section 6.1), for B = 2, 3 and 4; and `Decode` inverts it.
    #[test]
    fn encode_takes_the_bits_as_section_6_3_does() {
        for (d, b) in [(15u32, 2u32), (16, 3), (16, 4)] {
            let len = b as usize * NBAR * NBAR / 8;
            let mu: std::vec::Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37) ^ 0x5a)
                .collect();
            let bit = |n: usize| u32::from((mu[n / 8] >> (n % 8)) & 1);
            let mut m = [0u16; NBAR * NBAR];
            encode(d, b, &mu, &mut m);
            for i in 0..NBAR {
                for j in 0..NBAR {
                    let mut val = 0u32;
                    for k in 0..b as usize {
                        val += bit((i * NBAR + j) * b as usize + k) << k;
                    }
                    assert_eq!(
                        u32::from(m[i * NBAR + j]),
                        val * (1 << d) / (1 << b),
                        "B = {b}: ({i}, {j})"
                    );
                }
            }
            let mut back = std::vec![0u8; len];
            decode(d, b, &m, &mut back);
            assert_eq!(back, mu);
        }
    }

    /// `Pack` and `Unpack` against section 6.4's loops and section 6.2's bit
    /// order, transcribed bit by bit, for D = 15 and 16: bit `(i n2 + j) D +
    /// k` of the string is bit `D - 1 - k` of the entry, and string bit `t`
    /// is bit `7 - t mod 8` of byte `t / 8`. Entries are taken modulo q.
    #[test]
    fn pack_follows_section_6_4_bit_by_bit() {
        for d in [15u32, 16] {
            let m: std::vec::Vec<u16> = (0..64u32)
                .map(|i| (i.wrapping_mul(40503) ^ 0xa5c3) as u16)
                .collect();
            let mut want = std::vec![0u8; d as usize * 8];
            for (e, c) in m.iter().enumerate() {
                for k in 0..d as usize {
                    let bit = (c >> (d as usize - 1 - k)) & 1;
                    let t = e * d as usize + k;
                    want[t / 8] |= (bit as u8) << (7 - t % 8);
                }
            }
            let mut got = std::vec![0u8; d as usize * 8];
            pack(d, &m, &mut got);
            assert_eq!(got, want, "D = {d}");
            for (group, bytes) in m.chunks_exact(8).zip(got.chunks_exact(d as usize)) {
                let back = unpack8(d, bytes);
                for (x, y) in back.iter().zip(group.iter()) {
                    assert_eq!(*x, *y & q_mask(d), "D = {d}");
                }
            }
        }
        // D = 16 is big-endian per entry.
        let mut out = [0u8; 16];
        pack(16, &[0x1234, 0xabcd, 0, 0, 0, 0, 0, 0x8001], &mut out);
        assert_eq!(&out[..4], &[0x12, 0x34, 0xab, 0xcd]);
        assert_eq!(&out[14..], &[0x80, 0x01]);
    }

    /// The AES and SHAKE generators make different matrices from one seed,
    /// and each is what its section says for the entries checked here by a
    /// second, independent computation: AES128 of the counter block of
    /// section 6.7.1 through `ic_cipher` directly, and SHAKE128 of `i ||
    /// seedA` through the single-stream `Shake128::xof`.
    fn generators_as_specified<const N: usize>(first: usize) {
        let seed: [u8; LEN_A] = core::array::from_fn(|i| i as u8 * 7 + 1);
        let mut aes = GenAes::<N>::new(&seed).unwrap();
        let mut shake = GenShake::<N>::new(&seed).unwrap();
        let mut ra = [[0u16; N]; 5];
        let mut rs = [[0u16; N]; 5];
        aes.rows(first, &mut ra).unwrap();
        shake.rows(first, &mut rs).unwrap();
        assert_ne!(ra[0], rs[0]);

        let cipher = ic_cipher::Aes128::new(&seed).unwrap();
        for (off, row) in ra.iter().enumerate() {
            let i = (first + off) as u16;
            for j in [0usize, 8, N / 2, N - 8] {
                let mut block = [0u8; 16];
                block[..2].copy_from_slice(&i.to_le_bytes());
                block[2..4].copy_from_slice(&(j as u16).to_le_bytes());
                cipher.encrypt_block(&mut block).unwrap();
                for k in 0..8 {
                    assert_eq!(row[j + k], le16(&block[2 * k..]), "aes {i},{}", j + k);
                }
            }
        }
        for (off, row) in rs.iter().enumerate() {
            let i = (first + off) as u16;
            let mut input = [0u8; 2 + LEN_A];
            input[..2].copy_from_slice(&i.to_le_bytes());
            input[2..].copy_from_slice(&seed);
            let mut bytes = std::vec![0u8; 2 * N];
            Shake128::xof(&input, &mut bytes).unwrap();
            for j in 0..N {
                assert_eq!(row[j], le16(&bytes[2 * j..]), "shake {i},{j}");
            }
        }
    }

    /// For each n, five rows from near the end, so both the four-row and
    /// the single-row paths run; n = 640 and 976 have rows that are not a
    /// whole number of `LANE_CHUNK`s.
    #[test]
    fn aes_and_shake_generate_different_matrices_each_as_specified() {
        generators_as_specified::<1344>(1339);
        generators_as_specified::<976>(971);
        generators_as_specified::<640>(635);
    }

    /// The products give the same answer whatever the number of rows
    /// generated per step, so the one-row form a `no_std` build uses is the
    /// four-row form the tests and the known-answer vectors run.
    fn batching<const N: usize>(d: u32) {
        let t_chi = Frodo1344::T_CHI;
        let seed = [9u8; LEN_A];
        let seed_se = [3u8; LEN_SE];
        let mut sp = Mat::<u8, N>::zero();
        NoiseStream::new(true, t_chi, 0x96, &seed_se).sample_small(sp.0.as_flattened_mut());

        let mut one = Mat::<u16, N>::zero();
        let mut four = Mat::<u16, N>::zero();
        let mut three = Mat::<u16, N>::zero();
        mul_add_sa_plus_e::<_, 1, N>(&mut GenShake::new(&seed).unwrap(), &sp, &mut one).unwrap();
        mul_add_sa_plus_e::<_, 4, N>(&mut GenShake::new(&seed).unwrap(), &sp, &mut four).unwrap();
        mul_add_sa_plus_e::<_, 3, N>(&mut GenAes::new(&seed).unwrap(), &sp, &mut three).unwrap();
        assert_eq!(one.0, four.0);
        let mut aes_one = Mat::<u16, N>::zero();
        mul_add_sa_plus_e::<_, 1, N>(&mut GenAes::new(&seed).unwrap(), &sp, &mut aes_one).unwrap();
        assert_eq!(aes_one.0, three.0);

        let mut b1 = std::vec![0u8; d as usize * N];
        let mut b4 = std::vec![0u8; d as usize * N];
        let mut gen1 = GenShake::<N>::new(&seed).unwrap();
        let mut gen4 = GenShake::<N>::new(&seed).unwrap();
        let mut n1 = NoiseStream::new(true, t_chi, 0x5f, &seed_se);
        let mut n4 = NoiseStream::new(true, t_chi, 0x5f, &seed_se);
        mul_add_as_plus_e::<_, 1, N>(d, &mut gen1, &sp, &mut n1, &mut b1).unwrap();
        mul_add_as_plus_e::<_, 4, N>(d, &mut gen4, &sp, &mut n4, &mut b4).unwrap();
        assert_eq!(b1, b4);
    }

    #[test]
    fn row_batching_does_not_change_the_result() {
        batching::<1344>(16);
        batching::<640>(15);
    }

    /// `A * S` and `S' * A` against a schoolbook product on a small corner,
    /// computed from rows the generator returns: the kernels index `S` and
    /// `S'` the way section 7 multiplies them, not transposed. Packed values
    /// are compared modulo q.
    fn products<const N: usize>(d: u32, t_chi: &'static [u16]) {
        let mask = q_mask(d);
        let unpack_at =
            |bytes: &[u8], e: usize| unpack8(d, &bytes[e / 8 * d as usize..][..d as usize])[e % 8];
        let seed = [5u8; LEN_A];
        let mut sp = Mat::<u8, N>::zero();
        NoiseStream::new(false, t_chi, 0x96, &[1u8; LEN_SE]).sample_small(sp.0.as_flattened_mut());
        let mut a = std::vec![[0u16; N]; N];
        GenShake::<N>::new(&seed).unwrap().rows(0, &mut a).unwrap();

        // S' * A, entry (k, j) = sum_i S'[k, i] A[i, j].
        let mut bp = Mat::<u16, N>::zero();
        mul_add_sa_plus_e::<_, 4, N>(&mut GenShake::new(&seed).unwrap(), &sp, &mut bp).unwrap();
        for (k, j) in [(0, 0), (3, 17), (7, N - 1)] {
            let mut want = 0u16;
            for i in 0..N {
                want = want.wrapping_add(widen(sp.0[k][i]).wrapping_mul(a[i][j]));
            }
            assert_eq!(bp.0[k][j], want, "({k}, {j})");
        }

        // A * S with S^T = sp, no noise: entry (i, k) = sum_j A[i, j] S^T[k, j].
        // The noise stream's samples are subtracted back out by running it
        // a second time.
        let mut b = std::vec![0u8; d as usize * N];
        let mut noise = NoiseStream::new(false, t_chi, 0x5f, &[2u8; LEN_SE]);
        mul_add_as_plus_e::<_, 4, N>(
            d,
            &mut GenShake::new(&seed).unwrap(),
            &sp,
            &mut noise,
            &mut b,
        )
        .unwrap();
        let mut e = std::vec![0u16; N * NBAR];
        NoiseStream::new(false, t_chi, 0x5f, &[2u8; LEN_SE]).add_samples(&mut e);
        for (i, k) in [(0, 0), (5, 2), (N - 1, 7)] {
            let mut want = e[i * NBAR + k];
            for j in 0..N {
                want = want.wrapping_add(a[i][j].wrapping_mul(widen(sp.0[k][j])));
            }
            assert_eq!(unpack_at(&b, i * NBAR + k), want & mask, "({i}, {k})");
        }

        // S' * B, B being n x nbar and packed: entry (k, l) = sum_i S'[k, i]
        // B[i, l], added to what V held. B here is the packed product above.
        let mut v = [0u16; NBAR * NBAR];
        for (x, y) in v.iter_mut().zip(1u16..) {
            *x = y.wrapping_mul(977);
        }
        let before = v;
        mul_add_sb_plus_e(d, &sp, &b, &mut v);
        for (k, l) in [(0, 0), (1, 6), (6, 1), (7, 7)] {
            let mut want = before[k * NBAR + l];
            for (i, s) in sp.0[k].iter().enumerate() {
                let bil = unpack_at(&b, i * NBAR + l);
                want = want.wrapping_add(widen(*s).wrapping_mul(bil));
            }
            assert_eq!(v[k * NBAR + l], want, "S'B ({k}, {l})");
        }

        // M = C - B' S, from the packed c1 (nbar x n) and c2 (nbar x nbar)
        // and S^T as 16-bit little-endian entries: entry (k, l) = C[k, l] -
        // sum_j B'[k, j] S^T[l, j], modulo q. Asymmetric positions, so a
        // transposed index is seen.
        let mut c1 = std::vec![0u8; d as usize * N];
        pack(d, bp.0.as_flattened(), &mut c1);
        let mut c2 = std::vec![0u8; d as usize * NBAR];
        pack(d, &v, &mut c2);
        let mut st = std::vec![0u8; 2 * NBAR * N];
        for (w, s) in st.chunks_exact_mut(2).zip(sp.0.as_flattened().iter()) {
            w.copy_from_slice(&widen(*s).to_le_bytes());
        }
        let mut m = [0u16; NBAR * NBAR];
        mul_bs::<N>(d, &c1, &c2, &st, &mut m);
        for (k, l) in [(0, 0), (1, 6), (6, 1), (7, 7)] {
            let mut sum = 0u16;
            for j in 0..N {
                sum = sum.wrapping_add(bp.0[k][j].wrapping_mul(widen(sp.0[l][j])));
            }
            assert_eq!(
                m[k * NBAR + l] & mask,
                v[k * NBAR + l].wrapping_sub(sum) & mask,
                "B'S ({k}, {l})"
            );
        }
    }

    #[test]
    fn the_products_index_the_matrices_as_specified() {
        products::<1344>(16, Frodo1344::T_CHI);
        products::<976>(16, Frodo976::T_CHI);
        products::<640>(15, Frodo640::T_CHI);
    }
}
