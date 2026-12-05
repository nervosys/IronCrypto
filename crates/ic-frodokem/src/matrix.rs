//! The FrodoPKE arithmetic for FrodoKEM-1344, from draft-longa-cfrg-frodokem-03,
//! cited now as -04, whose sections and pseudocode are the same.
//!
//! Section numbers below are the draft's. Every matrix entry is an integer
//! modulo q = 2^16, so a `u16` with wrapping arithmetic is exactly Z_q, and no
//! reduction is ever needed.
//!
//! The public matrix `A` is 1344 x 1344, 3.6 MB as `u16`. It is never held:
//! [`MatrixA`] generates it a few rows at a time (section 6.7 generates it
//! row by row in any case) and each multiplication consumes those rows before
//! the next are made. The matrices that are held are the `8 x 1344` ones:
//! the secret `S` or `S'`, kept as one byte per entry (every sample lies in
//! [-6, 6]), and the product being accumulated.

use ic_core::traits::internal::Xof;
use ic_core::traits::BlockCipher;
use ic_core::Result;
use ic_hash::{KeccakX4, Shake128};

use ic_core::ct::value_barrier;

/// `n`, the dimension of `A`.
pub(crate) const N: usize = 1344;
/// `nHat`, written `nbar` here as in the designers' code.
pub(crate) const NBAR: usize = 8;
/// `B`, the bits each entry of the encoded message carries.
pub(crate) const B: u32 = 4;
/// `D`: q = 2^D.
pub(crate) const D: u32 = 16;
/// `lenA / 8`: bytes of `seedA` and of `z`.
pub(crate) const LEN_A: usize = 16;
/// `lensec / 8`: bytes of `s`, `u`, `k`, `pkh` and the shared secret.
pub(crate) const LEN_SEC: usize = 32;
/// `lenSE / 8`: bytes of `seedSE` (Table 2, the salted variant).
pub(crate) const LEN_SE: usize = 64;
/// `lensalt / 8`: bytes of the salt (Table 2).
pub(crate) const LEN_SALT: usize = 64;
/// `d`: the error distribution's support is [-d, d].
pub(crate) const D_CHI: usize = 6;

/// `T_chi` for FrodoKEM-1344, Table 5. `T_chi(d)` (32767) is never read by
/// `Sample` (section 6.5) and is kept only so the table reads as published.
pub(crate) const T_CHI: [u16; D_CHI + 1] = [9142, 23462, 30338, 32361, 32725, 32765, 32767];

/// Bytes of a packed `n x nbar` or `nbar x n` matrix: `D * n * nbar / 8`.
pub(crate) const PACKED_N_NBAR: usize = (D as usize) * N * NBAR / 8;
/// Bytes of a packed `nbar x nbar` matrix.
pub(crate) const PACKED_NBAR_NBAR: usize = (D as usize) * NBAR * NBAR / 8;
/// Bytes of the encoded message `u`: `B * nbar^2 / 8`, which is `lensec / 8`.
pub(crate) const MU_LEN: usize = (B as usize) * NBAR * NBAR / 8;
const _: () = assert!(MU_LEN == LEN_SEC);

/// Rows of `A` generated per step. Four under `std`, where the SHAKE128 rows
/// come four to a call through `KeccakX4` (one AVX2 permutation for four on a
/// CPU that has it) and the extra 8 KiB of stack costs nothing; one without,
/// where the stack is what an embedded target has least of. The two give the
/// same result (`row_batching_does_not_change_the_result`).
pub(crate) const ROWS: usize = if cfg!(feature = "std") { 4 } else { 1 };

/// `Sample(r)`, section 6.5: one value of the error distribution, as an
/// element of Z_q.
///
/// Inversion sampling through the whole of `T_chi`, with no branch and no
/// table index that depends on `r`: `t > T_chi(i)` is the borrow out of
/// `T_chi(i) - t`, both being below 2^15, and the sign is applied as
/// `(e ^ -s) + s`. The barriers stop the compiler rebuilding either step
/// as a branch, as it did for ML-KEM's compression on Cortex-M0
/// (docs/CONSTANT_TIME.md). They are register-only barriers: `black_box`
/// here stored the random word, each comparison and the sign to the stack,
/// where the last of each outlived the call (docs/CONSTANT_TIME.md,
/// "Register-only barriers in RSA, ML-KEM and FrodoKEM").
#[inline]
pub fn sample(r: u16) -> u16 {
    let t = value_barrier(r) >> 1;
    let mut e: u16 = 0;
    for &bound in &T_CHI[..D_CHI] {
        e = e.wrapping_add(value_barrier(bound.wrapping_sub(t)) >> 15);
    }
    let sign = value_barrier(r & 1);
    (e ^ sign.wrapping_neg()).wrapping_add(sign)
}

/// [`sample`] as the one-byte form the secret matrices are held in: the low
/// byte of the value in Z_q, which is the sample as an `i8`.
#[inline]
fn sample_small(r: u16) -> u8 {
    sample(r) as u8
}

/// A one-byte entry of `S` or `S'` back in Z_q: sign extension.
#[inline]
fn widen(s: u8) -> u16 {
    s as i8 as i16 as u16
}

/// `dc(c)`, section 6.3: the `B` most significant bits of `c`, rounded,
/// `round(c * 2^B / q) mod 2^B`. Arithmetic only; the addition wraps mod
/// 2^16, which leaves the result mod 2^B unchanged.
#[inline]
pub fn decode_coeff(c: u16) -> u8 {
    ((c.wrapping_add(1 << (D - B - 1)) >> (D - B)) & ((1 << B) - 1)) as u8
}

/// `ec(val)`, section 6.3: `val * q / 2^B`.
#[inline]
fn encode_coeff(val: u8) -> u16 {
    (val as u16 & ((1 << B) - 1)) << (D - B)
}

/// `Encode(u)`, section 6.3: `nbar x nbar` entries of `B` bits each, taken
/// from `u` in the little-endian bit order of section 6.1, row by row.
/// With `B = 4` each byte holds two entries, the low nibble first.
pub(crate) fn encode(mu: &[u8; MU_LEN], out: &mut [u16; NBAR * NBAR]) {
    for (pair, byte) in out.chunks_exact_mut(2).zip(mu.iter()) {
        pair[0] = encode_coeff(byte & 0x0f);
        pair[1] = encode_coeff(byte >> 4);
    }
}

/// `Decode(M)`, section 6.3: the inverse of [`encode`] on a noisy matrix.
pub(crate) fn decode(m: &[u16; NBAR * NBAR], mu: &mut [u8; MU_LEN]) {
    for (byte, pair) in mu.iter_mut().zip(m.chunks_exact(2)) {
        *byte = decode_coeff(pair[0]) | (decode_coeff(pair[1]) << 4);
    }
}

/// `Pack` of one entry, section 6.4 with the bit order of section 6.2: with
/// `D = 16`, the most significant bit first, so the two bytes big-endian.
#[inline]
pub(crate) fn pack_entry(c: u16) -> [u8; 2] {
    c.to_be_bytes()
}

/// `Unpack` of one entry: the inverse of [`pack_entry`].
#[inline]
pub(crate) fn unpack_entry(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

/// `Pack` of a whole matrix held row-major.
pub(crate) fn pack(m: &[u16], out: &mut [u8]) {
    for (dst, c) in out.chunks_exact_mut(2).zip(m.iter()) {
        dst.copy_from_slice(&pack_entry(*c));
    }
}

/// A 16-bit string from a SHAKE output, little-endian (section 6.1).
#[inline]
fn le16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// The `r^(i)` stream of sections 7.1.1, 7.2 and 7.3: SHAKE256 over a
/// domain byte and `seedSE`, read 16 bits at a time.
pub(crate) struct NoiseStream {
    reader: ic_hash::XofReader,
}

impl NoiseStream {
    /// `SHAKE256(domain || seed_se, ...)`.
    pub(crate) fn new(domain: u8, seed_se: &[u8; LEN_SE]) -> Self {
        let mut x = ic_hash::Shake256::default();
        Xof::update(&mut x, &[domain]);
        Xof::update(&mut x, seed_se);
        Self {
            reader: x.finalize_reader(),
        }
    }

    /// The next `out.len()` samples, each in its one-byte form.
    pub(crate) fn sample_small(&mut self, out: &mut [u8]) {
        let mut buf = [0u8; 2 * 64];
        for chunk in out.chunks_mut(64) {
            let bytes = &mut buf[..2 * chunk.len()];
            self.reader.read_unchecked(bytes);
            for (s, r) in chunk.iter_mut().zip(bytes.chunks_exact(2)) {
                *s = sample_small(le16(r));
            }
        }
        ic_core::Zeroize::zeroize(&mut buf);
    }

    /// The next `out.len()` samples, added to `out` in Z_q.
    pub(crate) fn add_samples(&mut self, out: &mut [u16]) {
        let mut buf = [0u8; 2 * 64];
        for chunk in out.chunks_mut(64) {
            let bytes = &mut buf[..2 * chunk.len()];
            self.reader.read_unchecked(bytes);
            for (c, r) in chunk.iter_mut().zip(bytes.chunks_exact(2)) {
                *c = c.wrapping_add(sample(le16(r)));
            }
        }
        ic_core::Zeroize::zeroize(&mut buf);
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
                let e = sample(le16(r));
                *s = e as u8;
                w.copy_from_slice(&e.to_le_bytes());
            }
        }
        ic_core::Zeroize::zeroize(&mut buf);
    }
}

/// `Gen(seedA)`, section 6.7: the public matrix `A`, a run of rows at a time.
pub(crate) trait MatrixA: Sized {
    /// Prepare to generate the matrix of `seed_a`.
    fn new(seed_a: &[u8; LEN_A]) -> Result<Self>;

    /// Rows `first .. first + out.len()` of `A`.
    fn rows(&mut self, first: usize, out: &mut [[u16; N]]) -> Result<()>;
}

/// `Gen` with AES128, section 6.7.1: entry `A[i, j..j+8]` is
/// `AES128(seedA, i || j || 0...)`, `i` and `j` as 16-bit little-endian
/// integers, read as eight 16-bit little-endian entries.
pub(crate) struct GenAes {
    cipher: ic_cipher::Aes128,
    blocks: [u8; 2 * N],
}

impl MatrixA for GenAes {
    fn new(seed_a: &[u8; LEN_A]) -> Result<Self> {
        Ok(Self {
            cipher: ic_cipher::Aes128::new(seed_a)?,
            blocks: [0u8; 2 * N],
        })
    }

    fn rows(&mut self, first: usize, out: &mut [[u16; N]]) -> Result<()> {
        for (offset, row) in out.iter_mut().enumerate() {
            let i = ((first + offset) as u16).to_le_bytes();
            for (block, j) in self.blocks.chunks_exact_mut(16).zip((0..N).step_by(8)) {
                let j = (j as u16).to_le_bytes();
                block.fill(0);
                block[..2].copy_from_slice(&i);
                block[2..4].copy_from_slice(&j);
            }
            self.cipher.encrypt_blocks(&mut self.blocks)?;
            for (a, c) in row.iter_mut().zip(self.blocks.chunks_exact(2)) {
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
pub(crate) struct GenShake {
    seed_a: [u8; LEN_A],
}

/// Bytes of a row squeezed per step from the four lanes: two SHAKE128 blocks.
const LANE_CHUNK: usize = 2 * 168;
const _: () = assert!((2 * N).is_multiple_of(LANE_CHUNK));

impl GenShake {
    fn four(&self, first: usize, out: &mut [[u16; N]]) {
        let idx: [[u8; 2]; 4] = core::array::from_fn(|k| ((first + k) as u16).to_le_bytes());
        let inputs: [[&[u8]; 2]; 4] = core::array::from_fn(|k| [&idx[k][..], &self.seed_a[..]]);
        let mut x = KeccakX4::shake128([&inputs[0], &inputs[1], &inputs[2], &inputs[3]]);
        let mut chunk = [[0u8; LANE_CHUNK]; 4];
        for at in (0..N).step_by(LANE_CHUNK / 2) {
            x.squeeze(&mut chunk);
            for (row, bytes) in out.iter_mut().zip(chunk.iter()) {
                for (a, c) in row[at..at + LANE_CHUNK / 2]
                    .iter_mut()
                    .zip(bytes.chunks_exact(2))
                {
                    *a = le16(c);
                }
            }
        }
    }

    fn one(&self, i: usize, row: &mut [u16; N]) {
        let mut x = Shake128::default();
        Xof::update(&mut x, &(i as u16).to_le_bytes());
        Xof::update(&mut x, &self.seed_a);
        let mut reader = x.finalize_reader();
        let mut bytes = [0u8; LANE_CHUNK];
        for at in (0..N).step_by(LANE_CHUNK / 2) {
            reader.read_unchecked(&mut bytes);
            for (a, c) in row[at..at + LANE_CHUNK / 2]
                .iter_mut()
                .zip(bytes.chunks_exact(2))
            {
                *a = le16(c);
            }
        }
    }
}

impl MatrixA for GenShake {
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
/// packed into `b` as soon as it is complete.
///
/// `st` is `S^T` in one-byte form, `nbar` rows of `n`; `noise` yields `E`,
/// whose entries come row by row, so `E[i, *]` is read with row `i`.
pub(crate) fn mul_add_as_plus_e<G: MatrixA, const R: usize>(
    gen: &mut G,
    st: &[u8; NBAR * N],
    noise: &mut NoiseStream,
    b: &mut [u8; PACKED_N_NBAR],
) -> Result<()> {
    let mut rows = [[0u16; N]; R];
    let mut out = [0u16; NBAR];
    let mut i = 0;
    while i < N {
        let take = R.min(N - i);
        gen.rows(i, &mut rows[..take])?;
        for (r, row) in rows[..take].iter().enumerate() {
            out.fill(0);
            noise.add_samples(&mut out);
            for (k, acc) in out.iter_mut().enumerate() {
                let s = &st[k * N..(k + 1) * N];
                let mut sum = 0u16;
                for (a, s) in row.iter().zip(s.iter()) {
                    sum = sum.wrapping_add(a.wrapping_mul(widen(*s)));
                }
                *acc = acc.wrapping_add(sum);
            }
            let at = (i + r) * NBAR * 2;
            pack(&out, &mut b[at..at + 2 * NBAR]);
        }
        i += take;
    }
    Ok(())
}

/// `B' = S' * A + E'` (sections 7.2 and 7.3): `bp` holds `E'` on entry and
/// `B'` on return, `nbar` rows of `n`; `sp` is `S'` in one-byte form, `nbar`
/// rows of `n`.
pub(crate) fn mul_add_sa_plus_e<G: MatrixA, const R: usize>(
    gen: &mut G,
    sp: &[u8; NBAR * N],
    bp: &mut [u16; NBAR * N],
) -> Result<()> {
    let mut rows = [[0u16; N]; R];
    let mut i = 0;
    while i < N {
        let take = R.min(N - i);
        gen.rows(i, &mut rows[..take])?;
        for k in 0..NBAR {
            let acc = &mut bp[k * N..(k + 1) * N];
            for (r, row) in rows[..take].iter().enumerate() {
                let s = widen(sp[k * N + i + r]);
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
/// its packed form in the public key; `v` holds `E''` on entry.
pub(crate) fn mul_add_sb_plus_e(
    sp: &[u8; NBAR * N],
    b: &[u8; PACKED_N_NBAR],
    v: &mut [u16; NBAR * NBAR],
) {
    for i in 0..N {
        let row = &b[i * 2 * NBAR..(i + 1) * 2 * NBAR];
        let mut bi = [0u16; NBAR];
        for (x, c) in bi.iter_mut().zip(row.chunks_exact(2)) {
            *x = unpack_entry(c);
        }
        for k in 0..NBAR {
            let s = widen(sp[k * N + i]);
            for (l, x) in bi.iter().enumerate() {
                v[k * NBAR + l] = v[k * NBAR + l].wrapping_add(s.wrapping_mul(*x));
            }
        }
    }
}

/// `M = C - B' * S` (section 7.3), with `B'` and `C` read from the packed
/// ciphertext and `S^T` from its 16-bit little-endian form in the secret key.
/// The secret key's `S^T` is read as any 16-bit values, not assumed small, so
/// a malformed key gives a wrong answer and not a panic.
pub(crate) fn mul_bs(
    c1: &[u8; PACKED_N_NBAR],
    c2: &[u8; PACKED_NBAR_NBAR],
    st: &[u8; 2 * NBAR * N],
    m: &mut [u16; NBAR * NBAR],
) {
    let mut bp = [0u16; N];
    for k in 0..NBAR {
        for (x, c) in bp
            .iter_mut()
            .zip(c1[k * 2 * N..(k + 1) * 2 * N].chunks_exact(2))
        {
            *x = unpack_entry(c);
        }
        for l in 0..NBAR {
            let s = &st[l * 2 * N..(l + 1) * 2 * N];
            let mut sum = 0u16;
            for (x, s) in bp.iter().zip(s.chunks_exact(2)) {
                sum = sum.wrapping_add(x.wrapping_mul(le16(s)));
            }
            let at = k * NBAR + l;
            m[at] = unpack_entry(&c2[2 * at..2 * at + 2]).wrapping_sub(sum);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Sample` against the specification's loop (section 6.5) written
    /// independently, with its branches, for every 16-bit input: all 65536,
    /// so every comparison against every table entry is exercised both ways.
    #[test]
    fn sample_matches_the_specification_loop_everywhere() {
        // The section's loop over i, as it is written.
        #[allow(clippy::needless_range_loop)]
        fn reference(r: u16) -> i32 {
            let t = (r >> 1) as i32;
            let mut e = 0i32;
            for i in 0..D_CHI {
                if t > T_CHI[i] as i32 {
                    e += 1;
                }
            }
            if r & 1 == 1 {
                -e
            } else {
                e
            }
        }
        for r in 0..=u16::MAX {
            let want = reference(r);
            assert_eq!(sample(r), want as i16 as u16, "r = {r}");
            assert_eq!(widen(sample_small(r)), want as i16 as u16, "r = {r}");
        }
    }

    /// The distribution `Sample` induces is Table 4's: over all 2^15 values
    /// of `t`, value `e` (for e > 0) arises `T_chi(e) - T_chi(e-1)` times and
    /// 0 arises `T_chi(0) + 1` times, so twice that over both signs; Table 4
    /// lists the probabilities in units of 2^-16. This checks the table
    /// against the distribution the draft publishes beside it, which a
    /// transcription error in either would break.
    #[test]
    fn the_table_gives_the_published_distribution() {
        // Table 4, column X_Frodo-1344: 0, +-1, ..., +-6.
        const PROBS: [u32; 7] = [18286, 14320, 6876, 2023, 364, 40, 2];
        let mut counts = [0u32; 13];
        for r in 0..=u16::MAX {
            let e = sample(r) as i16;
            counts[(e + 6) as usize] += 1;
        }
        for (e, want) in PROBS.iter().enumerate() {
            assert_eq!(counts[6 + e], *want, "+{e}");
            assert_eq!(counts[6 - e], *want, "-{e}");
        }
        assert_eq!(counts.iter().sum::<u32>(), 1 << 16);
    }

    /// `dc(ec(v)) = v` (section 6.3), and the rounding boundary: `dc` moves
    /// to the next value exactly at the half-way point, and wraps at q.
    #[test]
    fn decode_rounds_to_the_nearest_and_inverts_encode() {
        for v in 0u8..16 {
            assert_eq!(decode_coeff(encode_coeff(v)), v);
            let c = encode_coeff(v);
            assert_eq!(decode_coeff(c.wrapping_add(2047)), v, "{v} + 2047");
            assert_eq!(
                decode_coeff(c.wrapping_add(2048)),
                (v + 1) % 16,
                "{v} + 2048"
            );
            assert_eq!(decode_coeff(c.wrapping_sub(2048)), v, "{v} - 2048");
            assert_eq!(
                decode_coeff(c.wrapping_sub(2049)),
                (v + 15) % 16,
                "{v} - 2049"
            );
        }
        let mut mu = [0u8; MU_LEN];
        for (i, b) in mu.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37) ^ 0x5a;
        }
        let mut m = [0u16; NBAR * NBAR];
        encode(&mu, &mut m);
        // The low nibble of byte 0 is entry 0, its high nibble entry 1.
        assert_eq!(m[0], ((mu[0] & 15) as u16) << 12);
        assert_eq!(m[1], ((mu[0] >> 4) as u16) << 12);
        let mut back = [0u8; MU_LEN];
        decode(&m, &mut back);
        assert_eq!(back, mu);
    }

    /// `Pack` puts the most significant bit of an entry first (sections 6.2
    /// and 6.4): for `D = 16`, big-endian. A distinction the known-answer
    /// tests settle only in aggregate, so it is tested against the rule.
    #[test]
    fn pack_is_most_significant_bit_first() {
        assert_eq!(pack_entry(0x8001), [0x80, 0x01]);
        let mut out = [0u8; 4];
        pack(&[0x1234, 0xabcd], &mut out);
        assert_eq!(out, [0x12, 0x34, 0xab, 0xcd]);
        assert_eq!(unpack_entry(&out[2..]), 0xabcd);
    }

    /// The AES and SHAKE generators make different matrices from one seed,
    /// and each is what its section says for the entries checked here by a
    /// second, independent computation: AES128 of the counter block of
    /// section 6.7.1 through `ic_cipher` directly, and SHAKE128 of `i ||
    /// seedA` through the single-stream `Shake128::xof`.
    #[test]
    fn aes_and_shake_generate_different_matrices_each_as_specified() {
        let seed: [u8; LEN_A] = core::array::from_fn(|i| i as u8 * 7 + 1);
        let mut aes = GenAes::new(&seed).unwrap();
        let mut shake = GenShake::new(&seed).unwrap();
        let mut ra = [[0u16; N]; 5];
        let mut rs = [[0u16; N]; 5];
        aes.rows(1339, &mut ra).unwrap();
        shake.rows(1339, &mut rs).unwrap();
        assert_ne!(ra[0], rs[0]);

        let cipher = ic_cipher::Aes128::new(&seed).unwrap();
        for (off, row) in ra.iter().enumerate() {
            let i = 1339 + off as u16;
            for j in [0usize, 8, 664, 1336] {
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
            let i = 1339 + off as u16;
            let mut input = [0u8; 2 + LEN_A];
            input[..2].copy_from_slice(&i.to_le_bytes());
            input[2..].copy_from_slice(&seed);
            let mut bytes = [0u8; 2 * N];
            Shake128::xof(&input, &mut bytes).unwrap();
            for j in 0..N {
                assert_eq!(row[j], le16(&bytes[2 * j..]), "shake {i},{j}");
            }
        }
    }

    /// The products give the same answer whatever the number of rows
    /// generated per step, so the one-row form a `no_std` build uses is the
    /// four-row form the tests and the known-answer vectors run.
    #[test]
    fn row_batching_does_not_change_the_result() {
        let seed = [9u8; LEN_A];
        let seed_se = [3u8; LEN_SE];
        let mut sp = [0u8; NBAR * N];
        NoiseStream::new(0x96, &seed_se).sample_small(&mut sp);

        let mut one = [0u16; NBAR * N];
        let mut four = [0u16; NBAR * N];
        let mut three = [0u16; NBAR * N];
        mul_add_sa_plus_e::<_, 1>(&mut GenShake::new(&seed).unwrap(), &sp, &mut one).unwrap();
        mul_add_sa_plus_e::<_, 4>(&mut GenShake::new(&seed).unwrap(), &sp, &mut four).unwrap();
        mul_add_sa_plus_e::<_, 3>(&mut GenAes::new(&seed).unwrap(), &sp, &mut three).unwrap();
        assert_eq!(one[..], four[..]);
        let mut aes_one = [0u16; NBAR * N];
        mul_add_sa_plus_e::<_, 1>(&mut GenAes::new(&seed).unwrap(), &sp, &mut aes_one).unwrap();
        assert_eq!(aes_one[..], three[..]);

        let mut b1 = [0u8; PACKED_N_NBAR];
        let mut b4 = [0u8; PACKED_N_NBAR];
        let mut gen1 = GenShake::new(&seed).unwrap();
        let mut gen4 = GenShake::new(&seed).unwrap();
        let mut n1 = NoiseStream::new(0x5f, &seed_se);
        let mut n4 = NoiseStream::new(0x5f, &seed_se);
        mul_add_as_plus_e::<_, 1>(&mut gen1, &sp, &mut n1, &mut b1).unwrap();
        mul_add_as_plus_e::<_, 4>(&mut gen4, &sp, &mut n4, &mut b4).unwrap();
        assert_eq!(b1[..], b4[..]);
    }

    /// `A * S` and `S' * A` against a schoolbook product on a small corner,
    /// computed from rows the generator returns: the kernels index `S` and
    /// `S'` the way section 7 multiplies them, not transposed.
    #[test]
    fn the_products_index_the_matrices_as_specified() {
        let seed = [5u8; LEN_A];
        let mut sp = [0u8; NBAR * N];
        NoiseStream::new(0x96, &[1u8; LEN_SE]).sample_small(&mut sp);
        let mut a = std::vec![[0u16; N]; N];
        GenShake::new(&seed).unwrap().rows(0, &mut a).unwrap();

        // S' * A, entry (k, j) = sum_i S'[k, i] A[i, j].
        let mut bp = [0u16; NBAR * N];
        mul_add_sa_plus_e::<_, 4>(&mut GenShake::new(&seed).unwrap(), &sp, &mut bp).unwrap();
        for (k, j) in [(0, 0), (3, 17), (7, N - 1)] {
            let mut want = 0u16;
            for i in 0..N {
                want = want.wrapping_add(widen(sp[k * N + i]).wrapping_mul(a[i][j]));
            }
            assert_eq!(bp[k * N + j], want, "({k}, {j})");
        }

        // A * S with S^T = sp, no noise: entry (i, k) = sum_j A[i, j] S^T[k, j].
        // The noise stream's samples are subtracted back out by running it
        // a second time.
        let mut b = [0u8; PACKED_N_NBAR];
        let mut noise = NoiseStream::new(0x5f, &[2u8; LEN_SE]);
        mul_add_as_plus_e::<_, 4>(&mut GenShake::new(&seed).unwrap(), &sp, &mut noise, &mut b)
            .unwrap();
        let mut e = std::vec![0u16; N * NBAR];
        NoiseStream::new(0x5f, &[2u8; LEN_SE]).add_samples(&mut e);
        for (i, k) in [(0, 0), (5, 2), (N - 1, 7)] {
            let mut want = e[i * NBAR + k];
            for j in 0..N {
                want = want.wrapping_add(a[i][j].wrapping_mul(widen(sp[k * N + j])));
            }
            let at = 2 * (i * NBAR + k);
            assert_eq!(unpack_entry(&b[at..]), want, "({i}, {k})");
        }

        // S' * B, B being n x nbar and packed: entry (k, l) = sum_i S'[k, i]
        // B[i, l], added to what V held. B here is the packed product above.
        let mut v = [0u16; NBAR * NBAR];
        for (x, y) in v.iter_mut().zip(1u16..) {
            *x = y.wrapping_mul(977);
        }
        let before = v;
        mul_add_sb_plus_e(&sp, &b, &mut v);
        for (k, l) in [(0, 0), (1, 6), (6, 1), (7, 7)] {
            let mut want = before[k * NBAR + l];
            for i in 0..N {
                let bil = unpack_entry(&b[2 * (i * NBAR + l)..]);
                want = want.wrapping_add(widen(sp[k * N + i]).wrapping_mul(bil));
            }
            assert_eq!(v[k * NBAR + l], want, "S'B ({k}, {l})");
        }

        // M = C - B' S, from the packed c1 (nbar x n) and c2 (nbar x nbar)
        // and S^T as 16-bit little-endian entries: entry (k, l) = C[k, l] -
        // sum_j B'[k, j] S^T[l, j]. Asymmetric positions, so a transposed
        // index is seen.
        let mut c1 = [0u8; PACKED_N_NBAR];
        pack(&bp, &mut c1);
        let mut c2 = [0u8; PACKED_NBAR_NBAR];
        pack(&v, &mut c2);
        let mut st = [0u8; 2 * NBAR * N];
        for (w, s) in st.chunks_exact_mut(2).zip(sp.iter()) {
            w.copy_from_slice(&widen(*s).to_le_bytes());
        }
        let mut m = [0u16; NBAR * NBAR];
        mul_bs(&c1, &c2, &st, &mut m);
        for (k, l) in [(0, 0), (1, 6), (6, 1), (7, 7)] {
            let mut sum = 0u16;
            for j in 0..N {
                sum = sum.wrapping_add(bp[k * N + j].wrapping_mul(widen(sp[l * N + j])));
            }
            assert_eq!(
                m[k * NBAR + l],
                v[k * NBAR + l].wrapping_sub(sum),
                "B'S ({k}, {l})"
            );
        }
    }
}
