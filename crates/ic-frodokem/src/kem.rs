//! Key generation, encapsulation and decapsulation, sections 7.1 to 7.3 of
//! draft-longa-cfrg-frodokem-04 (implemented from -03, whose sections and
//! pseudocode -04 repeats unchanged), once, generic over the parameter set
//! (section 9) and the generator of `A` (section 8). eFrodoKEM is the same
//! body with `lensalt = 0` and a shorter `seedSE` (Table 3): its salt is
//! empty, so it drops out of every hash.
//!
//! Buffers are taken as slices and their lengths checked against the
//! parameter set; the public types pass arrays of exactly those lengths, so
//! a mismatch is an internal error, never a panic.

use crate::matrix::{
    decode, encode, mul_add_as_plus_e, mul_add_sa_plus_e, mul_add_sb_plus_e, mul_bs, pack, q_mask,
    unpack8, Mat, MatrixA, NoiseStream,
};
use crate::params::{Params, LEN_A, MAX_SE, MAX_SEC, NBAR};
use ic_core::ct::Choice;
use ic_core::traits::internal::Xof;
use ic_core::{Result, Zeroizing};

/// Rows of `A` generated per step. Four under `std`, where the SHAKE128 rows
/// come four to a call through `KeccakX4` (one AVX2 permutation for four on a
/// CPU that has it) and the extra stack (6 KiB for n = 1344) costs nothing;
/// one without, where the stack is what an embedded target has least of. The
/// two give the same result (`row_batching_does_not_change_the_result`).
pub(crate) const ROWS: usize = if cfg!(feature = "std") { 4 } else { 1 };

/// The domain byte before `seedSE` in key generation (section 7.1.1).
const DOMAIN_KEYGEN: u8 = 0x5f;
/// The domain byte before `seedSE` in encapsulation and decapsulation.
const DOMAIN_ENCAPS: u8 = 0x96;

/// SHAKE over the concatenation of `parts`: SHAKE256 or SHAKE128 as the set
/// hashes (Table 1).
pub(crate) fn shake(shake256: bool, parts: &[&[u8]], out: &mut [u8]) {
    if shake256 {
        let mut x = ic_hash::Shake256::default();
        for part in parts {
            Xof::update(&mut x, part);
        }
        x.finalize_xof(out);
    } else {
        let mut x = ic_hash::Shake128::default();
        for part in parts {
            Xof::update(&mut x, part);
        }
        x.finalize_xof(out);
    }
}

/// `bytes[at..at + len]`, or an internal error.
fn sub(bytes: &[u8], at: usize, len: usize) -> Result<&[u8]> {
    bytes
        .get(at..at + len)
        .ok_or(ic_core::err!(Internal, "frodokem: layout"))
}

/// As [`sub`], mutably.
fn sub_mut(bytes: &mut [u8], at: usize, len: usize) -> Result<&mut [u8]> {
    bytes
        .get_mut(at..at + len)
        .ok_or(ic_core::err!(Internal, "frodokem: layout"))
}

/// `Ok` if `bytes` is `len` long.
fn exact(bytes: &[u8], len: usize) -> Result<()> {
    if bytes.len() == len {
        Ok(())
    } else {
        Err(ic_core::err!(Internal, "frodokem: layout"))
    }
}

/// Where each part of the secret key and the ciphertext starts.
struct Layout;

impl Layout {
    /// The public key inside the secret key, after `s`.
    const fn sk_pk<P: Params<N>, const N: usize>() -> usize {
        P::LEN_SEC
    }
    /// `S^T`, after the public key.
    const fn sk_st<P: Params<N>, const N: usize>() -> usize {
        P::LEN_SEC + P::PUBLIC_KEY_LEN
    }
    /// `pkh`, after `S^T`.
    const fn sk_pkh<P: Params<N>, const N: usize>() -> usize {
        Self::sk_st::<P, N>() + 2 * N * NBAR
    }
    /// `c2`, after `c1`.
    const fn ct_c2<P: Params<N>, const N: usize>() -> usize {
        P::PACKED_N_NBAR
    }
    /// The salt, after `c2`; the end of the ciphertext for eFrodoKEM.
    const fn ct_salt<P: Params<N>, const N: usize>() -> usize {
        P::PACKED_N_NBAR + P::PACKED_NBAR_NBAR
    }
}

/// `KeyGenInternal(s, seedSE, z)`, section 7.1.1, writing the whole secret
/// key; the public key is the part [`public_key_of`] returns.
pub(crate) fn keygen<P: Params<N>, G: MatrixA<N>, const N: usize>(
    randomness: &[u8],
    sk: &mut [u8],
) -> Result<()> {
    exact(randomness, P::KEYGEN_RANDOMNESS_LEN)?;
    exact(sk, P::SECRET_KEY_LEN)?;
    let s = sub(randomness, 0, P::LEN_SEC)?;
    let seed_se = sub(randomness, P::LEN_SEC, P::LEN_SE)?;
    let z = sub(randomness, P::LEN_SEC + P::LEN_SE, LEN_A)?;
    let (sk_pk, sk_st, sk_pkh) = (
        Layout::sk_pk::<P, N>(),
        Layout::sk_st::<P, N>(),
        Layout::sk_pkh::<P, N>(),
    );

    // seedA = SHAKE(z, lenA).
    let mut seed_a = [0u8; LEN_A];
    shake(P::SHAKE256, &[z], &mut seed_a);
    let mut gen = G::new(&seed_a)?;

    // S^T, then E, from SHAKE(0x5F || seedSE). S^T goes straight into the
    // secret key, as 16-bit little-endian signed integers, and is kept in
    // one-byte form for the product.
    let mut noise = NoiseStream::new(P::SHAKE256, P::T_CHI, DOMAIN_KEYGEN, seed_se);
    let mut st = Zeroizing::new(Mat::<u8, N>::zero());
    noise.sample_small_into(st.0.as_flattened_mut(), sub_mut(sk, sk_st, 2 * N * NBAR)?);

    // b = Pack(A * S + E), into the public key inside the secret key.
    sub_mut(sk, sk_pk, LEN_A)?.copy_from_slice(&seed_a);
    let b = sub_mut(sk, sk_pk + LEN_A, P::PACKED_N_NBAR)?;
    mul_add_as_plus_e::<G, ROWS, N>(P::D, &mut gen, &st, &mut noise, b)?;

    // s, and pkh = SHAKE(seedA || b, lensec).
    sub_mut(sk, 0, P::LEN_SEC)?.copy_from_slice(s);
    let mut pkh = [0u8; MAX_SEC];
    let pkh = &mut pkh[..P::LEN_SEC];
    shake(P::SHAKE256, &[sub(sk, sk_pk, P::PUBLIC_KEY_LEN)?], pkh);
    sub_mut(sk, sk_pkh, P::LEN_SEC)?.copy_from_slice(pkh);
    Ok(())
}

/// The public key inside a secret key.
pub(crate) fn public_key_of<P: Params<N>, const N: usize>(sk: &[u8]) -> Result<&[u8]> {
    exact(sk, P::SECRET_KEY_LEN)?;
    sub(sk, Layout::sk_pk::<P, N>(), P::PUBLIC_KEY_LEN)
}

/// What encapsulation and decapsulation both compute from `seedSE` and the
/// message `u`: `B' = S' A + E'` into `bp`, and `C = S' B + E'' + Encode(u)`
/// into `c` (section 7.2, steps after the first hash; section 7.3 repeats
/// them with `u'`).
fn encrypt<P: Params<N>, G: MatrixA<N>, const N: usize>(
    pk: &[u8],
    seed_se: &[u8],
    mu: &[u8],
    bp: &mut Mat<u16, N>,
    c: &mut [u16; NBAR * NBAR],
) -> Result<()> {
    let mut seed_a = [0u8; LEN_A];
    seed_a.copy_from_slice(sub(pk, 0, LEN_A)?);
    let b = sub(pk, LEN_A, P::PACKED_N_NBAR)?;

    // S', E' and E'', in that order, from SHAKE(0x96 || seedSE).
    let mut noise = NoiseStream::new(P::SHAKE256, P::T_CHI, DOMAIN_ENCAPS, seed_se);
    let mut sp = Zeroizing::new(Mat::<u8, N>::zero());
    noise.sample_small(sp.0.as_flattened_mut());
    bp.0.as_flattened_mut().fill(0);
    noise.add_samples(bp.0.as_flattened_mut());
    let mut gen = G::new(&seed_a)?;
    mul_add_sa_plus_e::<G, ROWS, N>(&mut gen, &sp, bp)?;

    let mut v = Zeroizing::new([0u16; NBAR * NBAR]);
    noise.add_samples(&mut v[..]);
    mul_add_sb_plus_e(P::D, &sp, b, &mut v);
    let mut encoded = Zeroizing::new([0u16; NBAR * NBAR]);
    encode(P::D, P::B, mu, &mut encoded);
    for ((out, v), e) in c.iter_mut().zip(v.iter()).zip(encoded.iter()) {
        *out = v.wrapping_add(*e);
    }
    Ok(())
}

/// `Encapsulate(pk)` with `u || salt` given (`u` alone for eFrodoKEM),
/// section 7.2.
pub(crate) fn encapsulate<P: Params<N>, G: MatrixA<N>, const N: usize>(
    randomness: &[u8],
    pk: &[u8],
    ct: &mut [u8],
    shared: &mut [u8],
) -> Result<()> {
    exact(randomness, P::ENCAPS_RANDOMNESS_LEN)?;
    exact(pk, P::PUBLIC_KEY_LEN)?;
    exact(ct, P::CIPHERTEXT_LEN)?;
    exact(shared, P::LEN_SEC)?;
    let mu = sub(randomness, 0, P::LEN_SEC)?;
    let salt = sub(randomness, P::LEN_SEC, P::LEN_SALT)?;
    let (ct_c2, ct_salt) = (Layout::ct_c2::<P, N>(), Layout::ct_salt::<P, N>());

    // pkh = SHAKE(pk, lensec); seedSE || k = SHAKE(pkh || u || salt, ...).
    let mut pkh = [0u8; MAX_SEC];
    let pkh = &mut pkh[..P::LEN_SEC];
    shake(P::SHAKE256, &[pk], pkh);
    let mut g = Zeroizing::new([0u8; MAX_SE + MAX_SEC]);
    let g = &mut g[..P::LEN_SE + P::LEN_SEC];
    shake(P::SHAKE256, &[pkh, mu, salt], g);
    let (seed_se, k) = g.split_at(P::LEN_SE);

    let mut bp = Zeroizing::new(Mat::<u16, N>::zero());
    let mut c = Zeroizing::new([0u16; NBAR * NBAR]);
    encrypt::<P, G, N>(pk, seed_se, mu, &mut bp, &mut c)?;

    // ct = c1 || c2 || salt; ss = SHAKE(c1 || c2 || salt || k, lensec).
    pack(P::D, bp.0.as_flattened(), sub_mut(ct, 0, ct_c2)?);
    pack(P::D, &c[..], sub_mut(ct, ct_c2, ct_salt - ct_c2)?);
    sub_mut(ct, ct_salt, P::LEN_SALT)?.copy_from_slice(salt);
    shake(P::SHAKE256, &[ct, k], shared);
    Ok(())
}

/// Whether `words`, each taken modulo q = 2^`d` and packed, is exactly
/// `packed`: every entry is compared and none is skipped, the differences
/// of all of them ORed into one 16-bit word, which is tested for zero once,
/// without a branch. The whole `D` bits of each entry are compared, the top
/// one included: the designers' `ct_verify` once folded each difference to
/// its low byte's sign, so that a difference confined to other bits passed
/// (Saarinen, 2020).
// Always inlined, so `d` is the caller's constant and `unpack8` compiles to
// straight-line code (see there).
#[inline(always)]
pub(crate) fn verify(d: u32, packed: &[u8], words: &[u16]) -> Choice {
    // Lengths are fixed by the parameter set, so public.
    let mut diff = u16::from(packed.len() * 8 != d as usize * words.len());
    for (bytes, w) in packed.chunks_exact(d as usize).zip(words.chunks_exact(8)) {
        for (x, w) in unpack8(d, bytes).iter().zip(w.iter()) {
            diff |= x ^ (*w & q_mask(d));
        }
    }
    // `diff | -diff` has its top bit set exactly when `diff` is not zero.
    // The barrier keeps the register: `black_box` stored the value to the
    // stack (docs/CONSTANT_TIME.md, "Register-only barriers in RSA, ML-KEM
    // and FrodoKEM").
    let nonzero = (ic_core::ct::value_barrier(diff | diff.wrapping_neg()) >> 15) as u8;
    Choice::from_u8(nonzero).not()
}

/// `kHat`: `k'` where `matched`, `s` otherwise, eight bytes at a time as
/// `s ^ (mask & (k' ^ s))`, the mask built once from `Choice::mask` (which
/// carries the barriers) and widened by multiplication. `lensec / 8` is 16,
/// 24 or 32, a multiple of eight.
pub(crate) fn select_key(matched: Choice, k: &[u8], s: &[u8], out: &mut [u8]) {
    let mask = u64::from(matched.mask()).wrapping_mul(0x0101_0101_0101_0101);
    for ((o, k), s) in out
        .chunks_exact_mut(8)
        .zip(k.chunks_exact(8))
        .zip(s.chunks_exact(8))
    {
        let (mut kw, mut sw) = ([0u8; 8], [0u8; 8]);
        kw.copy_from_slice(k);
        sw.copy_from_slice(s);
        let (kw, sw) = (u64::from_le_bytes(kw), u64::from_le_bytes(sw));
        o.copy_from_slice(&(sw ^ (mask & (kw ^ sw))).to_le_bytes());
    }
}

/// `Decapsulate(c, sk)`, section 7.3.
///
/// Never fails on a ciphertext: one that does not re-encrypt to itself, in
/// any bit of `c1` or `c2`, gives `SHAKE(c1 || c2 || salt || s, lensec)`,
/// the implicit rejection. The comparison and the choice between `k'` and
/// `s` are constant time; see [`verify`] and [`select_key`].
pub(crate) fn decapsulate<P: Params<N>, G: MatrixA<N>, const N: usize>(
    sk: &[u8],
    ct: &[u8],
    shared: &mut [u8],
) -> Result<()> {
    exact(sk, P::SECRET_KEY_LEN)?;
    exact(ct, P::CIPHERTEXT_LEN)?;
    exact(shared, P::LEN_SEC)?;
    let (ct_c2, ct_salt) = (Layout::ct_c2::<P, N>(), Layout::ct_salt::<P, N>());
    let s = sub(sk, 0, P::LEN_SEC)?;
    let pk = sub(sk, Layout::sk_pk::<P, N>(), P::PUBLIC_KEY_LEN)?;
    let st = sub(sk, Layout::sk_st::<P, N>(), 2 * N * NBAR)?;
    let pkh = sub(sk, Layout::sk_pkh::<P, N>(), P::LEN_SEC)?;
    let c1 = sub(ct, 0, ct_c2)?;
    let c2 = sub(ct, ct_c2, ct_salt - ct_c2)?;
    let salt = sub(ct, ct_salt, P::LEN_SALT)?;

    // M = C - B' S; u' = Decode(M).
    let mut m = Zeroizing::new([0u16; NBAR * NBAR]);
    mul_bs::<N>(P::D, c1, c2, st, &mut m);
    let mut mu = Zeroizing::new([0u8; MAX_SEC]);
    let mu = &mut mu[..P::LEN_SEC];
    decode(P::D, P::B, &m, mu);

    // seedSE' || k' = SHAKE(pkh || u' || salt, ...).
    let mut g = Zeroizing::new([0u8; MAX_SE + MAX_SEC]);
    let g = &mut g[..P::LEN_SE + P::LEN_SEC];
    shake(P::SHAKE256, &[pkh, mu, salt], g);
    let (seed_se, k) = g.split_at(P::LEN_SE);

    // B'' and C', and the comparison with B' and C over every bit.
    let mut bpp = Zeroizing::new(Mat::<u16, N>::zero());
    let mut cc = Zeroizing::new([0u16; NBAR * NBAR]);
    encrypt::<P, G, N>(pk, seed_se, mu, &mut bpp, &mut cc)?;
    let matched = verify(P::D, c1, bpp.0.as_flattened()).and(verify(P::D, c2, &cc[..]));

    // ss = SHAKE(c1 || c2 || salt || kHat, lensec).
    let mut k_hat = Zeroizing::new([0u8; MAX_SEC]);
    let k_hat = &mut k_hat[..P::LEN_SEC];
    select_key(matched, k, s, k_hat);
    shake(P::SHAKE256, &[ct, k_hat], shared);
    Ok(())
}
