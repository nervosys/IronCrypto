//! FrodoKEM-1344's key generation, encapsulation and decapsulation, sections
//! 7.1 to 7.3 of draft-longa-cfrg-frodokem-04 (implemented from -03, whose
//! sections and pseudocode -04 repeats unchanged), once, generic over the
//! generator of `A` (section 8): the AES and SHAKE variants differ there and
//! nowhere else.

use crate::matrix::{
    decode, encode, mul_add_as_plus_e, mul_add_sa_plus_e, mul_add_sb_plus_e, mul_bs, pack,
    unpack_entry, MatrixA, NoiseStream, LEN_A, LEN_SALT, LEN_SE, LEN_SEC, MU_LEN, N, NBAR,
    PACKED_NBAR_NBAR, PACKED_N_NBAR, ROWS,
};
use ic_core::ct::Choice;
use ic_core::traits::internal::Xof;
use ic_core::{Result, Zeroizing};
use ic_hash::Shake256;

/// Bytes of a public key, `seedA || b`: 21,520 (Table 6).
pub const PUBLIC_KEY_LEN: usize = LEN_A + PACKED_N_NBAR;
/// Bytes of a secret key, `s || seedA || b || S^T || pkh`: 43,088 (Table 6).
pub const SECRET_KEY_LEN: usize = LEN_SEC + PUBLIC_KEY_LEN + 2 * N * NBAR + LEN_SEC;
/// Bytes of a ciphertext, `c1 || c2 || salt`: 21,696 (Table 6).
pub const CIPHERTEXT_LEN: usize = PACKED_N_NBAR + PACKED_NBAR_NBAR + LEN_SALT;
/// Bytes of a shared secret: 32 (Table 6).
pub const SHARED_SECRET_LEN: usize = LEN_SEC;
/// Bytes of randomness key generation takes: `s || seedSE || z`, 32 + 64 +
/// 16, drawn in that order (section 7.1, and one call in the designers'
/// `crypto_kem_keypair`).
pub const KEYGEN_RANDOMNESS_LEN: usize = LEN_SEC + LEN_SE + LEN_A;
/// Bytes of randomness encapsulation takes: `u || salt`, 32 + 64 (section
/// 7.2, one call in `crypto_kem_enc`).
pub const ENCAPS_RANDOMNESS_LEN: usize = LEN_SEC + LEN_SALT;

// Where each part of the secret key and the ciphertext starts.
const SK_PK: usize = LEN_SEC;
const SK_ST: usize = SK_PK + PUBLIC_KEY_LEN;
const SK_PKH: usize = SK_ST + 2 * N * NBAR;
const CT_C2: usize = PACKED_N_NBAR;
const CT_SALT: usize = CT_C2 + PACKED_NBAR_NBAR;

const _: () = assert!(PUBLIC_KEY_LEN == 21_520);
const _: () = assert!(SECRET_KEY_LEN == 43_088);
const _: () = assert!(CIPHERTEXT_LEN == 21_696);
const _: () = assert!(SK_PKH + LEN_SEC == SECRET_KEY_LEN);

/// The domain byte before `seedSE` in key generation (section 7.1.1).
const DOMAIN_KEYGEN: u8 = 0x5f;
/// The domain byte before `seedSE` in encapsulation and decapsulation.
const DOMAIN_ENCAPS: u8 = 0x96;

/// SHAKE256 over the concatenation of `parts` (Table 1: FrodoKEM-1344 hashes
/// with SHAKE256).
pub(crate) fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut x = Shake256::default();
    for part in parts {
        Xof::update(&mut x, part);
    }
    x.finalize_xof(out);
}

/// A fixed-size view of `bytes[at..at + L]`.
fn sub<const L: usize>(bytes: &[u8], at: usize) -> Result<&[u8; L]> {
    bytes
        .get(at..at + L)
        .and_then(|s| s.try_into().ok())
        .ok_or(ic_core::err!(Internal, "frodokem: layout"))
}

/// As [`sub`], mutably.
fn sub_mut<const L: usize>(bytes: &mut [u8], at: usize) -> Result<&mut [u8; L]> {
    bytes
        .get_mut(at..at + L)
        .and_then(|s| s.try_into().ok())
        .ok_or(ic_core::err!(Internal, "frodokem: layout"))
}

/// `KeyGenInternal(s, seedSE, z)`, section 7.1.1, writing the whole secret
/// key; the public key is its bytes `SK_PK..SK_ST`.
pub(crate) fn keygen<G: MatrixA>(
    randomness: &[u8; KEYGEN_RANDOMNESS_LEN],
    sk: &mut [u8; SECRET_KEY_LEN],
) -> Result<()> {
    let s: &[u8; LEN_SEC] = sub(randomness, 0)?;
    let seed_se: &[u8; LEN_SE] = sub(randomness, LEN_SEC)?;
    let z: &[u8; LEN_A] = sub(randomness, LEN_SEC + LEN_SE)?;

    // seedA = SHAKE(z, lenA).
    let mut seed_a = [0u8; LEN_A];
    shake256(&[z], &mut seed_a);
    let mut gen = G::new(&seed_a)?;

    // S^T, then E, from SHAKE(0x5F || seedSE). S^T goes straight into the
    // secret key, as 16-bit little-endian signed integers, and is kept in
    // one-byte form for the product.
    let mut noise = NoiseStream::new(DOMAIN_KEYGEN, seed_se);
    let mut st = Zeroizing::new([0u8; NBAR * N]);
    noise.sample_small_into(&mut st[..], &mut sk[SK_ST..SK_PKH]);

    // b = Pack(A * S + E), into the public key inside the secret key.
    sk[SK_PK..SK_PK + LEN_A].copy_from_slice(&seed_a);
    let b: &mut [u8; PACKED_N_NBAR] = sub_mut(sk, SK_PK + LEN_A)?;
    mul_add_as_plus_e::<G, ROWS>(&mut gen, &st, &mut noise, b)?;

    // s, and pkh = SHAKE(seedA || b, lensec).
    sk[..LEN_SEC].copy_from_slice(s);
    let mut pkh = [0u8; LEN_SEC];
    shake256(&[&sk[SK_PK..SK_ST]], &mut pkh);
    sk[SK_PKH..].copy_from_slice(&pkh);
    Ok(())
}

/// The public key inside a secret key.
pub(crate) fn public_key_of(sk: &[u8; SECRET_KEY_LEN]) -> Result<&[u8; PUBLIC_KEY_LEN]> {
    sub(sk, SK_PK)
}

/// What encapsulation and decapsulation both compute from `seedSE` and the
/// message `u`: `B' = S' A + E'` into `bp`, and `C = S' B + E'' + Encode(u)`
/// into `c` (section 7.2, steps after the first hash; section 7.3 repeats
/// them with `u'`).
fn encrypt<G: MatrixA>(
    pk: &[u8; PUBLIC_KEY_LEN],
    seed_se: &[u8; LEN_SE],
    mu: &[u8; MU_LEN],
    bp: &mut [u16; NBAR * N],
    c: &mut [u16; NBAR * NBAR],
) -> Result<()> {
    let seed_a: &[u8; LEN_A] = sub(pk, 0)?;
    let b: &[u8; PACKED_N_NBAR] = sub(pk, LEN_A)?;

    // S', E' and E'', in that order, from SHAKE(0x96 || seedSE).
    let mut noise = NoiseStream::new(DOMAIN_ENCAPS, seed_se);
    let mut sp = Zeroizing::new([0u8; NBAR * N]);
    noise.sample_small(&mut sp[..]);
    bp.fill(0);
    noise.add_samples(&mut bp[..]);
    let mut gen = G::new(seed_a)?;
    mul_add_sa_plus_e::<G, ROWS>(&mut gen, &sp, bp)?;

    let mut v = Zeroizing::new([0u16; NBAR * NBAR]);
    noise.add_samples(&mut v[..]);
    mul_add_sb_plus_e(&sp, b, &mut v);
    let mut encoded = Zeroizing::new([0u16; NBAR * NBAR]);
    encode(mu, &mut encoded);
    for ((out, v), e) in c.iter_mut().zip(v.iter()).zip(encoded.iter()) {
        *out = v.wrapping_add(*e);
    }
    Ok(())
}

/// `Encapsulate(pk)` with `u || salt` given, section 7.2.
pub(crate) fn encapsulate<G: MatrixA>(
    randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
    pk: &[u8; PUBLIC_KEY_LEN],
    ct: &mut [u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let mu: &[u8; MU_LEN] = sub(randomness, 0)?;
    let salt: &[u8; LEN_SALT] = sub(randomness, LEN_SEC)?;

    // pkh = SHAKE(pk, lensec); seedSE || k = SHAKE(pkh || u || salt, ...).
    let mut pkh = [0u8; LEN_SEC];
    shake256(&[pk], &mut pkh);
    let mut g = Zeroizing::new([0u8; LEN_SE + LEN_SEC]);
    shake256(&[&pkh, mu, salt], &mut g[..]);
    let seed_se: &[u8; LEN_SE] = sub(&g[..], 0)?;
    let k: &[u8; LEN_SEC] = sub(&g[..], LEN_SE)?;

    let mut bp = Zeroizing::new([0u16; NBAR * N]);
    let mut c = Zeroizing::new([0u16; NBAR * NBAR]);
    encrypt::<G>(pk, seed_se, mu, &mut bp, &mut c)?;

    // ct = c1 || c2 || salt; ss = SHAKE(c1 || c2 || salt || k, lensec).
    pack(&bp[..], &mut ct[..CT_C2]);
    pack(&c[..], &mut ct[CT_C2..CT_SALT]);
    ct[CT_SALT..].copy_from_slice(salt);
    shake256(&[&ct[..], k], shared);
    Ok(())
}

/// Whether `words`, packed, is exactly `packed`: every entry is compared and
/// none is skipped, the differences of all of them ORed into one 16-bit
/// word, which is tested for zero once, without a branch. The whole 16 bits
/// of each entry are compared, the top one included: the designers'
/// `ct_verify` once folded each difference to its low byte's sign, so that
/// a difference confined to other bits passed (Saarinen, 2020).
pub(crate) fn verify(packed: &[u8], words: &[u16]) -> Choice {
    // Lengths are fixed by the parameter set, so public.
    let mut diff = u16::from(packed.len() != 2 * words.len());
    for (bytes, w) in packed.chunks_exact(2).zip(words.iter()) {
        diff |= unpack_entry(bytes) ^ *w;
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
/// carries the barriers) and widened by multiplication.
pub(crate) fn select_key(
    matched: Choice,
    k: &[u8; LEN_SEC],
    s: &[u8; LEN_SEC],
    out: &mut [u8; LEN_SEC],
) {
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
pub(crate) fn decapsulate<G: MatrixA>(
    sk: &[u8; SECRET_KEY_LEN],
    ct: &[u8; CIPHERTEXT_LEN],
    shared: &mut [u8; SHARED_SECRET_LEN],
) -> Result<()> {
    let s: &[u8; LEN_SEC] = sub(sk, 0)?;
    let pk: &[u8; PUBLIC_KEY_LEN] = sub(sk, SK_PK)?;
    let st: &[u8; 2 * NBAR * N] = sub(sk, SK_ST)?;
    let pkh: &[u8; LEN_SEC] = sub(sk, SK_PKH)?;
    let c1: &[u8; PACKED_N_NBAR] = sub(ct, 0)?;
    let c2: &[u8; PACKED_NBAR_NBAR] = sub(ct, CT_C2)?;
    let salt: &[u8; LEN_SALT] = sub(ct, CT_SALT)?;

    // M = C - B' S; u' = Decode(M).
    let mut m = Zeroizing::new([0u16; NBAR * NBAR]);
    mul_bs(c1, c2, st, &mut m);
    let mut mu = Zeroizing::new([0u8; MU_LEN]);
    decode(&m, &mut mu);

    // seedSE' || k' = SHAKE(pkh || u' || salt, ...).
    let mut g = Zeroizing::new([0u8; LEN_SE + LEN_SEC]);
    shake256(&[pkh, &mu[..], salt], &mut g[..]);
    let seed_se: &[u8; LEN_SE] = sub(&g[..], 0)?;
    let k: &[u8; LEN_SEC] = sub(&g[..], LEN_SE)?;

    // B'' and C', and the comparison with B' and C over every byte.
    let mut bpp = Zeroizing::new([0u16; NBAR * N]);
    let mut cc = Zeroizing::new([0u16; NBAR * NBAR]);
    encrypt::<G>(pk, seed_se, &mu, &mut bpp, &mut cc)?;
    let matched = verify(c1, &bpp[..]).and(verify(c2, &cc[..]));

    // ss = SHAKE(c1 || c2 || salt || kHat, lensec).
    let mut k_hat = Zeroizing::new([0u8; LEN_SEC]);
    select_key(matched, k, s, &mut k_hat);
    shake256(&[&ct[..], &k_hat[..]], shared);
    Ok(())
}
