//! RSAES-OAEP encryption and decryption (RFC 8017 §7.1), for key transport.
//!
//! OAEP is the only RSA encryption padding this crate offers. RSAES-PKCS1-v1_5
//! is a Bleichenbacher oracle and stays absent. OAEP has its own oracle
//! (Manger, 2001) if decryption tells a caller which of its checks failed, or
//! takes a measurably different time when one does. This module is written so
//! that it cannot:
//!
//! - every check of RFC 8017 §7.1.2 step 3 (`Y == 0`, `lHash' == lHash`, the
//!   run of zeros ending in `0x01`) is computed on every call, over the whole
//!   block, with masks and without a branch or an early exit;
//! - the results are folded into one [`Choice`], and that is branched on once,
//!   at the end, to return one error that says nothing about which check it
//!   was;
//! - the message is moved to the front of the output buffer by a fixed
//!   sequence of conditional moves, not by indexing at the position of the
//!   separator, so no memory access depends on where it was.
//!
//! What stays variable is what the caller already knows or chooses: the
//! ciphertext length, the label length, and whether the whole decryption
//! succeeded. A ciphertext that is not below the modulus is refused before the
//! private operation, as the RFC does, and with the same error; that depends on
//! the ciphertext alone, which the sender controls and the attacker can see.
//!
//! The hash is also the MGF1 hash. Mixed pairs are not offered. SHA-1 is not
//! offered at all: no vector set this crate is tested against needs it.
//!
//! The private operation is [`RsaPrivateKey::raw_private`], the
//! constant-time-in-the-exponent path, with the CRT check that withholds a
//! faulted result.

use crate::key::{RsaPrivateKey, RsaPublicKey};
use crate::pss::mgf1;
use crate::uint::{MAX_BYTES, WIDE_BYTES};
use ic_core::ct::{self, Choice};
use ic_core::traits::internal::Digest;
use ic_core::traits::RandomSource;
use ic_core::{ensure, Result, Zeroize};

/// Largest digest this module handles, which bounds the stack buffers.
const MAX_HASH: usize = 64;

/// The one error every failed decryption returns.
fn decryption_error() -> ic_core::Error {
    ic_core::err!(AuthenticationFailed, "rsa-oaep decryption")
}

/// The longest message a key of `key_size` bytes can carry under hash `H`:
/// `k - 2 hLen - 2`.
fn capacity<H: Digest>(key_size: usize) -> usize {
    key_size.saturating_sub(2 * H::OUTPUT_LEN + 2)
}

/// EME-OAEP-ENCODE (RFC 8017 §7.1.1 step 2) with the seed supplied, and a
/// mask buffer of `B` bytes, at least `em`.
fn encode<H: Digest, const B: usize>(
    label: &[u8],
    message: &[u8],
    seed: &[u8],
    em: &mut [u8],
) -> Result<()> {
    let h_len = H::OUTPUT_LEN;
    let k = em.len();
    ensure!(k <= B, Internal, "rsa buffer");
    ensure!(
        k >= 2 * h_len + 2 && message.len() <= k - 2 * h_len - 2 && seed.len() == h_len,
        InvalidLength,
        "rsa-oaep message too long for this key"
    );
    let db_len = k - h_len - 1;

    let (head, db) = em.split_at_mut(1 + h_len);
    head[0] = 0;
    let masked_seed = &mut head[1..];
    masked_seed.copy_from_slice(seed);

    // DB = lHash || PS || 0x01 || M
    let l_hash = H::digest(label);
    db[..h_len].copy_from_slice(l_hash.as_ref());
    for slot in db[h_len..db_len - message.len() - 1].iter_mut() {
        *slot = 0;
    }
    db[db_len - message.len() - 1] = 0x01;
    db[db_len - message.len()..].copy_from_slice(message);

    let mut mask = [0u8; B];
    mgf1::<H>(seed, &mut mask[..db_len]);
    for (slot, m) in db.iter_mut().zip(&mask[..db_len]) {
        *slot ^= m;
    }
    mgf1::<H>(db, &mut mask[..h_len]);
    for (slot, m) in masked_seed.iter_mut().zip(&mask[..h_len]) {
        *slot ^= m;
    }
    mask.zeroize();
    Ok(())
}

/// Encrypt `message` to `key` with a fresh random seed. `out` is the
/// ciphertext, [`RsaPublicKey::size`] bytes.
pub fn encrypt<H: Digest, R: RandomSource + ?Sized>(
    key: &RsaPublicKey,
    message: &[u8],
    label: &[u8],
    rng: &mut R,
    out: &mut [u8],
) -> Result<()> {
    ic_core::module::operational()?;
    let mut seed = [0u8; MAX_HASH];
    let seed = &mut seed[..H::OUTPUT_LEN];
    rng.fill(seed)?;
    let result = encrypt_with_seed::<H>(key, message, label, seed, out);
    seed.zeroize();
    result
}

/// Encrypt with a caller-supplied seed. Internal: a predictable seed forfeits
/// OAEP's randomization. It is here so a test can reproduce an encoding.
pub(crate) fn encrypt_with_seed<H: Digest>(
    key: &RsaPublicKey,
    message: &[u8],
    label: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let k = key.size();
    ensure!(out.len() == k, InvalidLength, "rsa-oaep ciphertext buffer");
    if k <= MAX_BYTES {
        encrypt_in::<H, MAX_BYTES>(key, message, label, seed, out)
    } else {
        encrypt_in::<H, WIDE_BYTES>(key, message, label, seed, out)
    }
}

/// [`encrypt_with_seed`] with a buffer of `B` bytes, at least the modulus.
///
/// One copy per capacity, and not inlined into its caller, so a key of up
/// to 4096 bits takes the stack it always did and not the 8192-bit copy's
/// too.
#[inline(never)]
fn encrypt_in<H: Digest, const B: usize>(
    key: &RsaPublicKey,
    message: &[u8],
    label: &[u8],
    seed: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let k = key.size();
    ensure!(k <= B, Internal, "rsa buffer");
    let mut em = [0u8; B];
    let result = encode::<H, B>(label, message, seed, &mut em[..k]);
    let result = result.and_then(|()| key.raw_public(&em[..k], out));
    em.zeroize();
    result
}

/// `a < b` for values below 2^63, as a [`Choice`], with no branch.
fn lt(a: usize, b: usize) -> Choice {
    Choice::from_u8((((a as u64).wrapping_sub(b as u64)) >> 63) as u8)
}

/// Decrypt `ciphertext` with `key` and `label`.
///
/// `out` must hold at least `k - 2 hLen - 2` bytes, the longest message the key
/// can carry; the whole of that is written, the message first and zeros after
/// it, and the message's length is returned. On any failure `out` is all zeros
/// and the error is the same whatever went wrong inside.
///
/// With `std`, the stack below this function is overwritten on return
/// (`ic_core::stack_scrub`), after [`RsaPrivateKey::raw_private`] has
/// scrubbed below itself: decoding leaves values derived from the seed and
/// the message in its own dead frames.
pub fn decrypt<H: Digest>(
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    label: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    ic_core::module::operational()?;
    let h_len = H::OUTPUT_LEN;
    let k = key.size();
    let max = capacity::<H>(k);
    ensure!(
        out.len() >= max,
        InvalidLength,
        "rsa-oaep output buffer is shorter than the longest message"
    );
    for b in out.iter_mut() {
        *b = 0;
    }
    // RFC 8017 §7.1.2 step 1: lengths, all public.
    if ciphertext.len() != k || k < 2 * h_len + 2 {
        return Err(decryption_error());
    }

    let outcome = if k <= MAX_BYTES {
        decrypt_in::<H, MAX_BYTES>(key, ciphertext, label, out, max)
    } else {
        decrypt_in::<H, WIDE_BYTES>(key, ciphertext, label, out, max)
    };
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB>();
    outcome
}

/// Bytes of stack below [`decrypt`] scrubbed on return, in hosted builds.
/// The deepest message-dependent byte decoding left below its caller, with
/// the private operation's own scrub in place, measured on x86-64, was 1087
/// bytes at 3072 bits and 5695 at 8192, where the buffers are of the wider
/// capacity; 4 KiB left 94 bytes at 8192 and 8 KiB none (docs/CONSTANT_TIME.md,
/// "Stack scrubbing after the RSA private operation").
#[cfg(feature = "std")]
const STACK_SCRUB: usize = 8192;

/// Whether the big-endian `c` lies in 1 < c < n - 1, SP 800-56B Rev. 2,
/// 7.1.2.1, for an odd big-endian `n` of the same length. Public inputs
/// only: it returns as soon as it knows.
fn in_rsadp_range(c: &[u8], n: &[u8]) -> bool {
    let Some((&c_last, c_rest)) = c.split_last() else {
        return false;
    };
    // c > 1.
    if c_rest.iter().all(|&b| b == 0) && c_last <= 1 {
        return false;
    }
    // c < n - 1. `n` is odd, so `n - 1` is `n` with its low bit cleared and
    // no borrow.
    let Some((&n_last, n_rest)) = n.split_last() else {
        return false;
    };
    match c_rest.cmp(n_rest) {
        core::cmp::Ordering::Less => true,
        core::cmp::Ordering::Greater => false,
        core::cmp::Ordering::Equal => c_last < (n_last & !1),
    }
}

/// [`decrypt`] from RFC 8017 §7.1.2 step 2, once the public lengths are
/// checked, with buffers of `B` bytes, at least the modulus; not inlined, for
/// the reason [`encrypt_in`] is not. The shift that moves the message to the
/// front takes one pass per bit of `B`, which bounds `index + 1`.
#[inline(never)]
fn decrypt_in<H: Digest, const B: usize>(
    key: &RsaPrivateKey,
    ciphertext: &[u8],
    label: &[u8],
    out: &mut [u8],
    max: usize,
) -> Result<usize> {
    let h_len = H::OUTPUT_LEN;
    let k = key.size();
    if k > B {
        return Err(decryption_error());
    }
    // Step 2: RSADP, which SP 800-56B Rev. 2, 7.1.2.1, defines only for
    // 1 < c < n - 1. The same error for a ciphertext outside that range as
    // for every other failure. `c` and `n` are public, so the comparison
    // may take its time from them.
    let mut n_buf = [0u8; B];
    if key.public_key().modulus_bytes(&mut n_buf[..k]).is_err()
        || !in_rsadp_range(ciphertext, &n_buf[..k])
    {
        return Err(decryption_error());
    }
    let mut em_buf = [0u8; B];
    if key.raw_private(ciphertext, &mut em_buf[..k]).is_err() {
        em_buf.zeroize();
        return Err(decryption_error());
    }
    let em = &em_buf[..k];
    let db_len = k - h_len - 1;

    // Step 3b-3e: seed = maskedSeed ^ MGF(maskedDB), DB = maskedDB ^ MGF(seed).
    let mut mask = [0u8; B];
    let mut seed_buf = [0u8; MAX_HASH];
    let seed = &mut seed_buf[..h_len];
    mgf1::<H>(&em[1 + h_len..], &mut mask[..h_len]);
    for ((s, m), x) in seed.iter_mut().zip(&mask[..h_len]).zip(&em[1..1 + h_len]) {
        *s = m ^ x;
    }
    mgf1::<H>(seed, &mut mask[..db_len]);
    let mut db_buf = [0u8; B];
    for ((d, m), x) in db_buf[..db_len]
        .iter_mut()
        .zip(&mask[..db_len])
        .zip(&em[1 + h_len..])
    {
        *d = m ^ x;
    }
    let y = em[0];
    let db = &mut db_buf[..db_len];

    // Step 3 checks, all of them, always, without a branch.
    //
    // (a) Y == 0: a byte folded to a Choice by arithmetic.
    let mut good = Choice::from_u8(y).not();
    // (b) lHash' == lHash: `ct::eq` ORs the XOR of every byte pair and reduces
    //     once, so it does not stop at the first difference.
    let l_hash = H::digest(label);
    good = good.and(ct::eq(&db[..h_len], l_hash.as_ref()));
    // (c) DB[hLen..] is zeros, then one 0x01, then the message. `looking` stays
    //     set until the first 0x01. While it is set, a byte that is neither 0
    //     nor 1 is bad. The separator's index is kept by a masked select at
    //     every position, so every byte is visited whatever the answer is, and
    //     nothing is indexed by it.
    let mut looking = Choice::TRUE;
    let mut bad = Choice::FALSE;
    let mut index = 0u64;
    for (i, b) in db.iter().enumerate().skip(h_len) {
        let is_one = Choice::from_u8(b ^ 1).not();
        let is_zero = Choice::from_u8(*b).not();
        let take = looking.and(is_one);
        index = ct::select_u64(take, i as u64, index);
        bad = bad.or(looking.and(is_zero.or(is_one).not()));
        looking = looking.and(is_one.not());
    }
    // Never found a separator: bad. Found one after a bad byte: bad.
    good = good.and(looking.not()).and(bad.not());

    // Move the message to the front: shift DB left by `index + 1`, one fixed
    // conditional move per bit of the shift, each over the whole buffer. A
    // failed decryption shifts by whatever `index` held, then is zeroed.
    let shift = index as usize + 1;
    let mut stage = [0u8; B];
    let mut bit = 1usize;
    let mut shift_bit = 0usize;
    while bit < B {
        for (i, slot) in stage[..db_len].iter_mut().enumerate() {
            *slot = db.get(i + bit).copied().unwrap_or(0);
        }
        // Arithmetic on the bit, not a comparison the compiler may branch on.
        let take = Choice::from_u8(((shift >> shift_bit) & 1) as u8);
        ct::cmov(take, db, &stage[..db_len]);
        bit <<= 1;
        shift_bit += 1;
    }
    // Message length = db_len - shift, zero on failure. Bytes past it are
    // masked off, so what `out` holds beyond the message is zeros.
    let msg_len = db_len - shift;
    let msg_len = ct::select_u64(good, msg_len as u64, 0) as usize;
    for (i, slot) in out[..max].iter_mut().enumerate() {
        let inside = lt(i, msg_len);
        *slot = db[i] & inside.mask() & good.mask();
    }

    em_buf.zeroize();
    mask.zeroize();
    seed_buf.zeroize();
    db_buf.zeroize();
    stage.zeroize();

    // The one branch on the outcome, at the boundary.
    if bool::from(good) {
        Ok(msg_len)
    } else {
        Err(decryption_error())
    }
}

/// Declare an OAEP scheme over one hash, also used for MGF1.
macro_rules! oaep_scheme {
    ($name:ident, $hash:ty, $id:literal, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl $name {
            /// Ontology identifier for this scheme.
            pub const ID: &'static str = $id;

            /// The longest message a key of `key_size` bytes can carry.
            pub fn max_message_len(key_size: usize) -> usize {
                capacity::<$hash>(key_size)
            }

            /// Encrypt `message` under `label` (usually empty). `out` is the
            /// ciphertext, [`RsaPublicKey::size`] bytes.
            pub fn encrypt<R: RandomSource + ?Sized>(
                key: &RsaPublicKey,
                message: &[u8],
                label: &[u8],
                rng: &mut R,
                out: &mut [u8],
            ) -> Result<()> {
                encrypt::<$hash, R>(key, message, label, rng, out)
            }

            /// Decrypt `ciphertext`. `out` must hold
            /// [`Self::max_message_len`] bytes; the message length is
            /// returned. Every failure is the same error.
            pub fn decrypt(
                key: &RsaPrivateKey,
                ciphertext: &[u8],
                label: &[u8],
                out: &mut [u8],
            ) -> Result<usize> {
                decrypt::<$hash>(key, ciphertext, label, out)
            }
        }
    };
}

oaep_scheme!(
    OaepSha256,
    ic_hash::Sha256,
    "rsa-oaep-sha256",
    "RSAES-OAEP with SHA-256, and MGF1 over SHA-256."
);
oaep_scheme!(
    OaepSha384,
    ic_hash::Sha384,
    "rsa-oaep-sha384",
    "RSAES-OAEP with SHA-384, and MGF1 over SHA-384."
);
oaep_scheme!(
    OaepSha512,
    ic_hash::Sha512,
    "rsa-oaep-sha512",
    "RSAES-OAEP with SHA-512, and MGF1 over SHA-512."
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkey::{test_private_key, test_public_key};
    use ic_hash::Sha256;
    use std::{format, vec, vec::Vec};

    fn rng(label: &[u8]) -> ic_drbg::Rng {
        ic_drbg::Rng::from_entropy(&[0x42u8; 32], label).unwrap()
    }

    /// SP 800-56B Rev. 2, 7.1.2.1: RSADP takes 1 < c < n - 1. Checked at
    /// each edge against the rule, on the test key's modulus and on short
    /// moduli where `n - 1` changes only the last byte, or makes it zero.
    #[test]
    fn the_rsadp_range_is_exactly_one_to_n_minus_one_exclusive() {
        let key = test_public_key();
        let mut n = vec![0u8; key.size()];
        key.modulus_bytes(&mut n).unwrap();
        let k = n.len();
        let small = |v: u8| {
            let mut c = vec![0u8; k];
            c[k - 1] = v;
            c
        };
        let minus = |d: u8| {
            let mut c = n.clone();
            let (last, borrow) = c[k - 1].overflowing_sub(d);
            c[k - 1] = last;
            assert!(!borrow, "test modulus ends below {d}");
            c
        };
        assert!(!in_rsadp_range(&small(0), &n));
        assert!(!in_rsadp_range(&small(1), &n));
        assert!(in_rsadp_range(&small(2), &n));
        let mut high_one = small(1);
        high_one[0] = 1;
        assert!(in_rsadp_range(&high_one, &n), "1 in a high byte is not 1");
        assert!(in_rsadp_range(&minus(2), &n));
        assert!(!in_rsadp_range(&minus(1), &n));
        assert!(!in_rsadp_range(&n, &n));

        // n = 0x8001, n - 1 = 0x8000.
        let n = [0x80, 0x01];
        assert!(in_rsadp_range(&[0x7f, 0xff], &n));
        assert!(!in_rsadp_range(&[0x80, 0x00], &n));
        assert!(!in_rsadp_range(&[0x80, 0x01], &n));
        // n = 0x80ff, n - 1 = 0x80fe.
        let n = [0x80, 0xff];
        assert!(in_rsadp_range(&[0x80, 0xfd], &n));
        assert!(!in_rsadp_range(&[0x80, 0xfe], &n));
        assert!(!in_rsadp_range(&[0x00, 0x01], &n));
        assert!(in_rsadp_range(&[0x00, 0x02], &n));
        assert!(!in_rsadp_range(&[], &[]));
    }

    #[test]
    fn round_trips_at_every_length() {
        let (key, public) = (test_private_key(), test_public_key());
        let mut rng = rng(b"oaep");
        let max = OaepSha256::max_message_len(key.size());
        assert_eq!(max, 256 - 66);
        for len in [0usize, 1, 31, 32, 100, max - 1, max] {
            let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut ct = vec![0u8; key.size()];
            OaepSha256::encrypt(&public, &message, b"label", &mut rng, &mut ct).unwrap();
            let mut out = vec![0xaau8; max];
            let n = OaepSha256::decrypt(&key, &ct, b"label", &mut out).unwrap();
            assert_eq!(&out[..n], &message[..], "length {len}");
            assert!(out[n..].iter().all(|b| *b == 0), "tail is zeros");
        }
        // One byte too many is refused at encryption.
        let mut ct = vec![0u8; key.size()];
        assert!(OaepSha256::encrypt(&public, &vec![0; max + 1], b"", &mut rng, &mut ct).is_err());
    }

    #[test]
    fn a_wrong_label_or_a_flipped_byte_is_refused_identically() {
        let (key, public) = (test_private_key(), test_public_key());
        let mut rng = rng(b"oaep2");
        let mut ct = vec![0u8; key.size()];
        OaepSha384::encrypt(&public, b"hello", b"a", &mut rng, &mut ct).unwrap();
        let mut out = vec![0u8; OaepSha256::max_message_len(key.size())];
        let wrong_label = OaepSha384::decrypt(&key, &ct, b"b", &mut out).unwrap_err();
        let wrong_hash = OaepSha256::decrypt(&key, &ct, b"a", &mut out).unwrap_err();
        assert_eq!(wrong_label.kind(), wrong_hash.kind());
        for i in [0usize, 1, 100, 255] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            let e = OaepSha384::decrypt(&key, &bad, b"a", &mut out).unwrap_err();
            assert_eq!(e.kind(), wrong_label.kind());
            assert_eq!(format!("{e:?}"), format!("{wrong_label:?}"));
            assert!(out.iter().all(|b| *b == 0), "no partial plaintext");
        }
        // Wrong length, and a ciphertext at or above the modulus.
        assert!(OaepSha384::decrypt(&key, &ct[1..], b"a", &mut out).is_err());
        assert!(OaepSha384::decrypt(&key, &[0xffu8; 256], b"a", &mut out).is_err());
    }

    /// Hand-built blocks that break exactly one rule of §7.1.2 step 3 each,
    /// encrypted with the raw public operation so decryption sees them. Each
    /// must be refused, and a block that breaks none must be accepted.
    #[test]
    fn each_step_three_check_is_enforced() {
        let (key, public) = (test_private_key(), test_public_key());
        let k = key.size();
        let h = 32;
        let db_len = k - h - 1;
        let l_hash = Sha256::digest(b"");

        // Build EM from a chosen DB and Y, masking as the encoder does.
        let build = |y: u8, db_plain: &[u8]| -> Vec<u8> {
            let seed = [0x5au8; 32];
            let mut mask = vec![0u8; db_len];
            mgf1::<Sha256>(&seed, &mut mask);
            let masked_db: Vec<u8> = db_plain.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
            let mut seed_mask = [0u8; 32];
            mgf1::<Sha256>(&masked_db, &mut seed_mask);
            let mut em = vec![y];
            em.extend(seed.iter().zip(&seed_mask).map(|(a, b)| a ^ b));
            em.extend(masked_db);
            let mut ct = vec![0u8; k];
            public.raw_public(&em, &mut ct).unwrap();
            ct
        };
        let good_db = |ps: usize, sep: u8, msg: &[u8]| -> Vec<u8> {
            let mut db = l_hash.as_ref().to_vec();
            db.extend(core::iter::repeat_n(0u8, ps));
            db.push(sep);
            db.extend_from_slice(msg);
            db.resize(db_len, 0);
            db
        };
        let msg = b"transport";
        let ps = db_len - h - 1 - msg.len();
        let mut out = vec![0u8; k - 66];

        let ok = build(0, &good_db(ps, 1, msg));
        let n = OaepSha256::decrypt(&key, &ok, b"", &mut out).unwrap();
        assert_eq!(&out[..n], msg);

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("Y != 0", build(1, &good_db(ps, 1, msg))),
            ("separator is 0x02", build(0, &good_db(ps, 2, msg))),
            ("no separator", {
                let mut db = good_db(ps, 0, msg);
                for b in &mut db[h..] {
                    *b = 0;
                }
                build(0, &db)
            }),
            ("garbage before the separator", {
                let mut db = good_db(ps, 1, msg);
                db[h + 3] = 7;
                build(0, &db)
            }),
            ("lHash wrong", {
                let mut db = good_db(ps, 1, msg);
                db[h - 1] ^= 1;
                build(0, &db)
            }),
        ];
        for (name, ct) in cases {
            assert!(
                OaepSha256::decrypt(&key, &ct, b"", &mut out).is_err(),
                "{name} was accepted"
            );
            assert!(out.iter().all(|b| *b == 0), "{name}: output not cleared");
        }
    }
}
