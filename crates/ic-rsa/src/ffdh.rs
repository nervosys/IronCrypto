//! Finite-field Diffie-Hellman over the five groups of RFC 7919 and the five
//! MODP groups of RFC 3526.
//!
//! `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144` and `ffdhe8192` (RFC
//! 7919), and MODP-2048, MODP-3072, MODP-4096, MODP-6144 and MODP-8192 (RFC
//! 3526 groups 14 to 18, which SSH's `diffie-hellman-group14-sha256`,
//! `group16-sha512` and `group18-sha512` use), are safe primes `p = 2q + 1`
//! with generator 2, which is a quadratic residue (`p` is 7 mod 8) and so
//! generates the subgroup of prime order `q`. All ten are the safe-prime groups
//! approved by SP 800-56A Rev. 3, Appendix D. Nothing else is offered: a
//! caller's own `p` and `g` are how FFDH has been broken.
//!
//! Every one of the ten primes has its top and bottom sixty-four bits set,
//! which the code below relies on twice: `p > 2^(64 L) / 2` for the Montgomery
//! constant of `wide_pow`, and `p - 2` being `p` with its last byte `0xFD`.
//! `tests::primes_match_the_rfc_formula` and
//! `tests::modp_primes_match_the_rfc_formula` check both shapes.
//!
//! # Keys
//!
//! A private key is a big-endian integer of [`Ffdhe2048::PRIVATE_KEY_LEN`]
//! bytes (and so on) from [`generate_private_key`], with its top bit set. That
//! is 256, 320, 384, 448 and 512 bits for both families, by prime size: above
//! twice the strength SP 800-56A Appendix D gives each size (224 to 400), above
//! RFC 7919 section 5.2's lower bounds of 225, 275, 325, 375 and 400, and above
//! the exponent sizes of RFC 3526 section 8's lower estimate (220, 260, 300,
//! 340 and 380). A public key is `2^x mod p`, and a
//! shared secret `y^x mod p`, both left-padded to the length of `p`. [`KeyAgreement::agree`]
//! accepts a private key of any length up to that of `p`, which is how
//! NIST's vectors, whose private keys are 256 bytes, are run; its length is
//! public and sets the cost.
//!
//! # Peer keys
//!
//! A peer's public key `y` is refused unless `2 <= y <= p - 2` and
//! `y^q = 1 (mod p)` (SP 800-56A Rev. 3, section 5.6.2.3.1). The second check
//! is a full exponentiation, which for these groups is what keeps a peer from
//! putting `y` in a small subgroup of `Z_p^*` (of order 2, say, for
//! `y = p - 1`) and learning the bits of your private key from the shared
//! secret. A shared secret equal to 1 is refused too, which is all that is
//! left to check if `x` is a multiple of `q`.
//!
//! # Constant time
//!
//! The exponent is the secret. Up to 4096 bits the exponentiation is
//! [`Modulus::pow`](crate::uint::Modulus::pow), the fixed-window,
//! masked-table-scan exponentiation RSA signs with, on its fast backends where
//! the CPU has them. `uint::MAX_LIMBS` is 64 and the assembly's table stride is
//! fixed at that, so 6144 and 8192 bits do not fit; those two run `wide_pow`,
//! which is the same algorithm over the portable Montgomery routines of
//! `uint` (`cios`, `sqr`, `finish`), written once for any width. Both take
//! four bits of the exponent per window, as many squarings and one product per
//! window whatever the digit is, and read the multiplier by a masked scan of
//! the sixteen-entry table. Nothing branches on, or indexes by, the exponent.
//! The modulus and the lengths are public. The checks on a *private* key
//! (`2 <= x <= p - 2`) compare with `ct::lt_be`; the checks on a peer's public
//! key are on public data.
//!
//! # Known answers for ffdhe2048 and MODP-2048 only
//!
//! NIST's ACVP server publishes sample vectors for `KAS-FFC-SSC` with
//! `ffdhe2048` only (`tests/data/ffdhe2048-acvp-kas-ffc-ssc-aft.json`), and
//! sample vectors for `safePrimes` key generation and key verification with
//! ffdhe2048 and MODP-2048 only (`tests/data/modp2048-acvp-safeprimes.json`
//! holds MODP-2048's: public keys from private keys, and public keys that fail
//! `y^q = 1`). There are none, in the RFCs or elsewhere, for the other eight
//! groups, and no published shared secret for any MODP group. Those are covered
//! by the prime being re-derived from its RFC's formula
//! (`tests::primes_match_the_rfc_formula`,
//! `tests::modp_primes_match_the_rfc_formula`), by `2^q = 1` at every size, by
//! agreement being symmetric, by the wide exponentiation matching both
//! `Modulus::pow` where they overlap and an independent shift-and-add
//! reference where they do not, and, for the MODP groups, by public keys,
//! shared secrets and subgroup verdicts computed with Python's own `pow`
//! (`tests/data/modp-python-crosscheck.json`), which is a cross-check, not a
//! published vector.

mod acvp;
mod primes;

use crate::uint::{cios, finish, neg_inv, select_masks, sqr, Modulus, Uint};
use ic_core::ct;
use ic_core::traits::{Algorithm, KeyAgreement, RandomSource, SelfTest};
use ic_core::{ensure, Result, Zeroize};

/// The widest prime, in bytes and limbs.
const MAX_P_BYTES: usize = 1024;

/// One of the ten groups: public constants.
pub(crate) struct Group {
    /// Ontology identifier.
    id: &'static str,
    /// The prime, as uppercase hex.
    p_hex: &'static str,
    /// Bits of `p`.
    bits: usize,
    /// Bytes of a private key from [`generate_private_key`].
    private_len: usize,
}

impl Group {
    fn size(&self) -> usize {
        self.bits / 8
    }

    /// `p`, big-endian, into the front of `buf`.
    fn prime<'a>(&self, buf: &'a mut [u8; MAX_P_BYTES]) -> Result<&'a mut [u8]> {
        let p = &mut buf[..self.size()];
        ic_core::codec::hex_decode(self.p_hex.as_bytes(), p)?;
        Ok(p)
    }
}

const G2048: Group = Group {
    id: "ffdhe2048",
    p_hex: primes::FFDHE2048_P,
    bits: 2048,
    private_len: 32,
};
const G3072: Group = Group {
    id: "ffdhe3072",
    p_hex: primes::FFDHE3072_P,
    bits: 3072,
    private_len: 40,
};
const G4096: Group = Group {
    id: "ffdhe4096",
    p_hex: primes::FFDHE4096_P,
    bits: 4096,
    private_len: 48,
};
const G6144: Group = Group {
    id: "ffdhe6144",
    p_hex: primes::FFDHE6144_P,
    bits: 6144,
    private_len: 56,
};
const G8192: Group = Group {
    id: "ffdhe8192",
    p_hex: primes::FFDHE8192_P,
    bits: 8192,
    private_len: 64,
};

// The RFC 3526 groups. Private keys are the same lengths as the RFC 7919
// groups' of the same size: SP 800-56A Rev. 3 appendix D gives both families
// the same strength by size, and the rule is twice that strength.
const M2048: Group = Group {
    id: "modp-2048",
    p_hex: primes::MODP2048_P,
    bits: 2048,
    private_len: 32,
};
const M3072: Group = Group {
    id: "modp-3072",
    p_hex: primes::MODP3072_P,
    bits: 3072,
    private_len: 40,
};
const M4096: Group = Group {
    id: "modp-4096",
    p_hex: primes::MODP4096_P,
    bits: 4096,
    private_len: 48,
};
const M6144: Group = Group {
    id: "modp-6144",
    p_hex: primes::MODP6144_P,
    bits: 6144,
    private_len: 56,
};
const M8192: Group = Group {
    id: "modp-8192",
    p_hex: primes::MODP8192_P,
    bits: 8192,
    private_len: 64,
};

/// Big-endian bytes into `L` little-endian limbs. `bytes` is at most `8 L`.
fn to_limbs<const L: usize>(bytes: &[u8]) -> [u64; L] {
    let mut limbs = [0u64; L];
    for (i, chunk) in bytes.rchunks(8).enumerate().take(L) {
        let mut word = [0u8; 8];
        word[8 - chunk.len()..].copy_from_slice(chunk);
        limbs[i] = u64::from_be_bytes(word);
    }
    limbs
}

/// `L` limbs into `out`, big-endian, `out.len() == 8 L`.
fn from_limbs<const L: usize>(limbs: &[u64; L], out: &mut [u8]) {
    for (limb, chunk) in limbs.iter().zip(out.rchunks_mut(8)) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
}

/// `base^exp mod p` for `L` limbs, constant time in `exp`, where `p` has its
/// top limb all ones (every RFC 7919 and RFC 3526 prime does) and `base < p`.
///
/// `exp` is any number of bytes; the number is public. Montgomery arithmetic
/// from `uint`, a four-bit window from the top, and the table read by a scan
/// that touches every entry. See the module documentation.
fn wide_pow<const L: usize>(p: &[u64; L], base: &[u64; L], exp: &[u8]) -> [u64; L] {
    let n0inv = neg_inv(p[0]);
    let mut scratch = [0u64; 2 * (MAX_P_BYTES / 8) + 2];

    // R mod p = 2^(64 L) - p, since p > R / 2.
    let mut one = [0u64; L];
    let mut borrow = 0u64;
    for (o, &w) in one.iter_mut().zip(p) {
        (*o, borrow) = crate::uint::sbb(0, w, borrow);
    }
    // R^2 mod p: 64 L modular doublings of R mod p.
    let mut r2 = one;
    for _ in 0..64 * L {
        let mut shifted = [0u64; L];
        let mut carry = 0u64;
        for (s, &w) in shifted.iter_mut().zip(r2.iter()) {
            *s = (w << 1) | carry;
            carry = w >> 63;
        }
        finish(&mut r2, &shifted, carry, p);
    }

    let mut base_m = [0u64; L];
    cios(&mut scratch, base, &r2, p, n0inv, &mut base_m);

    let mut table = [[0u64; L]; 16];
    table[0] = one;
    table[1] = base_m;
    for k in 2..16 {
        let (done, rest) = table.split_at_mut(k);
        cios(&mut scratch, &done[k - 1], &base_m, p, n0inv, &mut rest[0]);
    }

    let mut acc = one;
    let mut tmp = [0u64; L];
    let mut sel = [0u64; L];
    let mut masks = [0u64; 16];
    for &byte in exp {
        for digit in [byte >> 4, byte & 15] {
            for _ in 0..4 {
                sqr(&mut scratch, &acc, p, n0inv, &mut tmp);
                acc = tmp;
            }
            // Every entry is read and masked; which survives is arithmetic on
            // the digit, which is secret.
            select_masks::<16>(u64::from(digit), &mut masks);
            sel.fill(0);
            for (entry, &mask) in table.iter().zip(&masks) {
                for (o, &e) in sel.iter_mut().zip(entry) {
                    *o |= e & mask;
                }
            }
            cios(&mut scratch, &acc, &sel, p, n0inv, &mut tmp);
            acc = tmp;
        }
    }

    // Out of Montgomery form: multiply by 1.
    let mut unit = [0u64; L];
    unit[0] = 1;
    cios(&mut scratch, &acc, &unit, p, n0inv, &mut tmp);

    for entry in table.iter_mut() {
        entry.zeroize();
    }
    acc.zeroize();
    sel.zeroize();
    masks.zeroize();
    base_m.zeroize();
    scratch.zeroize();
    tmp
}

/// `base^exp mod p`, `base` and the result `k = |p|` bytes, `exp` any length.
fn pow(group: &Group, base: &[u8], exp: &[u8], out: &mut [u8]) -> Result<()> {
    let k = group.size();
    ensure!(
        base.len() == k && out.len() == k,
        InvalidLength,
        "ffdh block"
    );
    let mut p_buf = [0u8; MAX_P_BYTES];
    let p_bytes = group.prime(&mut p_buf)?;
    match group.bits {
        6144 => {
            let p = to_limbs::<96>(p_bytes);
            let mut result = wide_pow::<96>(&p, &to_limbs::<96>(base), exp);
            from_limbs(&result, out);
            result.zeroize();
        }
        8192 => {
            let p = to_limbs::<128>(p_bytes);
            let mut result = wide_pow::<128>(&p, &to_limbs::<128>(base), exp);
            from_limbs(&result, out);
            result.zeroize();
        }
        _ => {
            let p = Uint::from_be_bytes(p_bytes).ok_or(ic_core::err!(Internal, "ffdh prime"))?;
            let m = Modulus::new(p).ok_or(ic_core::err!(Internal, "ffdh prime"))?;
            let base = Uint::from_be_bytes(base)
                .ok_or(ic_core::err!(InvalidLength, "ffdh base too large"))?;
            // Decoded where it lies, not moved in from a returned `Option`
            // (`set_be_bytes`).
            let mut e = Uint::ZERO;
            ensure!(
                e.set_be_bytes(exp),
                InvalidLength,
                "ffdh exponent too large"
            );
            let mut result = Uint::ZERO;
            m.pow_into(&base, &e, exp.len() * 8, &mut result);
            result.to_be_bytes(out);
            result.zeroize();
            e.zeroize();
        }
    }
    Ok(())
}

/// `2 <= v <= p - 2`, for `v` of `|p|` bytes. `p - 2` is `p` with its last byte
/// `0xFD`, because every RFC 7919 and RFC 3526 prime ends in sixty-four one
/// bits.
fn in_range(group: &Group, v: &[u8]) -> Result<ct::Choice> {
    let mut p_buf = [0u8; MAX_P_BYTES];
    let p = group.prime(&mut p_buf)?;
    let k = p.len();
    p[k - 1] = 0xfd;
    let mut two = [0u8; MAX_P_BYTES];
    two[k - 1] = 2;
    // v >= 2 is not v < 2; v <= p - 2 is not p - 2 < v.
    let low = ct::lt_be(v, &two[..k]);
    let high = ct::lt_be(p, v);
    Ok(low.or(high).not())
}

/// `v` left-padded with zeros into `buf[..k]`, or `None` when it is longer.
fn pad<'a>(v: &[u8], k: usize, buf: &'a mut [u8; MAX_P_BYTES]) -> Option<&'a mut [u8]> {
    if v.is_empty() || v.len() > k {
        return None;
    }
    let out = &mut buf[..k];
    out[k - v.len()..].copy_from_slice(v);
    Some(out)
}

/// Check a private key: one to `|p|` bytes, in `[2, p - 2]`. Returns it padded.
fn check_private<'a>(
    group: &Group,
    private_key: &[u8],
    buf: &'a mut [u8; MAX_P_BYTES],
) -> Result<&'a mut [u8]> {
    let padded = pad(private_key, group.size(), buf)
        .ok_or(ic_core::err!(InvalidLength, "ffdh private key length"))?;
    ensure!(
        bool::from(in_range(group, padded)?),
        InvalidParameter,
        "ffdh private key must be in [2, p - 2]"
    );
    Ok(padded)
}

/// SP 800-56A Rev. 3 section 5.6.2.3.1 on a peer's public key: `|p|` bytes,
/// `2 <= y <= p - 2`, and `y^q = 1 (mod p)` with `q = (p - 1) / 2`.
fn validate_public(group: &Group, y: &[u8]) -> Result<()> {
    ic_core::module::operational()?;
    let k = group.size();
    ensure!(y.len() == k, InvalidLength, "ffdh public key length");
    let refused = || ic_core::err!(InvalidParameter, "ffdh public key");
    if !bool::from(in_range(group, y)?) {
        return Err(refused());
    }
    // q = (p - 1) / 2 = p >> 1, since p is odd.
    let mut p_buf = [0u8; MAX_P_BYTES];
    let q = group.prime(&mut p_buf)?;
    let mut carry = 0u8;
    for b in q.iter_mut() {
        let next = *b & 1;
        *b = (*b >> 1) | (carry << 7);
        carry = next;
    }
    let mut r = [0u8; MAX_P_BYTES];
    pow(group, y, q, &mut r[..k])?;
    let mut one = [0u8; MAX_P_BYTES];
    one[k - 1] = 1;
    if !bool::from(ct::eq(&r[..k], &one[..k])) {
        return Err(refused());
    }
    Ok(())
}

/// Bytes of stack below [`public_key_of`] and [`agree_with`] scrubbed on
/// return, in hosted builds (`ic_core::stack_scrub`), for every group. The
/// deepest secret-dependent byte either left below its caller on x86-64 was
/// 55823 bytes for ffdhe2048 to ffdhe4096, which run `Modulus::pow`, on the
/// IFMA, MULX/ADX and portable backends, and 34487 for ffdhe6144 and
/// ffdhe8192, which run `wide_pow`; 64 KiB is the next power of two above
/// both (docs/CONSTANT_TIME.md, "Stack scrubbing after RSA key generation and
/// finite-field Diffie-Hellman").
#[cfg(feature = "std")]
const STACK_SCRUB: usize = 65536;

/// Overwrite the dead frames an exponentiation by the private key left, in
/// hosted builds; nothing without `std`, where a 64 KiB frame does not belong
/// on a constrained stack.
#[inline(always)]
fn scrub_stack() {
    #[cfg(feature = "std")]
    ic_core::stack_scrub::<STACK_SCRUB>();
}

/// `2^x mod p`, into `out` (`|p|` bytes).
///
/// With `std`, the stack below this function is overwritten on return: the
/// exponentiation's dead frames hold its accumulator and the selected table
/// entries, which are secret.
fn public_key_of(group: &Group, private_key: &[u8], out: &mut [u8]) -> Result<()> {
    let outcome = public_key_unscrubbed(group, private_key, out);
    scrub_stack();
    outcome
}

/// [`public_key_of`] in its own frame, so that the exponentiation lives in
/// this frame and below it, where `scrub_stack` reaches once it returns.
#[inline(never)]
fn public_key_unscrubbed(group: &Group, private_key: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    let k = group.size();
    ensure!(out.len() == k, InvalidLength, "ffdh public key buffer");
    let mut buf = [0u8; MAX_P_BYTES];
    let mut two = [0u8; MAX_P_BYTES];
    two[k - 1] = 2;
    let result =
        check_private(group, private_key, &mut buf).and_then(|x| pow(group, &two[..k], x, out));
    buf.zeroize();
    result
}

/// `y^x mod p`, after validating `y`, into `out` (`|p|` bytes).
///
/// With `std`, the stack below this function is overwritten on return, as
/// for [`public_key_of`].
fn agree_with(group: &Group, private_key: &[u8], peer: &[u8], out: &mut [u8]) -> Result<()> {
    let outcome = agree_unscrubbed(group, private_key, peer, out);
    scrub_stack();
    outcome
}

/// [`agree_with`] in its own frame, as [`public_key_unscrubbed`] is.
#[inline(never)]
fn agree_unscrubbed(group: &Group, private_key: &[u8], peer: &[u8], out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    let k = group.size();
    ensure!(out.len() == k, InvalidLength, "ffdh shared secret buffer");
    // The cheap range check on our own key first, then the exponentiation that
    // checks theirs.
    let mut buf = [0u8; MAX_P_BYTES];
    let result = check_private(group, private_key, &mut buf).and_then(|x| {
        validate_public(group, peer)?;
        pow(group, peer, x, out)
    });
    buf.zeroize();
    result?;
    // With y of order q and x in [2, p - 2], 1 comes out only if q divides x.
    let mut one = [0u8; MAX_P_BYTES];
    one[k - 1] = 1;
    if bool::from(ct::eq(out, &one[..k])) {
        out.zeroize();
        return Err(ic_core::err!(InvalidParameter, "ffdh shared secret is 1"));
    }
    Ok(())
}

/// A pairwise-consistency test of the arithmetic: `(g^a)^b = (g^b)^a`, with
/// fixed short exponents, neither equal to the other nor to 1.
fn pairwise(group: &Group) -> Result<()> {
    let k = group.size();
    let (a, b) = ([0x5au8; 16], [0xc3u8; 16]);
    let mut g = [0u8; MAX_P_BYTES];
    g[k - 1] = 2;
    let (mut ya, mut yb) = ([0u8; MAX_P_BYTES], [0u8; MAX_P_BYTES]);
    pow(group, &g[..k], &a, &mut ya[..k])?;
    pow(group, &g[..k], &b, &mut yb[..k])?;
    let (mut zab, mut zba) = ([0u8; MAX_P_BYTES], [0u8; MAX_P_BYTES]);
    pow(group, &yb[..k], &a, &mut zab[..k])?;
    pow(group, &ya[..k], &b, &mut zba[..k])?;
    ensure!(
        ct::verify(&zab[..k], &zba[..k]) && !ct::verify(&ya[..k], &yb[..k]),
        SelfTestFailed,
        "ffdh pairwise consistency"
    );
    // The private keys must not be readable from the output.
    ensure!(!ct::verify(&zab[..k], &g[..k]), SelfTestFailed, "ffdh");
    Ok(())
}

/// Fill `out` with a private key: `out.len()` random bytes with the top bit
/// set. Use the group's `PRIVATE_KEY_LEN`.
pub fn generate_private_key<R: RandomSource + ?Sized>(rng: &mut R, out: &mut [u8]) -> Result<()> {
    ic_core::module::operational()?;
    ensure!(
        (16..=MAX_P_BYTES).contains(&out.len()),
        InvalidLength,
        "ffdh private key length"
    );
    rng.fill(out)?;
    out[0] |= 0x80;
    Ok(())
}

/// Declare one group's type.
macro_rules! ffdh_group {
    ($name:ident, $group:expr, $display:literal, $doc:literal) => {
        #[doc = $doc]
        pub struct $name;

        impl Algorithm for $name {
            const ID: &'static str = $group.id;
            const NAME: &'static str = $display;
        }

        impl KeyAgreement for $name {
            /// See the module documentation: a longer one is accepted.
            const PRIVATE_KEY_LEN: usize = $group.private_len;
            const PUBLIC_KEY_LEN: usize = $group.bits / 8;
            const SHARED_SECRET_LEN: usize = $group.bits / 8;

            fn public_key(private_key: &[u8], out: &mut [u8]) -> Result<()> {
                public_key_of(&$group, private_key, out)
            }

            fn agree(private_key: &[u8], peer_public_key: &[u8], out: &mut [u8]) -> Result<()> {
                agree_with(&$group, private_key, peer_public_key, out)
            }
        }

        impl $name {
            /// Draw a private key of [`KeyAgreement::PRIVATE_KEY_LEN`] bytes
            /// and compute its public key.
            pub fn generate_key_pair<R: RandomSource + ?Sized>(
                rng: &mut R,
                private_key: &mut [u8],
                public_key: &mut [u8],
            ) -> Result<()> {
                ic_core::module::operational()?;
                ensure!(
                    private_key.len() == Self::PRIVATE_KEY_LEN,
                    InvalidLength,
                    "ffdh private key buffer"
                );
                ensure!(
                    public_key.len() == Self::PUBLIC_KEY_LEN,
                    InvalidLength,
                    "ffdh public key buffer"
                );
                generate_private_key(rng, private_key)?;
                let res = public_key_of(&$group, private_key, public_key);
                if res.is_err() {
                    private_key.zeroize();
                }
                res
            }

            /// Check a peer's public key as SP 800-56A Rev. 3 section
            /// 5.6.2.3.1 requires: `|p|` bytes, `2 <= y <= p - 2` and
            /// `y^q = 1 (mod p)`. [`KeyAgreement::agree`] does this itself.
            pub fn validate_public_key(public_key: &[u8]) -> Result<()> {
                validate_public(&$group, public_key)
            }
        }
    };
}

ffdh_group!(
    Ffdhe2048,
    G2048,
    "FFDHE-2048",
    "Finite-field Diffie-Hellman over RFC 7919's ffdhe2048."
);
ffdh_group!(
    Ffdhe3072,
    G3072,
    "FFDHE-3072",
    "Finite-field Diffie-Hellman over RFC 7919's ffdhe3072."
);
ffdh_group!(
    Ffdhe4096,
    G4096,
    "FFDHE-4096",
    "Finite-field Diffie-Hellman over RFC 7919's ffdhe4096."
);
ffdh_group!(
    Ffdhe6144,
    G6144,
    "FFDHE-6144",
    "Finite-field Diffie-Hellman over RFC 7919's ffdhe6144."
);
ffdh_group!(
    Ffdhe8192,
    G8192,
    "FFDHE-8192",
    "Finite-field Diffie-Hellman over RFC 7919's ffdhe8192."
);
ffdh_group!(
    Modp2048,
    M2048,
    "MODP-2048",
    "Finite-field Diffie-Hellman over RFC 3526's 2048-bit MODP group, group 14: SSH's `diffie-hellman-group14-sha256`."
);
ffdh_group!(
    Modp3072,
    M3072,
    "MODP-3072",
    "Finite-field Diffie-Hellman over RFC 3526's 3072-bit MODP group, group 15."
);
ffdh_group!(
    Modp4096,
    M4096,
    "MODP-4096",
    "Finite-field Diffie-Hellman over RFC 3526's 4096-bit MODP group, group 16: SSH's `diffie-hellman-group16-sha512`."
);
ffdh_group!(
    Modp6144,
    M6144,
    "MODP-6144",
    "Finite-field Diffie-Hellman over RFC 3526's 6144-bit MODP group, group 17."
);
ffdh_group!(
    Modp8192,
    M8192,
    "MODP-8192",
    "Finite-field Diffie-Hellman over RFC 3526's 8192-bit MODP group, group 18: SSH's `diffie-hellman-group18-sha512`."
);

fn unhex(hex: &str, out: &mut [u8]) -> Result<()> {
    ic_core::codec::hex_decode(hex.as_bytes(), out)
}

impl SelfTest for Ffdhe2048 {
    /// NIST's ACVP sample vector (`KAS-FFC-SSC`, ffdhe2048), through the whole
    /// of the public API, then the pairwise-consistency test.
    fn self_test() -> Result<()> {
        let (mut x, mut pub_iut, mut pub_server, mut z) =
            ([0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
        unhex(acvp::ACVP_PRIVATE_IUT, &mut x)?;
        unhex(acvp::ACVP_PUBLIC_IUT, &mut pub_iut)?;
        unhex(acvp::ACVP_PUBLIC_SERVER, &mut pub_server)?;
        unhex(acvp::ACVP_Z, &mut z)?;

        let mut got = [0u8; 256];
        <Self as KeyAgreement>::public_key(&x, &mut got)?;
        ensure!(ct::verify(&pub_iut, &got), SelfTestFailed, "ffdhe2048");
        <Self as KeyAgreement>::agree(&x, &pub_server, &mut got)?;
        ensure!(ct::verify(&z, &got), SelfTestFailed, "ffdhe2048");
        // A key outside the subgroup is refused.
        let mut minus_one = [0u8; 256];
        let mut p_buf = [0u8; MAX_P_BYTES];
        minus_one.copy_from_slice(G2048.prime(&mut p_buf)?);
        minus_one[255] = 0xfe;
        ensure!(
            <Self as KeyAgreement>::agree(&x, &minus_one, &mut got).is_err(),
            SelfTestFailed,
            "ffdhe2048"
        );
        pairwise(&G2048)
    }
}

/// The groups with no published vector run the pairwise-consistency test.
macro_rules! pairwise_cast {
    ($name:ident, $group:expr) => {
        impl SelfTest for $name {
            fn self_test() -> Result<()> {
                pairwise(&$group)
            }
        }
    };
}

pairwise_cast!(Ffdhe3072, G3072);
pairwise_cast!(Ffdhe4096, G4096);
pairwise_cast!(Ffdhe6144, G6144);
pairwise_cast!(Ffdhe8192, G8192);

impl SelfTest for Modp2048 {
    /// NIST's ACVP `safePrimes` sample vectors for MODP-2048, through the
    /// public API: key generation case 4's public key from its private key, and
    /// key verification case 16's public key, which is in range and outside the
    /// subgroup, refused. Then agreement between key generation cases 4 and 5,
    /// both ways (NIST publishes no MODP shared secret), and the
    /// pairwise-consistency test.
    fn self_test() -> Result<()> {
        let (mut x4, mut y4, mut x5, mut y5, mut y16) =
            ([0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256], [0u8; 256]);
        unhex(acvp::MODP2048_KEYGEN_4_X, &mut x4)?;
        unhex(acvp::MODP2048_KEYGEN_4_Y, &mut y4)?;
        unhex(acvp::MODP2048_KEYGEN_5_X, &mut x5)?;
        unhex(acvp::MODP2048_KEYGEN_5_Y, &mut y5)?;
        unhex(acvp::MODP2048_KEYVER_16_Y, &mut y16)?;

        let mut got = [0u8; 256];
        <Self as KeyAgreement>::public_key(&x4, &mut got)?;
        ensure!(ct::verify(&y4, &got), SelfTestFailed, "modp-2048");
        ensure!(
            Self::validate_public_key(&y16).is_err(),
            SelfTestFailed,
            "modp-2048"
        );
        let mut theirs = [0u8; 256];
        <Self as KeyAgreement>::agree(&x4, &y5, &mut got)?;
        <Self as KeyAgreement>::agree(&x5, &y4, &mut theirs)?;
        ensure!(ct::verify(&got, &theirs), SelfTestFailed, "modp-2048");
        got.zeroize();
        theirs.zeroize();
        pairwise(&M2048)
    }
}

pairwise_cast!(Modp3072, M3072);
pairwise_cast!(Modp4096, M4096);
pairwise_cast!(Modp6144, M6144);
pairwise_cast!(Modp8192, M8192);

#[cfg(test)]
mod tests;
