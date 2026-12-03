//! Safety numbers: what two people compare to know they hold each other's
//! identity keys, covering both keys of each identity.
//!
//! IronCrypto's own definition (PQXDH section 4.1 leaves the method out of
//! scope). For a party whose identity is of suite `S`, with signing key
//! `IK_sign`, agreement key `IK_agree` and account identifier `acct`:
//!
//! ```text
//! F = SHA-512("IronCrypto-ic-ratchet-v1 safety number" || u16be(2)
//!             || u8 code(S) || u8 len(id(S)) || id(S)
//!             || u16be(len(IK_sign)) || IK_sign
//!             || u16be(len(IK_agree)) || IK_agree
//!             || u32be(len(acct)) || acct)
//! digits(F) = for i in 0..6: u40be(F[5i .. 5i+5]) mod 100000, five digits each
//! ```
//!
//! The suite (its code and its id, `cnsa2-p384-mlkem1024` or
//! `pq-x25519-mlkem1024`) is bound into `F`, and nothing else in `F` depends
//! on the suite, so two identities whose key bytes are equal but whose suites
//! differ have different safety numbers. A person comparing numbers therefore
//! also confirms both ends see the same suite; a downgrade to the fallback
//! suite changes the number. Show [`crate::Suite::id`] beside the number and
//! on contact cards.
//!
//! The safety number is the two 30-digit strings in ascending order (byte
//! comparison of the ASCII digits): 60 digits, the same on both ends. Thirty
//! digits is about 99.7 bits per party. It is rendered as twelve groups of
//! five digits separated by single ASCII spaces, 71 characters
//! ([`SafetyNumber::rendered`]); typed input matches if its digits, with every
//! other character ignored, are the 60 digits ([`SafetyNumber::matches`]).
//! The scannable form is `0x02 || the two 32-byte prefixes of F` in the same
//! order as the digits. The account identifier is the app's stable account id
//! (IronChat's user id); an app with none passes the empty string on both
//! ends, and the number then covers the keys alone. Including the account identifier makes PQXDH section 4.10's identity
//! misbinding harder: an attacker must lie about it too.

use crate::identity::IdentityPublic;
use crate::suite::Suite;
use ic_core::traits::internal::Digest;
use ic_hash::Sha512;

/// Shared by both suites, so that only the suite fields tell them apart.
const LABEL: &[u8] = b"IronCrypto-ic-ratchet-v1 safety number";
/// Version 2 binds the suite.
const VERSION: u16 = 2;
/// Length of [`SafetyNumber::rendered`]: twelve groups of five and eleven
/// spaces.
pub const RENDERED_LEN: usize = 12 * 5 + 11;
/// Length of [`SafetyNumber::scannable`].
pub const SCANNABLE_LEN: usize = 1 + 64;

fn fingerprint(id: &IdentityPublic, account: &[u8]) -> [u8; 64] {
    fingerprint_parts(id.suite(), id.signing_key(), id.agreement_key(), account)
}

/// `F` from its parts; separate so a test can hold the key bytes fixed and
/// vary only the suite.
pub(crate) fn fingerprint_parts(
    suite: Suite,
    sign: &[u8],
    agree: &[u8],
    account: &[u8],
) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(LABEL);
    h.update(&VERSION.to_be_bytes());
    let id = suite.id().as_bytes();
    h.update(&[suite.code(), id.len() as u8]);
    h.update(id);
    h.update(&(sign.len() as u16).to_be_bytes());
    h.update(sign);
    h.update(&(agree.len() as u16).to_be_bytes());
    h.update(agree);
    h.update(&(account.len() as u32).to_be_bytes());
    h.update(account);
    let mut out = [0u8; 64];
    out.copy_from_slice(h.finalize().as_ref());
    out
}

fn digits(f: &[u8; 64]) -> [u8; 30] {
    let mut out = [b'0'; 30];
    for i in 0..6 {
        let mut v = f[5 * i..5 * i + 5]
            .iter()
            .fold(0u64, |a, b| (a << 8) | *b as u64)
            % 100_000;
        for j in (0..5).rev() {
            out[5 * i + j] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    out
}

/// The safety number of two identities.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SafetyNumber {
    digits: [u8; 60],
    scannable: [u8; SCANNABLE_LEN],
}

impl SafetyNumber {
    /// Sixty ASCII digits, the same on both ends; show them in groups of five.
    pub fn digits(&self) -> &[u8; 60] {
        &self.digits
    }

    /// The display form: `"12345 67890 ..."`, twelve groups of five digits
    /// separated by single spaces.
    pub fn rendered(&self) -> [u8; RENDERED_LEN] {
        let mut out = [b' '; RENDERED_LEN];
        for (g, group) in self.digits.chunks(5).enumerate() {
            out[6 * g..6 * g + 5].copy_from_slice(group);
        }
        out
    }

    /// Whether typed `input` is this number: its ASCII digits, every other
    /// character ignored, must be exactly the 60 digits. Constant time in the
    /// digits once the count is known.
    pub fn matches(&self, input: &[u8]) -> bool {
        let mut typed = [0u8; 60];
        let mut n = 0usize;
        for b in input.iter().filter(|b| b.is_ascii_digit()) {
            if n == typed.len() {
                return false;
            }
            typed[n] = *b;
            n += 1;
        }
        n == typed.len() && ic_core::ct::verify(&self.digits, &typed)
    }

    /// The bytes for a QR code.
    pub fn scannable(&self) -> &[u8; SCANNABLE_LEN] {
        &self.scannable
    }

    /// Whether a scanned code is this one, in constant time.
    pub fn matches_scanned(&self, scanned: &[u8]) -> bool {
        ic_core::ct::verify(&self.scannable, scanned)
    }
}

/// The safety number for identities `a` and `b` with their account
/// identifiers. Symmetric: swapping the parties gives the same number.
pub fn safety_number(
    a: &IdentityPublic,
    a_account: &[u8],
    b: &IdentityPublic,
    b_account: &[u8],
) -> SafetyNumber {
    let fa = fingerprint(a, a_account);
    let fb = fingerprint(b, b_account);
    let (da, db) = (digits(&fa), digits(&fb));
    let (first, second, f1, f2) = if da <= db {
        (da, db, fa, fb)
    } else {
        (db, da, fb, fa)
    };
    let mut d = [0u8; 60];
    d[..30].copy_from_slice(&first);
    d[30..].copy_from_slice(&second);
    let mut s = [0u8; SCANNABLE_LEN];
    s[0] = VERSION as u8;
    s[1..33].copy_from_slice(&f1[..32]);
    s[33..].copy_from_slice(&f2[..32]);
    SafetyNumber {
        digits: d,
        scannable: s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The suite is bound into the fingerprint: the same key bytes and account
    /// under the two suites give different fingerprints, and so different
    /// safety numbers.
    #[test]
    fn the_suite_is_bound_into_the_fingerprint() {
        for len in [32usize, 97] {
            let sign = alloc::vec![0x5au8; len];
            let agree = alloc::vec![0xa5u8; len];
            let c = fingerprint_parts(Suite::Cnsa2, &sign, &agree, b"acct");
            let x = fingerprint_parts(Suite::X25519, &sign, &agree, b"acct");
            assert_ne!(c, x);
            assert_ne!(digits(&c), digits(&x));
            // And it is deterministic.
            assert_eq!(c, fingerprint_parts(Suite::Cnsa2, &sign, &agree, b"acct"));
        }
    }
}
