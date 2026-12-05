//! Identity sets: one person's identities, one per suite, bound together by
//! a signature from every member.
//!
//! IronChat's default policy (`cnsa_first`) has to reach contacts that only
//! have the fallback suite, so each user holds one identity per suite and
//! publishes them as an [`IdentitySet`]. Each conversation then runs on the
//! strongest suite both sets share ([`IdentitySet::strongest_common`],
//! [`select_bundle_for_set`]), and people compare one safety number over
//! both sets ([`crate::safety_number_set`]).
//!
//! # Encoding
//!
//! ```text
//! body = u8 version (1) || u8 count (1 or 2)
//!        || member_1 || ... || member_count     sorted by suite code, unique
//! member = IdentityPublic::to_bytes()           its suite code, then its keys
//!                                               and binding signature
//! set  = body || sig_1 || ... || sig_count      each in its member's suite's
//!                                               wire form (96 or 64 bytes)
//! sig_i = Sign_i(LABEL || u8 len(id(S_i)) || id(S_i) || body)
//! LABEL = "IronCrypto-ic-ratchet-v1 identity-set v1"
//! ```
//!
//! Every member's signing key signs the whole body, under its own suite's
//! scheme (ECDSA P-384 with SHA-384, low-s, or Ed25519) and a label that
//! names its suite. A set is accepted only if every signature verifies, so
//! a member cannot be stripped (the remaining member's signature covers a
//! count and a body that included it), swapped for another identity of the
//! same suite (its owner did not sign the rest), or added (the existing
//! members did not sign a body that contains it). The body has exactly one
//! encoding for a given set of identities: members sorted by suite code,
//! each suite at most once, nothing after the last signature.
//!
//! # The downgrade rule (the app's to enforce)
//!
//! A contact whose set has ever been seen with a CNSA 2.0 member must never
//! afterwards be accepted on the X25519 suite: not from an X25519-only set,
//! not from an X25519 bundle, not from an initial message of the X25519
//! suite. Which contacts were seen with what is app state (IronChat's
//! contact store), so ic-ratchet cannot enforce it alone; it gives the app
//! what it needs: [`IdentitySet::has`] to record `has(Suite::Cnsa2)` when a
//! contact's set is first verified, [`crate::Session::suite`] and
//! [`crate::PendingAccept::suite`] to check every session against that
//! record, and `SuitePolicy::Cnsa2Exclusive` to refuse the fallback outright
//! for such a contact. A set that loses its CNSA member also changes the
//! safety number.

use crate::identity::{verify_signature, Identity, IdentityPublic};
use crate::prekey::PrekeyBundle;
use crate::suite::{Suite, SuitePolicy, SuiteReport, SUITE_MISMATCH, SUITE_REFUSED};
use crate::wire::Reader;
use alloc::vec::Vec;
use ic_core::traits::RandomSource;
use ic_core::{Error, ErrorKind, Result};

/// The label every member's signature starts with, before its suite id.
pub(crate) const LABEL: &[u8] = b"IronCrypto-ic-ratchet-v1 identity-set v1";
/// The encoding's version.
const VERSION: u8 = 1;
/// At most one member per suite.
pub const MAX_MEMBERS: usize = Suite::PREFERENCE.len();

/// The encoding is not a set's: an unknown version, a count of zero or more
/// than [`MAX_MEMBERS`], or a member cut short.
pub const SET_MALFORMED: Error = Error::new(
    ErrorKind::MalformedEncoding,
    "ic-ratchet: identity set malformed",
);
/// Two members of one suite.
pub const SET_DUPLICATE_SUITE: Error = Error::new(
    ErrorKind::MalformedEncoding,
    "ic-ratchet: identity set has two members of one suite",
);
/// Members not in ascending order of suite code, so not the canonical
/// encoding.
pub const SET_NOT_CANONICAL: Error = Error::new(
    ErrorKind::MalformedEncoding,
    "ic-ratchet: identity set members not sorted by suite code",
);
/// Bytes after the last signature.
pub const SET_TRAILING_BYTES: Error = Error::new(
    ErrorKind::MalformedEncoding,
    "ic-ratchet: bytes after the identity set",
);
/// A member's signature over the set is missing or does not verify.
pub const SET_BAD_SIGNATURE: Error = Error::new(
    ErrorKind::AuthenticationFailed,
    "ic-ratchet: identity set signature missing or invalid",
);
/// A bundle offered for the chosen suite is not of the set's member for
/// that suite, or no bundle of that suite was offered.
pub const SET_BUNDLE_MISMATCH: Error = Error::new(
    ErrorKind::InvalidParameter,
    "ic-ratchet: no bundle of the chosen suite from the set's member",
);

/// The message member `suite` signs: the label, the suite's id, the body.
pub(crate) fn set_message(suite: Suite, body: &[u8]) -> Vec<u8> {
    let id = suite.id().as_bytes();
    let mut m = Vec::with_capacity(LABEL.len() + 1 + id.len() + body.len());
    m.extend_from_slice(LABEL);
    m.push(id.len() as u8);
    m.extend_from_slice(id);
    m.extend_from_slice(body);
    m
}

/// One person's identities, at most one per suite, each signing the rest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IdentitySet {
    members: Vec<IdentityPublic>,
    signatures: Vec<Vec<u8>>,
}

impl IdentitySet {
    /// Make a set from local identities, each signing it. One or two
    /// identities, of different suites, in any order; they are sorted by
    /// suite code. A [`crate::SoftwareIdentity`] takes part through its
    /// [`crate::SoftwareIdentity::identity`]. Each signature is checked after
    /// it is made, so a key holder that signs wrongly is caught here.
    pub fn sign(identities: &[&Identity<'_>], rng: &mut dyn RandomSource) -> Result<Self> {
        if identities.is_empty() || identities.len() > MAX_MEMBERS {
            return Err(SET_MALFORMED);
        }
        let mut sorted: Vec<&Identity<'_>> = identities.to_vec();
        sorted.sort_by_key(|i| i.suite().code());
        if sorted.windows(2).any(|w| w[0].suite() == w[1].suite()) {
            return Err(SET_DUPLICATE_SUITE);
        }
        let members: Vec<IdentityPublic> = sorted.iter().map(|i| i.public().clone()).collect();
        let body = body_of(&members);
        let mut signatures = Vec::with_capacity(sorted.len());
        for id in &sorted {
            let message = set_message(id.suite(), &body);
            let sig = id.sign(&message, rng)?;
            verify_signature(id.suite(), id.public().signing_key(), &message, &sig)?;
            signatures.push(sig);
        }
        Ok(Self {
            members,
            signatures,
        })
    }

    /// Parse a set: the encoding must be canonical, every member's binding
    /// and every member's signature over the set must verify, and nothing may
    /// follow. Refusals: [`SET_MALFORMED`], [`SET_DUPLICATE_SUITE`],
    /// [`SET_NOT_CANONICAL`], [`SET_TRAILING_BYTES`], [`SET_BAD_SIGNATURE`];
    /// a member whose own binding fails is refused as `IdentityPublic`
    /// refuses it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let version = r.u8().map_err(|_| SET_MALFORMED)?;
        let count = r.u8().map_err(|_| SET_MALFORMED)? as usize;
        if version != VERSION || count == 0 || count > MAX_MEMBERS {
            return Err(SET_MALFORMED);
        }
        let mut members: Vec<IdentityPublic> = Vec::with_capacity(count);
        for _ in 0..count {
            // The member's suite code first: duplicates and order are refused
            // before anything is verified.
            let code = *bytes
                .get(bytes.len() - r.remaining())
                .ok_or(SET_MALFORMED)?;
            let suite = Suite::from_code(code).map_err(|_| SET_MALFORMED)?;
            if let Some(last) = members.last() {
                if last.suite() == suite {
                    return Err(SET_DUPLICATE_SUITE);
                }
                if last.suite().code() > code {
                    return Err(SET_NOT_CANONICAL);
                }
            }
            let member = IdentityPublic::read(&mut r).map_err(|e| {
                if e.kind() == ErrorKind::MalformedEncoding || e.kind() == ErrorKind::InvalidLength
                {
                    SET_MALFORMED
                } else {
                    e
                }
            })?;
            members.push(member);
        }
        let body_len = bytes.len() - r.remaining();
        let body = &bytes[..body_len];
        let mut signatures = Vec::with_capacity(count);
        for member in &members {
            let suite = member.suite();
            let sig = r
                .take(suite.signature_len())
                .map_err(|_| SET_BAD_SIGNATURE)?;
            verify_signature(suite, member.signing_key(), &set_message(suite, body), sig).map_err(
                |e| {
                    if e.kind() == ErrorKind::ModuleErrorState {
                        e
                    } else {
                        SET_BAD_SIGNATURE
                    }
                },
            )?;
            signatures.push(sig.to_vec());
        }
        if r.remaining() != 0 {
            return Err(SET_TRAILING_BYTES);
        }
        Ok(Self {
            members,
            signatures,
        })
    }

    /// The canonical encoding: the body, then every member's signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = body_of(&self.members);
        for s in &self.signatures {
            out.extend_from_slice(s);
        }
        out
    }

    /// The members, sorted by suite code.
    pub fn members(&self) -> &[IdentityPublic] {
        &self.members
    }

    /// The member of `suite`, if the set has one.
    pub fn get(&self, suite: Suite) -> Option<&IdentityPublic> {
        self.members.iter().find(|m| m.suite() == suite)
    }

    /// Whether the set has a member of `suite`. Record `has(Suite::Cnsa2)`
    /// for a contact, and never accept that contact on the X25519 suite
    /// afterwards (the module documentation's downgrade rule).
    pub fn has(&self, suite: Suite) -> bool {
        self.get(suite).is_some()
    }

    /// The suites of the members, sorted by suite code.
    pub fn suites(&self) -> impl Iterator<Item = Suite> + '_ {
        self.members.iter().map(|m| m.suite())
    }

    /// The most preferred suite both sets have that `policy` admits.
    ///
    /// Under [`SuitePolicy::Cnsa2Exclusive`] a set (either one) without a CNSA
    /// 2.0 member is refused with [`SUITE_REFUSED`]. Two sets that share no
    /// suite are refused with [`SUITE_MISMATCH`]; if they share only a suite
    /// the policy refuses, with [`SUITE_REFUSED`].
    pub fn strongest_common(&self, other: &IdentitySet, policy: SuitePolicy) -> Result<Suite> {
        for set in [self, other] {
            if !set.suites().any(|s| policy.permits(s)) {
                return Err(SUITE_REFUSED);
            }
        }
        let mut refused = false;
        for suite in Suite::PREFERENCE {
            if self.has(suite) && other.has(suite) {
                if policy.permits(suite) {
                    return Ok(suite);
                }
                refused = true;
            }
        }
        Err(if refused {
            SUITE_REFUSED
        } else {
            SUITE_MISMATCH
        })
    }

    /// The key bytes the set safety number covers: the version, the count,
    /// and each member's suite code, suite id, signing key and agreement key,
    /// in the set's order. Signatures (the members' bindings and the set
    /// signatures) are left out: they are verified when the set is parsed,
    /// and a key holder whose signatures are randomised must not change the
    /// number by signing again.
    pub(crate) fn fingerprint_input(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(VERSION);
        out.push(self.members.len() as u8);
        for m in &self.members {
            let id = m.suite().id().as_bytes();
            out.push(m.suite().code());
            out.push(id.len() as u8);
            out.extend_from_slice(id);
            out.extend_from_slice(&(m.signing_key().len() as u16).to_be_bytes());
            out.extend_from_slice(m.signing_key());
            out.extend_from_slice(&(m.agreement_key().len() as u16).to_be_bytes());
            out.extend_from_slice(m.agreement_key());
        }
        out
    }
}

fn body_of(members: &[IdentityPublic]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(VERSION);
    out.push(members.len() as u8);
    for m in members {
        out.extend_from_slice(&m.to_bytes());
    }
    out
}

/// [`crate::select_bundle`] for a contact known by an [`IdentitySet`]: the
/// suite is `local.strongest_common(peer, policy)`, and the bundle must be of
/// that suite and of the peer set's member for it, with every prekey
/// signature valid under that member's key.
///
/// No weaker bundle is taken in its place: a server that withholds the
/// contact's CNSA 2.0 bundle gets [`SET_BUNDLE_MISMATCH`], not a session on
/// the fallback. A bundle of the chosen suite from another identity is
/// skipped; if none is the member's, the same error.
pub fn select_bundle_for_set<'b>(
    policy: SuitePolicy,
    local: &IdentitySet,
    peer: &IdentitySet,
    offered: &'b [PrekeyBundle],
) -> Result<(&'b PrekeyBundle, SuiteReport)> {
    let suite = local.strongest_common(peer, policy)?;
    let member = peer.get(suite).ok_or(SET_BUNDLE_MISMATCH)?;
    for bundle in offered {
        if bundle.suite() == suite && bundle.identity().same_keys(member) {
            bundle.verify().map_err(|e| {
                if e.kind() == ErrorKind::ModuleErrorState {
                    e
                } else {
                    SET_BUNDLE_MISMATCH
                }
            })?;
            return Ok((bundle, SuiteReport::for_suite(suite)));
        }
    }
    Err(SET_BUNDLE_MISMATCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each member's signed message names its suite: the same body under the
    /// two suites gives two different messages, each starting with the label
    /// and the suite's own length-prefixed id.
    #[test]
    fn the_signed_message_names_the_suite() {
        let body = [1u8, 1, 2, 3];
        let c = set_message(Suite::Cnsa2, &body);
        let x = set_message(Suite::X25519, &body);
        assert_ne!(c, x);
        for (m, s) in [(&c, Suite::Cnsa2), (&x, Suite::X25519)] {
            let id = s.id().as_bytes();
            assert_eq!(&m[..LABEL.len()], LABEL);
            assert_eq!(m[LABEL.len()] as usize, id.len());
            assert_eq!(&m[LABEL.len() + 1..LABEL.len() + 1 + id.len()], id);
            assert_eq!(&m[LABEL.len() + 1 + id.len()..], &body);
        }
    }
}
