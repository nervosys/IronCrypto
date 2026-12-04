//! Suites: which primitives a session runs on, how the choice is bound into
//! the protocol, the policy that admits a suite, and the report that says
//! which one a session reached.
//!
//! # The two suites
//!
//! | | [`Suite::Cnsa2`] (default) | [`Suite::X25519`] (PQ fallback) |
//! |---|---|---|
//! | PQXDH `curve` and DH ratchet | ECDH P-384 | X25519 |
//! | identity and prekey signatures | ECDSA P-384 with SHA-384 | Ed25519 |
//! | PQXDH `pqkem`, SCKA KEM | ML-KEM-1024 | ML-KEM-1024 |
//! | `hash` (HKDF, HMAC, transcript) | SHA-512 | SHA-256 |
//! | `aead` (ENCRYPT, HENCRYPT, blobs) | AES-256-GCM | ChaCha20-Poly1305 |
//! | sealed-sender KEM | MLKEM1024-P384 | X-Wing |
//!
//! [`Suite::Cnsa2`] implements the recommendations of NSA's CNSA 2.0 (CSA
//! PP-26-4956 Table I: ML-KEM-1024, SHA-384 or SHA-512, AES-256) with the P-384
//! halves of Table II for the classical part of the hybrid (ECDH and ECDSA
//! P-384). It is not "compliant", "validated" or "approved": IronCrypto is not
//! CMVP validated, and Signal's PQXDH names only curve25519 and curve448, so
//! this suite deviates from the specification; the crate documentation lists
//! each deviation and why the security argument carries over.
//!
//! Neither suite is classical-only, and none ever will be: every suite keys
//! the session from ML-KEM-1024 and an elliptic curve together (PQXDH), and
//! every message from both ratchets (the Triple Ratchet). [`Suite::is_hybrid`]
//! says so for each, and a test keeps it true.
//!
//! # Binding
//!
//! The suite is bound three ways, so the two can never be confused and a
//! downgrade cannot be silent:
//!
//! 1. **Keys.** Every protocol string differs between the suites (PQXDH's
//!    `info`, `SPQR_PROTOCOL_INFO`, the Braid's `PROTOCOL_INFO`,
//!    `TR_PROTOCOL_INFO`, and every label: [`crate::kdf::Labels`]), and so do
//!    the hash and the curve, so no key of one suite can equal a key of the
//!    other.
//! 2. **Encodings.** Every top-level encoding starts with, or carries right
//!    after its version byte, the suite's [`Suite::code`]: identities, mailbox
//!    keys, bundles (through the identity), envelopes, sealed envelopes and
//!    state blobs. A reader refuses a code it does not know, and a session
//!    refuses an envelope of the other suite with [`SUITE_MISMATCH`].
//! 3. **Policy.** [`SuitePolicy::Cnsa2Exclusive`] refuses the X25519 suite
//!    wherever a suite enters (starting, accepting or loading a session, or
//!    choosing a bundle) with [`SUITE_REFUSED`], before any secret is
//!    computed.
//!
//! # Negotiation
//!
//! PQXDH has no negotiation round: the initiator takes the responder's
//! bundle as published. An identity is of one suite (its keys are), and both
//! identities of a session must be of the same suite, because PQXDH's DH1 is
//! between the initiator's identity key and the responder's prekey. A person
//! who wants to reach peers that have only an X25519 identity holds a CNSA
//! identity and an X25519 one, and publishes a bundle for each;
//! [`select_bundle`] takes the CNSA bundle whenever both sides have one, and
//! the X25519 bundle only when the policy permits it and nothing better is
//! offered. [`SuiteReport`] then says, machine-readably, which suite was
//! reached and, for the fallback, why and what the peer can do about it.

use crate::agreement::AgreementAlgorithm;
use crate::prekey::PrekeyBundle;
use alloc::string::String;
use ic_core::sig::SignatureAlgorithm;
use ic_core::{Error, ErrorKind, Result};

/// A cipher suite: the primitives a session, an identity and its prekeys run
/// on. See the [module documentation](self).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Suite {
    /// CNSA 2.0 first: ML-KEM-1024 with ECDH P-384, ECDSA P-384 with SHA-384,
    /// SHA-512, AES-256-GCM. The default for new identities and sessions.
    Cnsa2,
    /// The post-quantum fallback: ML-KEM-1024 with X25519, Ed25519, SHA-256,
    /// ChaCha20-Poly1305. For peers without a CNSA identity; refused by
    /// [`SuitePolicy::Cnsa2Exclusive`].
    X25519,
}

impl Default for Suite {
    fn default() -> Self {
        Suite::DEFAULT
    }
}

impl Suite {
    /// The suite new identities, prekey stores and sessions use when none is
    /// chosen.
    pub const DEFAULT: Suite = Suite::Cnsa2;

    /// Every suite, most preferred first.
    pub const PREFERENCE: [Suite; 2] = [Suite::Cnsa2, Suite::X25519];

    /// The suite's stable identifier, for logs, contact cards, safety-number
    /// displays and JSON.
    pub const fn id(self) -> &'static str {
        match self {
            Suite::Cnsa2 => "cnsa2-p384-mlkem1024",
            Suite::X25519 => "pq-x25519-mlkem1024",
        }
    }

    /// The byte every encoding carries for the suite. Stable.
    pub const fn code(self) -> u8 {
        match self {
            Suite::X25519 => 0x01,
            Suite::Cnsa2 => 0x02,
        }
    }

    /// The suite with code `code`; an unknown code is refused with
    /// `MalformedEncoding`.
    pub fn from_code(code: u8) -> Result<Suite> {
        match code {
            0x01 => Ok(Suite::X25519),
            0x02 => Ok(Suite::Cnsa2),
            _ => Err(ic_core::err!(
                MalformedEncoding,
                "ic-ratchet: unknown suite"
            )),
        }
    }

    /// The suite with identifier `id`, if there is one.
    pub fn from_id(id: &str) -> Option<Suite> {
        Suite::PREFERENCE.into_iter().find(|s| s.id() == id)
    }

    /// Whether this is the CNSA 2.0 suite.
    pub const fn is_cnsa2(self) -> bool {
        matches!(self, Suite::Cnsa2)
    }

    /// Whether the suite keys sessions and messages from a post-quantum KEM
    /// and an elliptic curve together. True of every suite: nothing in this
    /// crate is classical-only.
    pub const fn is_hybrid(self) -> bool {
        match self {
            Suite::Cnsa2 | Suite::X25519 => true,
        }
    }

    /// A one-line description of the suite's primitives.
    pub const fn description(self) -> &'static str {
        match self {
            Suite::Cnsa2 => {
                "CNSA 2.0 suite: ML-KEM-1024 + ECDH P-384, ECDSA P-384/SHA-384, \
                 HKDF/HMAC-SHA-512, AES-256-GCM"
            }
            Suite::X25519 => {
                "post-quantum fallback suite: ML-KEM-1024 + X25519, Ed25519, \
                 HKDF/HMAC-SHA-256, ChaCha20-Poly1305"
            }
        }
    }

    /// The signature algorithm of the suite's identities.
    pub const fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Suite::Cnsa2 => SignatureAlgorithm::EcdsaP384Sha384,
            Suite::X25519 => SignatureAlgorithm::Ed25519,
        }
    }

    /// The key-agreement algorithm of the suite's identities, prekeys and
    /// ratchet.
    pub const fn agreement_algorithm(self) -> AgreementAlgorithm {
        match self {
            Suite::Cnsa2 => AgreementAlgorithm::EcdhP384,
            Suite::X25519 => AgreementAlgorithm::X25519,
        }
    }

    /// Length of a public agreement key on the wire: 97 (SEC1 uncompressed)
    /// or 32.
    pub(crate) const fn ec_public_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 97,
            Suite::X25519 => 32,
        }
    }

    /// Length of a private agreement key: a P-384 scalar or an X25519 secret.
    pub(crate) const fn ec_secret_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 48,
            Suite::X25519 => 32,
        }
    }

    /// Length of a DH output: the P-384 x-coordinate or the X25519 output.
    pub(crate) const fn dh_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 48,
            Suite::X25519 => 32,
        }
    }

    /// Length of PQXDH's `F`: 32 0xFF bytes for curve25519 (PQXDH section
    /// 2.2); 48 for P-384, the length of a P-384 field element and scalar.
    pub(crate) const fn f_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 48,
            Suite::X25519 => 32,
        }
    }

    /// Length of a public signing key on the wire: 97 or 32.
    pub(crate) const fn sign_public_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 97,
            Suite::X25519 => 32,
        }
    }

    /// Length of a signature on the wire: ECDSA's fixed-width `r || s` (96)
    /// or Ed25519's 64.
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 96,
            Suite::X25519 => 64,
        }
    }

    /// Length of a private signing key: a P-384 scalar or an Ed25519 seed.
    pub(crate) const fn sign_secret_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 48,
            Suite::X25519 => 32,
        }
    }

    /// `EncodeEC`'s type byte for an agreement key (PQXDH section 2.1).
    pub(crate) const fn type_agree(self) -> u8 {
        match self {
            Suite::Cnsa2 => crate::identity::TYPE_P384,
            Suite::X25519 => crate::identity::TYPE_X25519,
        }
    }

    /// `EncodeEC`'s type byte for a signing key.
    pub(crate) const fn type_sign(self) -> u8 {
        match self {
            Suite::Cnsa2 => crate::identity::TYPE_ECDSA_P384,
            Suite::X25519 => crate::identity::TYPE_ED25519,
        }
    }

    /// Output length of the suite's hash, and of its HMAC: 64 or 32.
    pub(crate) const fn hash_len(self) -> usize {
        match self {
            Suite::Cnsa2 => 64,
            Suite::X25519 => 32,
        }
    }

    /// The sealed-sender mailbox key's encapsulation key length.
    pub(crate) const fn mailbox_ek_len(self) -> usize {
        match self {
            Suite::Cnsa2 => ic_hpke::mlkem1024_p384::ENCAPS_KEY_LEN,
            Suite::X25519 => ic_hpke::xwing::ENCAPS_KEY_LEN,
        }
    }

    /// The sealed-sender KEM ciphertext length.
    pub(crate) const fn mailbox_ct_len(self) -> usize {
        match self {
            Suite::Cnsa2 => ic_hpke::mlkem1024_p384::CIPHERTEXT_LEN,
            Suite::X25519 => ic_hpke::xwing::CIPHERTEXT_LEN,
        }
    }

    /// The suite's protocol strings.
    pub const fn labels(self) -> &'static crate::kdf::Labels {
        match self {
            Suite::Cnsa2 => &crate::kdf::CNSA2_LABELS,
            Suite::X25519 => &crate::kdf::X25519_LABELS,
        }
    }
}

/// Which suites a caller admits.
///
/// The default, [`SuitePolicy::CnsaFirst`], prefers the CNSA 2.0 suite and
/// still admits the X25519 post-quantum fallback, so that peers without a
/// CNSA identity stay reachable. [`SuitePolicy::Cnsa2Exclusive`] admits only
/// the CNSA 2.0 suite (CSA PP-26-4956 action 5: "configure the product to
/// exclusively use the approved cryptography profile").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum SuitePolicy {
    /// CNSA 2.0 first, the X25519 suite as the post-quantum fallback.
    #[default]
    CnsaFirst,
    /// CNSA 2.0 only; the X25519 suite is refused with [`SUITE_REFUSED`].
    Cnsa2Exclusive,
}

impl SuitePolicy {
    /// The policy's stable identifier.
    pub const fn id(self) -> &'static str {
        match self {
            SuitePolicy::CnsaFirst => "cnsa-first",
            SuitePolicy::Cnsa2Exclusive => "cnsa2-exclusive",
        }
    }

    /// Whether the policy admits `suite`.
    pub const fn permits(self, suite: Suite) -> bool {
        match self {
            SuitePolicy::CnsaFirst => true,
            SuitePolicy::Cnsa2Exclusive => suite.is_cnsa2(),
        }
    }

    /// Admit `suite`, or say why not.
    pub fn admit(self, suite: Suite) -> core::result::Result<(), SuiteError> {
        if self.permits(suite) {
            Ok(())
        } else {
            Err(SuiteError::Refused {
                suite,
                policy: self,
            })
        }
    }

    /// [`Self::admit`] as an `ic_core` error ([`SUITE_REFUSED`]).
    pub(crate) fn check(self, suite: Suite) -> Result<()> {
        self.admit(suite).map_err(Error::from)
    }
}

/// The error every refusal by [`SuitePolicy::Cnsa2Exclusive`] returns, and
/// only such a refusal. Compare with `==`: `ic_core::Error` is `Copy` and
/// `PartialEq`, and no other failure in this crate has this context.
pub const SUITE_REFUSED: Error = Error::new(
    ErrorKind::InvalidParameter,
    "ic-ratchet: suite refused by the cnsa2-exclusive policy",
);

/// The error every suite mismatch returns: an identity, bundle, envelope,
/// prekey store or blob of one suite met with a session or identity of the
/// other. Compare with `==`.
pub const SUITE_MISMATCH: Error = Error::new(
    ErrorKind::InvalidParameter,
    "ic-ratchet: the suites of the session's parts differ",
);

/// Why a suite was not admitted, with the suites involved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SuiteError {
    /// The policy does not admit the suite.
    Refused {
        /// The suite offered.
        suite: Suite,
        /// The policy that refused it.
        policy: SuitePolicy,
    },
    /// Two parts that must share a suite do not.
    Mismatch {
        /// The suite required (the local identity's, the session's).
        expected: Suite,
        /// The suite found.
        found: Suite,
    },
}

impl SuiteError {
    /// Which suite error, if any, `e` is.
    pub fn kind_of(e: &Error) -> Option<SuiteErrorKind> {
        if *e == SUITE_REFUSED {
            Some(SuiteErrorKind::Refused)
        } else if *e == SUITE_MISMATCH {
            Some(SuiteErrorKind::Mismatch)
        } else {
            None
        }
    }
}

/// The two kinds of [`SuiteError`], as recognised in an `ic_core::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteErrorKind {
    /// [`SUITE_REFUSED`].
    Refused,
    /// [`SUITE_MISMATCH`].
    Mismatch,
}

impl From<SuiteError> for Error {
    fn from(e: SuiteError) -> Error {
        match e {
            SuiteError::Refused { .. } => SUITE_REFUSED,
            SuiteError::Mismatch { .. } => SUITE_MISMATCH,
        }
    }
}

impl core::fmt::Display for SuiteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SuiteError::Refused { suite, policy } => {
                write!(f, "suite {} refused by policy {}", suite.id(), policy.id())
            }
            SuiteError::Mismatch { expected, found } => {
                write!(
                    f,
                    "suite {} where {} is required",
                    found.id(),
                    expected.id()
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SuiteError {}

pub(crate) fn same_suite(expected: Suite, found: Suite) -> Result<()> {
    if expected == found {
        Ok(())
    } else {
        Err(SuiteError::Mismatch { expected, found }.into())
    }
}

/// Which suite a session (or a chosen bundle) reached, for diagnostics and
/// inventories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteReport {
    /// The suite reached.
    pub suite: Suite,
    /// Whether it is the CNSA 2.0 suite.
    pub cnsa2: bool,
    /// Whether it is the post-quantum fallback rather than the CNSA choice.
    pub fallback: bool,
    /// For the fallback: why CNSA 2.0 was not reached.
    pub reason: Option<&'static str>,
    /// For the fallback: what the peer can do to reach it.
    pub recommendation: Option<&'static str>,
}

/// The fallback's reason, as [`SuiteReport::reason`] gives it.
pub const FALLBACK_REASON: &str = "CNSA 2.0 was not reached because the peer did not offer it: \
     the peer's identity is an X25519-suite identity, so the session is \
     ML-KEM-1024 + X25519 (post-quantum hybrid), not ML-KEM-1024 + ECDH P-384";

/// The fallback's recommendation, as [`SuiteReport::recommendation`] gives
/// it.
pub const FALLBACK_RECOMMENDATION: &str = "the peer can enable the CNSA 2.0 suite \
     cnsa2-p384-mlkem1024 by publishing a P-384 identity, as IronCrypto's \
     ic-ratchet does by default for new identities";

impl SuiteReport {
    /// The report for a session or bundle of `suite`.
    pub const fn for_suite(suite: Suite) -> Self {
        let cnsa2 = suite.is_cnsa2();
        SuiteReport {
            suite,
            cnsa2,
            fallback: !cnsa2,
            reason: if cnsa2 { None } else { Some(FALLBACK_REASON) },
            recommendation: if cnsa2 {
                None
            } else {
                Some(FALLBACK_RECOMMENDATION)
            },
        }
    }

    /// One JSON object:
    /// `{"suite":..,"description":..,"cnsa2":..,"fallback":..}`, and for the
    /// fallback also `"reason"` and `"recommendation"`. Every string is
    /// static ASCII with nothing to escape.
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\"suite\":\"");
        s.push_str(self.suite.id());
        s.push_str("\",\"description\":\"");
        s.push_str(self.suite.description());
        s.push_str("\",\"cnsa2\":");
        s.push_str(if self.cnsa2 { "true" } else { "false" });
        s.push_str(",\"fallback\":");
        s.push_str(if self.fallback { "true" } else { "false" });
        if let Some(r) = self.reason {
            s.push_str(",\"reason\":\"");
            s.push_str(r);
            s.push('"');
        }
        if let Some(r) = self.recommendation {
            s.push_str(",\"recommendation\":\"");
            s.push_str(r);
            s.push('"');
        }
        s.push('}');
        s
    }
}

/// Choose the bundle to start a session with: the most preferred suite that
/// `policy` admits, that the local side holds an identity for (`local`), and
/// that one of the `offered` bundles (one device's bundles, one per identity
/// the peer publishes) is of. The CNSA 2.0 suite whenever both sides have it.
///
/// Refuses with [`SUITE_REFUSED`] when the only suite both sides share is one
/// the policy refuses, and with [`SUITE_MISMATCH`] when the two sides share no
/// suite at all. Nothing is verified here; `Session::initiate` verifies the
/// chosen bundle.
pub fn select_bundle<'b>(
    policy: SuitePolicy,
    local: &[Suite],
    offered: &'b [PrekeyBundle],
) -> Result<(&'b PrekeyBundle, SuiteReport)> {
    let mut refused = false;
    for suite in Suite::PREFERENCE {
        if !local.contains(&suite) {
            continue;
        }
        let Some(bundle) = offered.iter().find(|b| b.suite() == suite) else {
            continue;
        };
        if !policy.permits(suite) {
            refused = true;
            continue;
        }
        return Ok((bundle, SuiteReport::for_suite(suite)));
    }
    Err(if refused {
        SUITE_REFUSED
    } else {
        SUITE_MISMATCH
    })
}

/// The CNSA 2.0 suite as an algorithm, for the ontology and the
/// conditional self-test. Select the suite itself with [`Suite::Cnsa2`].
#[derive(Debug, Clone, Copy)]
pub struct Cnsa2;

impl ic_core::traits::Algorithm for Cnsa2 {
    const ID: &'static str = "ic-ratchet-cnsa2";
    const NAME: &'static str =
        "ic-ratchet CNSA 2.0 suite: PQXDH (ML-KEM-1024 + ECDH P-384) and the Triple Ratchet";
}

impl ic_core::traits::SelfTest for Cnsa2 {
    /// No published vectors exist for a P-384 PQXDH, so this runs no asserted
    /// constants. It checks two key derivations against an independent
    /// RFC 5869 transcription over HMAC-SHA-512, then runs a whole CNSA
    /// session from a deterministic random source: the first message, the
    /// reply, and refusal of a tampered and of a replayed message.
    fn self_test() -> Result<()> {
        crate::selftest::run(Suite::Cnsa2)
            .map_err(|_| ic_core::err!(SelfTestFailed, "ic-ratchet-cnsa2"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_ids_round_trip_and_differ() {
        for s in Suite::PREFERENCE {
            assert_eq!(Suite::from_code(s.code()).unwrap(), s);
            assert_eq!(Suite::from_id(s.id()), Some(s));
            assert!(s.is_hybrid(), "{} is not hybrid", s.id());
        }
        assert_ne!(Suite::Cnsa2.code(), Suite::X25519.code());
        assert_ne!(Suite::Cnsa2.id(), Suite::X25519.id());
        assert!(Suite::from_code(0).is_err());
        assert!(Suite::from_code(3).is_err());
        assert_eq!(Suite::from_id("x25519"), None);
    }

    #[test]
    fn the_default_is_cnsa2_and_the_policy_cnsa_first() {
        assert_eq!(Suite::default(), Suite::Cnsa2);
        assert_eq!(Suite::DEFAULT, Suite::Cnsa2);
        assert_eq!(Suite::PREFERENCE[0], Suite::Cnsa2);
        assert_eq!(SuitePolicy::default(), SuitePolicy::CnsaFirst);
    }

    #[test]
    fn the_exclusive_policy_refuses_the_fallback_with_a_typed_error() {
        assert!(SuitePolicy::CnsaFirst.permits(Suite::X25519));
        assert!(SuitePolicy::CnsaFirst.permits(Suite::Cnsa2));
        assert!(SuitePolicy::Cnsa2Exclusive.permits(Suite::Cnsa2));
        assert!(!SuitePolicy::Cnsa2Exclusive.permits(Suite::X25519));
        assert_eq!(
            SuitePolicy::Cnsa2Exclusive.admit(Suite::X25519),
            Err(SuiteError::Refused {
                suite: Suite::X25519,
                policy: SuitePolicy::Cnsa2Exclusive
            })
        );
        let e = SuitePolicy::Cnsa2Exclusive
            .check(Suite::X25519)
            .unwrap_err();
        assert_eq!(e, SUITE_REFUSED);
        assert_eq!(SuiteError::kind_of(&e), Some(SuiteErrorKind::Refused));
        assert_ne!(SUITE_REFUSED, SUITE_MISMATCH);
        assert_eq!(
            SuiteError::kind_of(&ic_core::err!(InvalidParameter, "x")),
            None
        );
    }

    #[test]
    fn reports_name_the_fallback_and_only_the_fallback() {
        let c = SuiteReport::for_suite(Suite::Cnsa2);
        assert!(c.cnsa2 && !c.fallback && c.reason.is_none() && c.recommendation.is_none());
        let x = SuiteReport::for_suite(Suite::X25519);
        assert!(!x.cnsa2 && x.fallback);
        assert!(x.reason.unwrap().contains("did not offer"));
        assert!(x.recommendation.unwrap().contains("cnsa2-p384-mlkem1024"));
        for r in [c, x] {
            let j = r.to_json();
            assert!(j.starts_with('{') && j.ends_with('}'));
            assert!(j.contains(r.suite.id()));
            // Nothing in the static strings needs escaping.
            for s in [
                r.suite.description(),
                r.reason.unwrap_or(""),
                r.recommendation.unwrap_or(""),
            ] {
                assert!(s.is_ascii() && !s.contains('"') && !s.contains('\\'));
            }
        }
        assert!(SuiteReport::for_suite(Suite::X25519)
            .to_json()
            .contains("\"fallback\":true"));
    }
}
