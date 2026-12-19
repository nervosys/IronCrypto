//! The standards knowledgebase: documents, and the obligations they impose.
//!
//! [`crate::registry`] says what algorithms exist. This says what *documents*
//! define them, and what those documents require of an implementation. Before
//! this module, `standards: &["FIPS 203"]` was a bare string — nothing knew
//! what FIPS 203 was, whether it was current, or whether the library did what
//! it says.
//!
//! # Self-reinforcing, not merely adjacent
//!
//! A knowledgebase that sits beside the code and is never checked against it
//! rots, and rotted documentation is worse than none because people believe it.
//! So the tests here couple the two in both directions:
//!
//! - Every standard cited by a registry entry must exist here, and every
//!   standard here must be cited by an entry or declared as governing the
//!   module. Neither list can grow without the other noticing.
//! - Every requirement's `applies_to` must name real algorithms.
//! - **A requirement claiming to be met must name a file that exists and a
//!   symbol that appears in it.** Rename the function and the knowledgebase
//!   fails the build rather than going quietly out of date. This is the check
//!   that makes the difference between a document and a fixture.
//! - A superseded or withdrawn document cannot be the sole basis of an
//!   algorithm the library presents as available.
//! - Prose carries no embedded whitespace runs, because these strings are what
//!   the CLI and the MCP responses print.
//!
//! # What is claimed here, and what is not
//!
//! Titles, years and identifiers are transcribed from the publication record.
//! The *internal* consistency of this module is machine-checked; the external
//! facts are not, because nothing in this repository can reach a publisher.
//! Anything load-bearing for a compliance decision should be confirmed against
//! the document itself, and [`Standard::url`] is constructed from each
//! publisher's canonical scheme — asserted as a rule in the tests — rather than
//! transcribed link by link.
//!
//! Nothing here asserts that this library is FIPS 140-3 validated. It is not.
//! A requirement marked [`Compliance::Met`] means the code does what the
//! document asks, as far as the tests can show; it does not mean a laboratory
//! has agreed, and no amount of this file changes that.

use crate::registry::REGISTRY;

/// Whether a document governs one algorithm or the module as a whole.
///
/// This exists so the "every document must be cited by an entry" rule can have
/// a principled exception rather than a hardcoded identifier. FIPS 140-3 binds
/// the module and names no algorithm; neither does SP 800-131A, which is about
/// transitions rather than constructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Defines constructions that registry entries implement.
    Algorithm,
    /// Governs the module as a whole, and is cited by no entry.
    Module,
}

impl Scope {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Algorithm => "algorithm",
            Self::Module => "module",
        }
    }
}

/// Who published a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// NIST: FIPS publications and the SP 800 series.
    Nist,
    /// The IETF: RFCs.
    Ietf,
    /// A peer-reviewed publication, for a construction no standards body
    /// defines. Located by DOI.
    Literature,
    /// A construction whose only definition is its authors' reference
    /// implementation: no standard, no paper. Located at the authors' release.
    Reference,
}

impl Body {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Nist => "nist",
            Self::Ietf => "ietf",
            Self::Literature => "literature",
            Self::Reference => "reference",
        }
    }
}

/// Whether a document is still the one to build against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardStatus {
    /// In force.
    Current,
    /// Replaced by a later document, named in [`Standard::superseded_by`].
    Superseded,
    /// Withdrawn without a direct replacement.
    Withdrawn,
    /// Never normative — published for information, or cited here only as
    /// background for an algorithm defined elsewhere.
    Informational,
}

impl StandardStatus {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Superseded => "superseded",
            Self::Withdrawn => "withdrawn",
            Self::Informational => "informational",
        }
    }

    /// Whether new work should be built against this document.
    pub const fn is_current(self) -> bool {
        matches!(self, Self::Current)
    }
}

/// How binding a requirement is, in the drafting sense.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Obligation {
    /// The document says "shall": mandatory.
    Shall,
    /// The document says "shall not": prohibited.
    ShallNot,
    /// The document says "should": recommended.
    Should,
    /// The document says "may": permitted.
    May,
}

impl Obligation {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Shall => "shall",
            Self::ShallNot => "shall-not",
            Self::Should => "should",
            Self::May => "may",
        }
    }

    /// Whether ignoring this is a conformance failure rather than a choice.
    pub const fn is_mandatory(self) -> bool {
        matches!(self, Self::Shall | Self::ShallNot)
    }
}

/// What this library does about a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compliance {
    /// Implemented, and here is the evidence.
    ///
    /// `file` is relative to the workspace root and `symbol` must appear in
    /// it. The tests check both, so this cannot silently go stale.
    ///
    /// `symbol` names either the implementing function or the test that
    /// demonstrates the obligation is met, whichever is the better evidence.
    /// For a requirement like "decapsulation must never fail on a bad
    /// ciphertext" there is no function to point at — the obligation is a
    /// property of the whole path, and the test that exercises it is the only
    /// honest citation.
    Met {
        /// Workspace-relative path to the implementing file.
        file: &'static str,
        /// A symbol or phrase that must appear in that file.
        symbol: &'static str,
    },
    /// Implemented as far as a pure-source library can, with the gap named.
    ///
    /// This variant exists because forcing a binary answer produces a false
    /// one. The module integrity test is the case that motivated it: what runs
    /// is a real check over the embedded constant pool, but it is not a check
    /// over the executable image, and calling that either met or unmet would
    /// mislead in opposite directions.
    Partial {
        /// Workspace-relative path to what is implemented.
        file: &'static str,
        /// A symbol or phrase that must appear in that file.
        symbol: &'static str,
        /// What is still missing, and what closing it would take.
        gap: &'static str,
    },
    /// Out of scope, with a reason.
    NotApplicable {
        /// Why this library is not obliged.
        why: &'static str,
    },
    /// Applies, and is not done. Recorded rather than hidden.
    Unmet {
        /// What is missing, and what it would take.
        why: &'static str,
    },
}

impl Compliance {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Met { .. } => "met",
            Self::Partial { .. } => "partial",
            Self::NotApplicable { .. } => "not-applicable",
            Self::Unmet { .. } => "unmet",
        }
    }
}

/// One normative obligation drawn from a document.
#[derive(Debug, Clone, Copy)]
pub struct Requirement {
    /// Stable identifier, unique across the knowledgebase.
    pub id: &'static str,
    /// Where in the document it comes from.
    pub section: &'static str,
    /// How binding it is.
    pub obligation: Obligation,
    /// What the document requires, in plain words.
    pub statement: &'static str,
    /// Why it exists — the failure it prevents.
    pub rationale: &'static str,
    /// Registry entry ids this bears on. Empty means the whole library.
    pub applies_to: &'static [&'static str],
    /// What this library does about it.
    pub compliance: Compliance,
}

/// A published document.
#[derive(Debug, Clone, Copy)]
pub struct Standard {
    /// Citation as it appears in registry entries, e.g. `"FIPS 203"`.
    pub id: &'static str,
    /// Full title.
    pub title: &'static str,
    /// Publisher.
    pub body: Body,
    /// Whether it governs an algorithm or the whole module.
    pub scope: Scope,
    /// Year of the edition this describes.
    pub year: u16,
    /// Whether it is still in force.
    pub status: StandardStatus,
    /// Documents that replaced it.
    pub superseded_by: &'static [&'static str],
    /// Canonical locator, constructed from the publisher's scheme.
    pub url: &'static str,
    /// What it covers, and why an implementer would open it.
    pub summary: &'static str,
    /// Obligations drawn from it that bear on this library.
    pub requirements: &'static [Requirement],
}

impl Standard {
    /// Whether any registry entry cites this document.
    pub fn is_cited(&self) -> bool {
        REGISTRY.iter().any(|e| e.standards.contains(&self.id))
    }

    /// Registry entries that cite this document.
    pub fn algorithms(&self) -> impl Iterator<Item = &'static str> + '_ {
        REGISTRY
            .iter()
            .filter(move |e| e.standards.contains(&self.id))
            .map(|e| e.id)
    }
}

/// Look a document up by its citation.
pub fn standard(id: &str) -> Option<&'static Standard> {
    STANDARDS.iter().find(|s| s.id.eq_ignore_ascii_case(id))
}

/// Look a requirement up by its identifier.
pub fn requirement(id: &str) -> Option<(&'static Standard, &'static Requirement)> {
    STANDARDS.iter().find_map(|s| {
        s.requirements
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(id))
            .map(|r| (s, r))
    })
}

/// Every requirement in the knowledgebase, with the document it came from.
pub fn requirements() -> impl Iterator<Item = (&'static Standard, &'static Requirement)> {
    STANDARDS
        .iter()
        .flat_map(|s| s.requirements.iter().map(move |r| (s, r)))
}

/// Documents that define the algorithms a given entry provides.
pub fn standards_for(algorithm_id: &str) -> impl Iterator<Item = &'static Standard> + '_ {
    STANDARDS.iter().filter(move |s| {
        REGISTRY
            .iter()
            .any(|e| e.id == algorithm_id && e.standards.contains(&s.id))
    })
}

// ---------------------------------------------------------------------------
// Requirements, grouped with the documents they come from.
// ---------------------------------------------------------------------------

const FIPS203_REQS: [Requirement; 3] = [
    Requirement {
        id: "fips-203-encaps-key-check",
        section: "7.2",
        obligation: Obligation::Shall,
        statement: "Before encapsulating, check that the encapsulation key decodes and \
                    re-encodes to itself, rejecting coefficients at or above q.",
        rationale: "ByteDecode12 folds an out-of-range coefficient back into the field, so \
                    without the check a peer who sends a malformed key controls which key it \
                    is silently reinterpreted as.",
        applies_to: &["ml-kem-768"],
        compliance: Compliance::Met {
            file: "crates/ic-mlkem/src/kem.rs",
            symbol: "validate_encapsulation_key",
        },
    },
    Requirement {
        id: "fips-203-decaps-key-hash-check",
        section: "7.3",
        obligation: Obligation::Shall,
        statement: "Before decapsulating, check that the hash stored in the decapsulation key \
                    matches a hash of the encapsulation key it carries.",
        rationale: "Catches corruption, and catches a key assembled from two different key \
                    pairs, which would otherwise surface only as shared secrets that never \
                    agree with the peer.",
        applies_to: &["ml-kem-768"],
        compliance: Compliance::Met {
            file: "crates/ic-mlkem/src/kem.rs",
            symbol: "validate_decapsulation_key",
        },
    },
    Requirement {
        id: "fips-203-implicit-rejection",
        section: "6.3",
        obligation: Obligation::Shall,
        statement: "Decapsulation of a ciphertext that does not re-encrypt to itself shall \
                    return a pseudorandom shared secret derived from the rejection seed, not \
                    an error.",
        rationale: "The error would itself be a decryption oracle, which is precisely what the Fujisaki-Okamoto transform exists to remove. Returning a secret either way is necessary but not sufficient: the two paths must also be indistinguishable by timing, or the oracle returns through the side door. `ic timing mlkem-decapsulate` measures exactly that.",
        applies_to: &["ml-kem-768"],
        compliance: Compliance::Met {
            file: "crates/ic-mlkem/src/kem.rs",
            symbol: "no_ciphertext_can_make_decapsulation_fail",
        },
    },
];

const FIPS204_REQS: [Requirement; 3] = [
    Requirement {
        id: "fips-204-hint-decoding",
        section: "7.2",
        obligation: Obligation::Shall,
        statement: "Signature decoding shall reject a hint block whose indices are not \
                    strictly increasing within a polynomial, whose counts decrease or exceed \
                    omega, or whose unused bytes are nonzero.",
        rationale: "Without all three, one signature has several encodings and can be rewritten \
                    without invalidating it.",
        applies_to: &["ml-dsa-65"],
        compliance: Compliance::Met {
            file: "crates/ic-mldsa/src/encode.rs",
            symbol: "hint_unpack",
        },
    },
    Requirement {
        id: "fips-204-prehash-variant",
        section: "5.4",
        obligation: Obligation::May,
        statement: "An implementation may offer HashML-DSA, which signs a digest of the message rather than the message itself.",
        rationale: "The two variants use different domain separator bytes, so they are not interchangeable. A caller that needs the pre-hash variant must not approximate it by handing a digest to pure ML-DSA: the result verifies against nothing.",
        applies_to: &["ml-dsa-65"],
        compliance: Compliance::Met {
            file: "crates/ic-mldsa/src/sign.rs",
            symbol: "the_pure_and_prehash_variants_are_separated",
        },
    },
    Requirement {
        id: "fips-204-z-bound",
        section: "8.3",
        obligation: Obligation::Shall,
        statement: "Verification shall reject a signature whose z has any coefficient at or \
                    above gamma1 - beta in absolute value.",
        rationale: "The bound is what stops a forger enlarging z; nothing else in verification \
                    fails without it.",
        applies_to: &["ml-dsa-65"],
        compliance: Compliance::Met {
            file: "crates/ic-mldsa/src/sign.rs",
            symbol: "an_oversized_z_is_refused",
        },
    },
];

const FIPS186_REQS: [Requirement; 2] = [
    Requirement {
        id: "fips-186-5-unique-k",
        section: "6.4",
        obligation: Obligation::Shall,
        statement: "Each ECDSA signature shall use a per-message secret k that is unique and \
                    unpredictable.",
        rationale: "Two signatures under one k reveal the private key by elementary algebra. \
                    This library derives k deterministically per RFC 6979, so uniqueness holds \
                    by construction and there is no RNG in the signing path.",
        applies_to: &[
            "ecdsa-p256-sha256",
            "ecdsa-p384-sha384",
            "ecdsa-p521-sha512",
        ],
        compliance: Compliance::Met {
            file: "crates/ic-ec/src/nist/ecdsa.rs",
            symbol: "bits2int",
        },
    },
    Requirement {
        id: "fips-186-5-point-validation",
        section: "A.4",
        obligation: Obligation::Shall,
        statement: "A public key received from elsewhere shall be checked to lie on the curve \
                    before use.",
        rationale: "An off-curve point places the computation in a group the attacker chose, \
                    which leaks the private scalar a few bits at a time.",
        applies_to: &["ecdh-p256", "ecdh-p384", "ecdsa-p256-sha256"],
        compliance: Compliance::Met {
            file: "crates/ic-ec/src/nist/point.rs",
            symbol: "is_on_curve",
        },
    },
];

const FIPS140_REQS: [Requirement; 6] = [
    Requirement {
        id: "fips-140-3-cast-before-use",
        section: "AS10.35",
        obligation: Obligation::Shall,
        statement: "Each approved algorithm shall pass a cryptographic algorithm self-test \
                    before its first operational use.",
        rationale: "A module that never checks itself cannot know it is computing the function \
                    it claims, and a corrupted build looks exactly like a correct one.",
        applies_to: &[],
        compliance: Compliance::Partial {
            file: "crates/ic-fips/src/selftest.rs",
            symbol: "tested_algorithms",
            gap: "The self-tests are real, and no service requested through ic_fips::check or guarded is available before they have passed. A primitive called directly is not held to that: the primitive crates cannot depend on the policy crate, so nothing makes a caller who skips the policy layer run the tests first. Only a failure reaches them, through the error state in ic_core::module. A validated module needs every service behind one gate.",
        },
    },
    Requirement {
        id: "fips-140-3-error-state",
        section: "AS10.37",
        obligation: Obligation::Shall,
        statement: "On a self-test failure the module shall enter an error state and refuse \
                    cryptographic services until reset.",
        rationale: "Continuing after a failed self-test produces output nobody can vouch for \
                    while reporting success.",
        applies_to: &[],
        compliance: Compliance::Partial {
            file: "crates/ic-fips/src/lib.rs",
            symbol: "enter_error_state",
            gap: "The error state latches and cannot be left, and it reaches the primitives: the flag is ic_core::module's, and every operation that can report an error refuses with ModuleErrorState once it is set, whether or not the caller came through ic_fips. Since 0.3.0 hashes, XOFs, MACs, KMAC and ML-KEM's deterministic interfaces refuse on output too; the primitives call one another through a hidden internal trait that does not, each refusing at its own entry. A block cipher object's per-block methods are left ungated by decision. Self-tests before first use are enforced only in the --cfg ic_approved_only build.",
        },
    },
    Requirement {
        id: "fips-140-3-pairwise-consistency",
        section: "AS10.35 / IG 10.3.A",
        obligation: Obligation::Shall,
        statement: "A generated asymmetric key pair shall pass a pairwise consistency test before the key is used.",
        rationale: "Catches a key pair whose halves do not correspond: a faulted exponent, a mis-assembled CRT parameter, a bit flipped after the primality tests passed. Every structural check still passes on such a key, and only applying both operations in turn reveals it. Otherwise the failure appears at the far end, as signatures nobody can verify.",
        applies_to: &[
            "rsa-pkcs1-sha256",
            "ml-kem-768",
            "ml-dsa-65",
            "hpke-x25519-sha256",
            "hpke-p256-sha256",
            "hpke-p384-sha384",
            "slh-dsa",
        ],
        compliance: Compliance::Met {
            file: "crates/ic-mlkem/src/kem.rs",
            symbol: "the_pairwise_consistency_test_rejects_a_mismatched_pair",
        },
    },
    Requirement {
        id: "fips-140-3-software-integrity",
        section: "AS10.32",
        obligation: Obligation::Shall,
        statement: "The module shall verify the integrity of its executable image before providing any cryptographic service.",
        rationale: "A corrupted or partially linked binary looks exactly like a correct one until it computes the wrong answer.",
        applies_to: &[],
        compliance: Compliance::Partial {
            file: "crates/ic-fips/src/selftest.rs",
            symbol: "integrity_check",
            gap: "What runs is an HMAC over the self-test vector table. That detects a corrupted constant pool and is a real check: flip a byte in any embedded vector and it fails. It is not a check over the executable image. Doing that needs a post-link step that patches a digest into the binary, which is a property of the build system rather than of any source file, so no amount of work in this repository alone closes it.",
        },
    },
    Requirement {
        id: "fips-140-3-zeroization",
        section: "AS09.28",
        obligation: Obligation::Shall,
        statement: "Secret and private key material shall be zeroized when no longer needed.",
        rationale: "Key material left in freed memory outlives the operation that needed it, and can be recovered from a core dump, a swapped page or a reused allocation.",
        applies_to: &[],
        compliance: Compliance::Partial {
            file: "crates/ironcrypto/tests/api_hygiene.rs",
            symbol: "secret_bearing_types_wipe_on_drop",
            gap: "Rust cannot guarantee a wipe survives moves and optimisation, so every case here is best-effort rather than a guarantee, and that is the honest ceiling on this requirement. Within it, the types that hold secret or key-derived state are enumerated in `api_hygiene.rs` and each is asserted to implement Drop, so removing one fails the build. Hmac is deliberately not on that list: it holds two digest states with the key already absorbed, and those states wipe themselves, so it inherits the property through field drop rather than restating it. What is not covered is material a caller holds -- a private key passed in as a slice is the caller's memory and the caller's responsibility, and no library can discharge that."
        },
    },
    Requirement {
        id: "fips-140-3-validation-claim",
        section: "General",
        obligation: Obligation::ShallNot,
        statement: "A module shall not be represented as validated unless a certificate has \
                    been issued for it.",
        rationale: "This library has no certificate. Every surface that could imply otherwise \
                    reports false, and this entry exists so the claim is recorded as a \
                    requirement that is deliberately and permanently met by saying no.",
        applies_to: &[],
        compliance: Compliance::Met {
            file: "crates/ic-ontology/src/runtime.rs",
            symbol: "fips-validated",
        },
    },
];

const SP80090A_REQS: [Requirement; 3] = [
    Requirement {
        id: "sp-800-90a-reseed-interval",
        section: "10.2.1",
        obligation: Obligation::Shall,
        statement: "A CTR_DRBG shall not generate more than the reseed interval's worth of \
                    output without reseeding.",
        rationale: "The bound is what keeps the generator's output computationally separated \
                    from its internal state over time.",
        applies_to: &["ctr-drbg-aes-256"],
        compliance: Compliance::Met {
            file: "crates/ic-drbg/src/ctr.rs",
            symbol: "reseed_counter",
        },
    },
    Requirement {
        id: "sp-800-90a-health-tests",
        section: "11.3",
        obligation: Obligation::Shall,
        statement: "A DRBG shall perform health testing on its instantiate, generate and reseed functions.",
        rationale: "A generator that has silently stopped generating, returning a constant or repeating a state, produces output indistinguishable from success to every caller.",
        applies_to: &["ctr-drbg-aes-256", "hmac-drbg-sha2-256"],
        compliance: Compliance::Partial {
            file: "crates/ic-fips/src/selftest.rs",
            symbol: "ctr-drbg-aes-256",
            gap: "Known-answer tests run on both DRBGs as part of the pre-operational self tests, which covers the on-demand half of the requirement. Continuous health testing during operation, re-running a known answer periodically as output is drawn, is not implemented.",
        },
    },
    Requirement {
        id: "sp-800-90a-instantiate-entropy",
        section: "8.6.3",
        obligation: Obligation::Shall,
        statement: "Instantiation shall draw at least the security strength in entropy, and \
                    shall fail rather than proceed with less.",
        rationale: "A generator seeded with less entropy than its declared strength is weaker \
                    than it claims, in a way no later operation can repair.",
        applies_to: &["ctr-drbg-aes-256"],
        compliance: Compliance::Met {
            file: "crates/ic-drbg/src/rng.rs",
            symbol: "from_entropy",
        },
    },
];

const SP80038D_REQS: [Requirement; 1] = [Requirement {
    id: "sp-800-38d-unique-iv",
    section: "8.2",
    obligation: Obligation::Shall,
    statement: "A key and IV pair shall never be used for more than one encryption.",
    rationale: "Repeating a nonce under one key in GCM reveals the XOR of the plaintexts and \
                leaks the authentication subkey, which allows forgery of further messages.",
    applies_to: &["aes-256-gcm", "aes-128-gcm"],
    compliance: Compliance::NotApplicable {
        why: "Nonce management belongs to the protocol, not the primitive. The library cannot \
              enforce it without owning the counter, so it states the consequence as a \
              Critical constraint on the registry entry instead of pretending to guarantee it.",
    },
}];

const RFC9180_REQS: [Requirement; 3] = [
    Requirement {
        id: "rfc-9180-reject-zero-dh",
        section: "7.1.4",
        obligation: Obligation::Shall,
        statement: "DHKEM over X25519 shall reject an all-zero Diffie-Hellman output.",
        rationale: "A small-order public key forces a known shared secret, and with it a known \
                    AEAD key.",
        applies_to: &["hpke-x25519-sha256"],
        compliance: Compliance::Met {
            file: "crates/ic-hpke/src/lib.rs",
            symbol: "an_all_zero_shared_secret_is_refused",
        },
    },
    Requirement {
        id: "rfc-9180-no-nonce-reuse",
        section: "5.2",
        obligation: Obligation::ShallNot,
        statement: "A context shall not seal or open past the last sequence number its nonce \
                    can represent.",
        rationale: "Reaching it would reuse a nonce under the same AEAD key.",
        applies_to: &[
            "hpke-x25519-sha256",
            "hpke-p256-sha256",
            "hpke-p384-sha384",
            "hpke-mlkem1024-p384",
            "hpke-ml-kem-1024",
            "hpke-x-wing",
        ],
        compliance: Compliance::Met {
            file: "crates/ic-hpke/src/lib.rs",
            symbol: "an_exhausted_context_refuses_rather_than_reusing_a_nonce",
        },
    },
    Requirement {
        id: "rfc-9180-validate-nist-public-keys",
        section: "7.1.4",
        obligation: Obligation::Shall,
        statement: "Senders and recipients of DHKEM over a NIST curve shall validate every \
                    public key input (RFC 9180's MUST).",
        rationale: "A point off the curve can confine the shared secret to a small subgroup of \
                    another curve and leak the private key a piece at a time.",
        applies_to: &["hpke-p256-sha256", "hpke-p384-sha384"],
        compliance: Compliance::Met {
            file: "crates/ic-hpke/src/lib.rs",
            symbol: "an_invalid_enc_never_reaches_the_key",
        },
    },
];

const FIPS205_REQS: [Requirement; 4] = [
    Requirement {
        id: "fips-205-signature-length",
        section: "9.3",
        obligation: Obligation::Shall,
        statement: "Verification shall return false for a signature whose length is not \
                    (1 + k(1 + a) + h + d * len) * n bytes.",
        rationale: "Every field of a signature is found by offset; one of another length has \
                    no defined reading.",
        applies_to: &["slh-dsa"],
        compliance: Compliance::Met {
            file: "crates/ic-slhdsa/src/lib.rs",
            symbol: "fast_sets_sign_and_verify",
        },
    },
    Requirement {
        id: "fips-205-context-length",
        section: "10.2.1",
        obligation: Obligation::Shall,
        statement: "Signing shall return an error if the context string is longer than 255 \
                    bytes.",
        rationale: "The context's length is encoded in one byte of the message that is signed.",
        applies_to: &["slh-dsa"],
        compliance: Compliance::Met {
            file: "crates/ic-slhdsa/src/lib.rs",
            symbol: "wrong_lengths_are_refused_before_any_work",
        },
    },
    Requirement {
        id: "fips-205-hedged-default",
        section: "9.2",
        obligation: Obligation::Should,
        statement: "The hedged variant should be used where side-channel attacks are a \
                    concern, with n fresh random bytes as the additional randomness.",
        rationale: "Randomising the message hash makes fault and side-channel attacks on the \
                    signer harder than they are against a deterministic one.",
        applies_to: &["slh-dsa"],
        compliance: Compliance::Met {
            file: "crates/ic-slhdsa/src/lib.rs",
            symbol: "pub fn sign<R: RandomSource + ?Sized>",
        },
    },
    Requirement {
        id: "fips-205-prehash-strength",
        section: "10.2",
        obligation: Obligation::Should,
        statement: "To keep the parameter set's security strength, the digest signed by \
                    HashSLH-DSA needs to come from an approved hash function or XOF giving at \
                    least 8n bits of strength against collisions, which takes a digest of at \
                    least 2n bytes.",
        rationale: "A signature over a digest is forged by a collision in the digest, so a \
                    short pre-hash caps the strength below what the parameter set claims.",
        applies_to: &["slh-dsa"],
        compliance: Compliance::Partial {
            file: "crates/ic-slhdsa/src/lib.rs",
            symbol: "pub const fn suits",
            gap: "PreHash::suits reports the rule and nothing enforces it: hash_sign and \
                  hash_verify accept any of the twelve functions with any parameter set, as \
                  NIST's vectors do. A caller that wants the rule held must ask.",
        },
    },
];

const RFC8554_REQS: [Requirement; 2] = [
    Requirement {
        id: "rfc-8554-one-time-keys",
        section: "4",
        obligation: Obligation::ShallNot,
        statement: "An LM-OTS private key shall not sign more than one message (RFC 8554's MUST).",
        rationale: "Two signatures under one one-time key let a forger combine their chain \
                    values into a signature on a third message: the scheme fails entirely.",
        applies_to: &["hss-lms"],
        compliance: Compliance::NotApplicable {
            why: "IronCrypto verifies HSS/LMS signatures and does not make them. It holds no \
                  LMS private key, so there is no one-time key here to reuse. Signing belongs \
                  in a device that can keep its count of used keys across failure and \
                  restoration.",
        },
    },
    Requirement {
        id: "rfc-8554-exact-signature-length",
        section: "5.4.2",
        obligation: Obligation::Shall,
        statement: "Verification shall return INVALID unless the signature is exactly as long \
                    as its parameter sets dictate, its typecodes are the public key's, and its \
                    leaf number is within the tree.",
        rationale: "A verifier that accepts trailing bytes accepts many encodings of one \
                    signature, and a leaf number past the tree is arithmetic on a value the \
                    signer chose.",
        applies_to: &["hss-lms"],
        compliance: Compliance::Met {
            file: "crates/ic-lms/src/lib.rs",
            symbol: "a_leaf_number_past_the_tree_is_refused_not_computed",
        },
    },
];

const SIGNAL_PQXDH_REQS: [Requirement; 2] = [
    Requirement {
        id: "pqxdh-verify-prekey-signatures",
        section: "3.3",
        obligation: Obligation::Shall,
        statement: "The initiator shall verify the prekey signatures and abort if verification \
                    fails, before computing anything from the bundle.",
        rationale: "A server that could substitute an unsigned prekey would hold the other \
                    half of the session.",
        applies_to: &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
        compliance: Compliance::Met {
            file: "crates/ic-ratchet/tests/session.rs",
            symbol: "a_bundle_with_any_bad_signature_is_refused",
        },
    },
    Requirement {
        id: "pqxdh-delete-one-time-prekeys",
        section: "3.4",
        obligation: Obligation::Shall,
        statement: "The responder shall delete any one-time prekey private key that was used, \
                    for forward secrecy.",
        rationale: "Kept, it would let a replayed initial message start a second session and \
                    let a later compromise recompute the first.",
        applies_to: &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
        compliance: Compliance::Met {
            file: "crates/ic-ratchet/tests/session.rs",
            symbol: "an_initial_message_is_accepted_once",
        },
    },
];

const SIGNAL_DR_REQS: [Requirement; 2] = [
    Requirement {
        id: "double-ratchet-max-skip",
        section: "3.5",
        obligation: Obligation::Shall,
        statement: "A receiver shall refuse to store more than MAX_SKIP message keys for one \
                    chain.",
        rationale: "Without the bound a single header can make the receiver derive keys \
                    without limit.",
        applies_to: &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
        compliance: Compliance::Met {
            file: "crates/ic-ratchet/tests/session.rs",
            symbol: "a_message_more_than_max_skip_ahead_is_refused",
        },
    },
    Requirement {
        id: "double-ratchet-discard-on-failure",
        section: "3.5",
        obligation: Obligation::Shall,
        statement: "If decryption fails, the receiver shall discard the changes to its state.",
        rationale: "Otherwise a forged message advances or corrupts the ratchet.",
        applies_to: &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
        compliance: Compliance::Met {
            file: "crates/ic-ratchet/tests/session.rs",
            symbol: "any_altered_byte_is_refused_and_changes_nothing",
        },
    },
];

const SIGNAL_BRAID_REQS: [Requirement; 1] = [Requirement {
    id: "braid-incremental-encapsulation",
    section: "1.2.1",
    obligation: Obligation::Shall,
    statement: "The incremental encapsulation shall produce the ciphertext and shared secret \
                ML-KEM.Encaps would for the same key and message.",
    rationale: "The decapsulator runs ordinary ML-KEM.Decaps; any difference is a failed \
                epoch. The document prints the key hash's inputs in the opposite order to \
                FIPS 203's H(ek); this follows FIPS 203.",
    applies_to: &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
    compliance: Compliance::Met {
        file: "crates/ic-mlkem/src/kem1024.rs",
        symbol: "incremental_encapsulation_is_encapsulation",
    },
}];

const RFC8391_REQS: [Requirement; 2] = [
    Requirement {
        id: "rfc-8391-one-time-keys",
        section: "3.1",
        obligation: Obligation::ShallNot,
        statement: "A WOTS+ private key shall not sign more than one message (RFC 8391's MUST), \
                    and so an XMSS index shall not be used twice.",
        rationale: "Two signatures under one one-time key let a forger complete chains for a \
                    third message: the scheme fails entirely.",
        applies_to: &["xmss"],
        compliance: Compliance::NotApplicable {
            why: "IronCrypto verifies XMSS and XMSS^MT signatures and does not make them. It \
                  holds no XMSS private key, so there is no one-time key or index here to \
                  reuse. Signing belongs in a device that can keep its index across failure \
                  and restoration.",
        },
    },
    Requirement {
        id: "rfc-8391-signature-format",
        section: "4.1.8",
        obligation: Obligation::Shall,
        statement: "A signature shall be exactly the length its parameter set dictates, and \
                    its index shall address a leaf of the tree.",
        rationale: "A verifier that accepts trailing bytes accepts many encodings of one \
                    signature, and an index past the last leaf is a tree address the key \
                    does not have.",
        applies_to: &["xmss"],
        compliance: Compliance::Met {
            file: "crates/ic-xmss/src/lib.rs",
            symbol: "an_index_past_the_tree_is_refused",
        },
    },
];

const RFC8017_REQS: [Requirement; 2] = [
    Requirement {
        id: "rfc-8017-oaep-single-error",
        section: "7.1.2",
        obligation: Obligation::Shall,
        statement: "OAEP decryption shall not reveal which of its checks failed, by the error or \
                    by timing: the leading byte, the label hash and the padding are all one \
                    decryption error.",
        rationale: "Manger's 2001 attack decrypts a ciphertext from an oracle that tells the \
                    leading-byte failure from the other two.",
        applies_to: &["rsa-oaep-sha256", "rsa-oaep-sha384", "rsa-oaep-sha512"],
        compliance: Compliance::Met {
            file: "crates/ic-rsa/src/oaep.rs",
            symbol: "each_step_three_check_is_enforced",
        },
    },
    Requirement {
        id: "rfc-8017-no-signature-parsing",
        section: "8.2.2",
        obligation: Obligation::Should,
        statement: "PKCS#1 v1.5 verification should re-encode the expected block and compare, \
                rather than parsing the recovered block.",
        rationale:
            "Parsing is where the Bleichenbacher 2006 forgeries came from: a lenient parser \
                accepts padding with attacker-chosen bytes after the digest.",
        applies_to: &["rsa-pkcs1-sha256"],
        compliance: Compliance::Met {
            file: "crates/ic-rsa/src/pkcs1.rs",
            symbol: "encoding_matches_an_independent_construction",
        },
    },
];

const SP80056A_REQS: [Requirement; 1] = [Requirement {
    id: "sp-800-56a-ffc-public-key-validation",
    section: "5.6.2.3.1",
    obligation: Obligation::Shall,
    statement: "A finite-field Diffie-Hellman public key from a peer shall be checked to lie in \
                [2, p - 2] and, in a safe-prime group, to satisfy y^q = 1 mod p.",
    rationale: "A key of small order, or p - 1, confines the shared secret to a few values and \
                leaks bits of the private key.",
    applies_to: &[
        "ffdhe2048",
        "ffdhe3072",
        "ffdhe4096",
        "ffdhe6144",
        "ffdhe8192",
        "modp-2048",
        "modp-3072",
        "modp-4096",
        "modp-6144",
        "modp-8192",
    ],
    compliance: Compliance::Met {
        file: "crates/ic-rsa/src/ffdh.rs",
        symbol: "validate_public",
    },
}];

const SP800131A_REQS: [Requirement; 2] = [
    Requirement {
        id: "sp-800-131a-rsa-minimum",
        section: "3",
        obligation: Obligation::ShallNot,
        statement: "RSA keys shorter than 2048 bits shall not be used for new signatures.",
        rationale: "A 1024-bit modulus is within reach of a well-resourced adversary. The floor is enforced at construction rather than documented as advice, so a short key cannot be loaded and then used.",
        applies_to: &["rsa-pkcs1-sha256", "rsa-pss-sha256"],
        compliance: Compliance::Met {
            file: "crates/ic-rsa/src/key.rs",
            symbol: "MIN_MODULUS_BITS",
        },
    },
    Requirement {
        id: "sp-800-131a-disallowed-algorithms",
        section: "1.1",
        obligation: Obligation::ShallNot,
        statement: "Algorithms whose transition has completed, among them Triple DES and SHA-1 for signature generation, shall not be used to protect new data.",
        rationale: "This library keeps them in the registry so a request resolves to a refusal with a reason, rather than to silence a caller might read as not-implemented-yet and work around.",
        applies_to: &["3des", "sha-1"],
        compliance: Compliance::Met {
            file: "crates/ic-ontology/src/types.rs",
            symbol: "Excluded",
        },
    },
];

const NO_REQS: [Requirement; 0] = [];

// ---------------------------------------------------------------------------
// The documents.
// ---------------------------------------------------------------------------

/// RFC 3161's rules for a time-stamp token, as `ic_pkix::tsp` and
/// `ic_sig::tsp` hold them.
const RFC3161_REQS: [Requirement; 3] = [
    Requirement {
        id: "rfc-3161-tsa-eku",
        section: "2.3",
        obligation: Obligation::Shall,
        statement: "The TSA's certificate carries the extended key usage extension once, \
                    critical, with id-kp-timeStamping.",
        rationale: "It is what authorises a key to sign time-stamps; without it any \
                    certificate the caller trusts for something else could sign one.",
        applies_to: &["rfc3161-tst"],
        compliance: Compliance::Met {
            file: "crates/ironcrypto/tests/tsp.rs",
            symbol: "the_extended_key_usage_helper_holds_rfc_3161_section_2_3",
        },
    },
    Requirement {
        id: "rfc-3161-gentime-form",
        section: "2.4.2",
        obligation: Obligation::Shall,
        statement: "genTime has seconds, ends in Z, and writes a fraction only when it is \
                    not zero, without trailing zeros.",
        rationale: "One instant has one encoding, so the time a token states is the time \
                    every reader reads.",
        applies_to: &["rfc3161-tst"],
        compliance: Compliance::Met {
            file: "crates/ic-pkix/src/tsp.rs",
            symbol: "gen_time_is_held_to_rfc_3161_section_2_4_2",
        },
    },
    Requirement {
        id: "rfc-3161-tsa-signature-only",
        section: "2.4.2",
        obligation: Obligation::ShallNot,
        statement: "A time-stamp token contains no signature other than the TSA's, over \
                    id-ct-TSTInfo content.",
        rationale: "A second SignerInfo is a second statement whose relation to the first \
                    the verifier would have to guess.",
        applies_to: &["rfc3161-tst"],
        compliance: Compliance::Met {
            file: "crates/ironcrypto/tests/tsp.rs",
            symbol: "versions_and_structure_are_held_to_rfc_3161_and_rfc_5652",
        },
    },
];

/// RFC 5816's certificate identifier for a TSA.
const RFC5816_REQS: [Requirement; 1] = [Requirement {
    id: "rfc-5816-ess-cert-id",
    section: "2.2.1",
    obligation: Obligation::Shall,
    statement: "The token identifies the TSA's certificate by ESSCertID or ESSCertIDv2 in a \
                signed attribute, and a verifier checks it against the certificate it \
                verifies with.",
    rationale: "Without it, a different certificate for the same key -- another name, \
                another policy -- could be presented as the one that signed.",
    applies_to: &["rfc3161-tst"],
    compliance: Compliance::Partial {
        file: "crates/ironcrypto/tests/tsp.rs",
        symbol: "the_certificate_identifier_must_match",
        gap: "ESSCertIDv2 is checked, by hash and by issuer and serial number. RFC 2634's \
              ESSCertID is a SHA-1 hash, which this library does not implement, so a token \
              carrying only that is refused as unsupported rather than checked.",
    },
}];

/// RFC 5652's signed attributes, for a time-stamp token's SignerInfo.
const RFC5652_REQS: [Requirement; 1] = [Requirement {
    id: "rfc-5652-signed-attributes",
    section: "5.3",
    obligation: Obligation::Shall,
    statement: "Signed attributes are DER, are present for content other than id-data, and \
                include content-type and message-digest, each once with one value; the \
                signature covers them under the SET OF tag.",
    rationale: "The attributes bind the signature to the content; one missing, repeated or \
                encoded two ways leaves that binding to the reader's guess.",
    applies_to: &["rfc3161-tst"],
    compliance: Compliance::Met {
        file: "crates/ironcrypto/tests/tsp.rs",
        symbol: "content_type_and_message_digest_must_be_present_and_right",
    },
}];

/// RFC 9052's rules for COSE headers, as `ic_sig::cose` reads them.
const RFC9052_REQS: [Requirement; 2] = [
    Requirement {
        id: "rfc-9052-crit-understood",
        section: "3.1",
        obligation: Obligation::Shall,
        statement: "A crit header must be in the protected bucket, list at least one label, \
                    and list only labels present there; a message listing a header the \
                    recipient does not understand is refused.",
        rationale: "crit is how a sender says a header changes the message's meaning; a \
                    verifier that ignores one accepts a message under rules it never applied.",
        applies_to: &["cose-sign1"],
        compliance: Compliance::Met {
            file: "crates/ic-sig/src/cose/tests.rs",
            symbol: "crit_is_enforced",
        },
    },
    Requirement {
        id: "rfc-9052-sig-structure",
        section: "4.4",
        obligation: Obligation::Shall,
        statement: "The bytes signed are the Sig_structure: the context \"Signature1\", the \
                    serialized protected header as carried, the external data and the payload.",
        rationale: "Signing anything else, such as the payload alone, leaves the protected \
                    header and the external data unauthenticated.",
        applies_to: &["cose-sign1"],
        compliance: Compliance::Met {
            file: "crates/ic-sig/src/cose/tests.rs",
            symbol: "rfc_9052_c_2_1_verifies",
        },
    },
];

/// RFC 8230's floor on RSA keys for COSE.
const RFC8230_REQS: [Requirement; 1] = [Requirement {
    id: "rfc-8230-rsa-2048",
    section: "2",
    obligation: Obligation::Shall,
    statement: "RSASSA-PSS in COSE uses a key of 2048 bits or more, with a salt as long as the \
                hash.",
    rationale: "A smaller modulus is within reach of factoring; the salt length is fixed so \
                that verifier and signer agree without negotiating it.",
    applies_to: &["cose-sign1"],
    compliance: Compliance::Met {
        file: "crates/ic-sig/src/cose/tests.rs",
        symbol: "an_algorithm_the_key_is_not_for_is_refused",
    },
}];

/// Every document the registry cites, plus the ones that govern the module.
pub static STANDARDS: &[Standard] = &[
    Standard {
        id: "FIPS 140-3",
        title: "Security Requirements for Cryptographic Modules",
        body: Body::Nist,
        scope: Scope::Module,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.140-3",
        summary: "The module-level standard: self-tests, error states, service indicators, key \
                  management and the validation programme itself. It is cited by no registry \
                  entry because it governs the module rather than any one algorithm, which is \
                  why it is marked as context.",
        requirements: &FIPS140_REQS,
    },
    Standard {
        id: "FIPS 180-4",
        title: "Secure Hash Standard (SHS)",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2015,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.180-4",
        summary: "SHA-1 and the SHA-2 family. The source for SHA-256, SHA-384 and SHA-512, and \
                  also for SHA-1, which this library implements only so that a request for it \
                  resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "FIPS 186-5",
        title: "Digital Signature Standard (DSS)",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.186-5",
        summary: "ECDSA, EdDSA and RSA signatures, with the curve and key-size choices that go \
                  with them. The edition that added Ed25519 and removed DSA.",
        requirements: &FIPS186_REQS,
    },
    Standard {
        id: "FIPS 197",
        title: "Advanced Encryption Standard (AES)",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2001,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.197",
        summary: "The block cipher itself: the key schedule and the round function, with no \
                  mode of operation. Everything about how to use it safely is in SP 800-38.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "FIPS 198-1",
        title: "The Keyed-Hash Message Authentication Code (HMAC)",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2008,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.198-1",
        summary: "HMAC over an approved hash. The NIST counterpart to RFC 2104, which defines \
                  the same construction.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "FIPS 202",
        title: "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2015,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.202",
        summary: "Keccak: the SHA-3 hashes and the SHAKE extendable-output functions. The \
                  sponge that both post-quantum schemes are built on.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "FIPS 203",
        title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2024,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.203",
        summary: "ML-KEM, the standardized form of Kyber. Defines the ring, the samplers, the \
                  Fujisaki-Okamoto transform and, in section 7, the input checks an \
                  implementation must perform on keys it did not generate.",
        requirements: &FIPS203_REQS,
    },
    Standard {
        id: "FIPS 204",
        title: "Module-Lattice-Based Digital Signature Standard",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2024,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.204",
        summary: "ML-DSA, the standardized form of Dilithium. Defines the rounding and hint \
                  machinery, the rejection-sampling signing loop, and the encodings whose \
                  canonicity verification must enforce.",
        requirements: &FIPS204_REQS,
    },
    Standard {
        id: "FIPS 205",
        title: "Stateless Hash-Based Digital Signature Standard",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2024,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.FIPS.205",
        summary: "SLH-DSA, the standardized form of SPHINCS+: WOTS+ one-time signatures, \
                  XMSS trees of them stacked into a hypertree, and FORS for the message, with \
                  no state for the signer to keep.",
        requirements: &FIPS205_REQS,
    },
    Standard {
        id: "SP 800-38A",
        title: "Recommendation for Block Cipher Modes of Operation: Methods and Techniques",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2001,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38A",
        summary: "The classical confidentiality-only modes: ECB, CBC, CFB, OFB and CTR. None \
                  of them authenticates, which is the single most important thing about them.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-38B",
        title: "Recommendation for Block Cipher Modes of Operation: The CMAC Mode for \
                Authentication",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2005,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38B",
        summary: "CMAC, the block-cipher message authentication code, and the subkey \
                  derivation that fixes CBC-MAC's length-extension weakness.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-38C",
        title: "Recommendation for Block Cipher Modes of Operation: The CCM Mode for \
                Authentication and Confidentiality",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2004,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38C",
        summary: "AES-CCM: a CBC-MAC over a formatted encoding of the nonce, associated data \
                  and payload, and counter-mode encryption of both payload and MAC. Nonces of \
                  7 to 13 bytes, tags of 4 to 16 even, and a payload limit that shrinks as the \
                  nonce grows. Appendix C carries four examples.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-38D",
        title: "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) \
                and GMAC",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2007,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38D",
        summary: "AES-GCM. Section 8 is the one to read: the uniqueness requirement on the IV \
                  is not advice, and violating it costs the authentication key.",
        requirements: &SP80038D_REQS,
    },
    Standard {
        id: "SP 800-38F",
        title: "Recommendation for Block Cipher Modes of Operation: Methods for Key Wrapping",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2012,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38F",
        summary: "AES-KW and AES-KWP, the deterministic authenticated modes for wrapping key \
                  material. Deterministic on purpose: there is no nonce to get wrong.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-38E",
        title: "Recommendation for Block Cipher Modes of Operation: The XTS-AES Mode for \
                Confidentiality on Storage Devices",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-38E",
        summary: "Approves IEEE 1619's XTS-AES for the confidentiality of data on storage \
                  devices, and for nothing else. Adds to the IEEE standard that the two key \
                  halves must differ and that a data unit is at most 2^20 blocks. Provides no \
                  integrity.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-56A",
        title: "Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete \
                Logarithm Cryptography",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2018,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-56A",
        summary: "Diffie-Hellman and ECDH key establishment, including the public-key \
                  validation an implementation must perform on a peer's contribution, and \
                  the safe-prime groups of appendix D that RFC 7919 and RFC 3526 name.",
        requirements: &SP80056A_REQS,
    },
    Standard {
        id: "SP 800-56B",
        title: "Recommendation for Pair-Wise Key-Establishment Using Integer Factorization \
                Cryptography",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-56Br2",
        summary: "RSA key transport and agreement (RSA-OAEP, KTS-OAEP), revision 2, with the \
                  requirement that a failed decryption not say why.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-56C",
        title: "Recommendation for Key-Derivation Methods in Key-Establishment Schemes",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2020,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-56C",
        summary: "How to turn a shared secret into keys: the extract-then-expand construction, \
                  and why the raw secret is never itself a key.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-227",
        title: "Recommendations for Key-Encapsulation Mechanisms",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-227",
        summary: "How to use a KEM, and how to combine several: section 4.6.2 approves a key \
                  combiner over SP 800-56C's key derivation for any number of shared secrets \
                  when at least one comes from SP 800-56A, SP 800-56B or an approved KEM, with \
                  ciphertexts, encapsulation keys and a domain separator allowed in FixedInfo.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-67",
        title: "Recommendation for the Triple Data Encryption Algorithm (TDEA) Block Cipher",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2017,
        status: StandardStatus::Withdrawn,
        superseded_by: &["FIPS 197"],
        url: "https://doi.org/10.6028/NIST.SP.800-67",
        summary: "Triple DES. Withdrawn: the 64-bit block is the problem, and Sweet32 made it \
                  a practical one. Present in this library only so a request for it resolves \
                  to a refusal that explains itself.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-90A",
        title: "Recommendation for Random Number Generation Using Deterministic Random Bit \
                Generators",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2015,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-90A",
        summary: "The approved DRBGs. This library implements CTR_DRBG over AES-256; the \
                  Dual_EC generator this document once contained was removed in this revision.",
        requirements: &SP80090A_REQS,
    },
    Standard {
        id: "SP 800-108r1",
        title: "Recommendation for Key Derivation Using Pseudorandom Functions",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2022,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-108r1",
        summary: "KBKDF in counter, feedback and double-pipeline modes, for deriving keys from \
                  a key rather than from a shared secret.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-135r1",
        title: "Recommendation for Existing Application-Specific Key Derivation Functions",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2011,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-135r1",
        summary: "The KDFs of existing protocols that NIST approves for use within them: ANS \
                  X9.63, IKE, SSH, TLS, SRTP, SNMP and TPM. Section 5.2 is SSH's (RFC 4253 \
                  section 7.2). NIST announced on 2024-08-20 that it will revise the document. \
                  CAVP's component tests carry its vectors.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-132",
        title: "Recommendation for Password-Based Key Derivation",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-132",
        summary: "PBKDF2. Approved, and also the weakest of the password KDFs here: it has no \
                  memory cost, so an attacker's hardware advantage is unbounded.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-131A",
        title: "Transitioning the Use of Cryptographic Algorithms and Key Lengths",
        body: Body::Nist,
        scope: Scope::Module,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-131A",
        summary: "What has stopped being acceptable, and when. It defines no construction of its own, which is why no registry entry cites it: it constrains the ones defined elsewhere. The key-length floors here are enforced at construction rather than left as advice.",
        requirements: &SP800131A_REQS,
    },
    Standard {
        id: "SP 800-185",
        title: "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2016,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-185",
        summary: "The functions built on cSHAKE, including the unambiguous encodings that make \
                  TupleHash's domain separation work.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-186",
        title: "Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve \
                Domain Parameters",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-186",
        summary: "The curve parameters themselves, for the NIST prime curves and the \
                  Montgomery and Edwards curves adopted alongside them.",
        requirements: &NO_REQS,
    },
    // NIST's post-quantum status reports. Not standards: each records where an
    // algorithm stands, which is all a planned or refused entry can cite until
    // a FIPS for it is published.
    Standard {
        id: "NIST IR 8413-upd1",
        title: "Status Report on the Third Round of the NIST Post-Quantum Cryptography \
                Standardization Process",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2022,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.IR.8413-upd1",
        summary: "The third-round report, updated July 2022. It records that FrodoKEM will not \
                  be considered further for standardization, and that FrodoKEM's security \
                  depends on plain LWE rather than on Module-LWE or Ring-LWE. It lists the \
                  FALCON submission's parameter sets, FALCON-512 and FALCON-1024. Cited by the \
                  FrodoKEM entries and the planned fn-dsa entry; it specifies neither.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "NIST IR 8545",
        title: "Status Report on the Fourth Round of the NIST Post-Quantum Cryptography \
                Standardization Process",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.IR.8545",
        summary: "The fourth-round report, March 2025. HQC is the only key-establishment \
                  algorithm of the round that NIST will standardize, and Classic McEliece is no \
                  longer under consideration in that process. Cited by the planned hqc entry \
                  and the refused classic-mceliece entry; it specifies neither.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "NIST IR 8547",
        title: "Transition to Post-Quantum Cryptography Standards",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.IR.8547",
        summary: "The final report, October 2026, on moving to the post-quantum standards. It \
                  records that a FIPS specifying HQC-KEM, and one specifying a signature \
                  algorithm derived from FALCON, are under development. When these entries \
                  were written, in December 2026, neither had been published, even as a draft. \
                  Cited by the planned hqc and fn-dsa entries.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 1321",
        title: "The MD5 Message-Digest Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 1992,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc1321",
        summary: "MD5. Collisions are trivial and have been for two decades. Present here only \
                  so that a request for it resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 2144",
        title: "The CAST-128 Encryption Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 1997,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc2144",
        summary: "CAST-128 (CAST5), a 64-bit block cipher. Present here only so that a request \
                  for it resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 2268",
        title: "A Description of the RC2(r) Encryption Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 1998,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc2268",
        summary: "RC2, a 64-bit block cipher with a variable effective key length. Present \
                  here only so that a request for it resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 3058",
        title: "Use of the IDEA Encryption Algorithm in CMS",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2001,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc3058",
        summary: "IDEA, a 64-bit block cipher, as CMS uses it. Present here only so that a \
                  request for it resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 4269",
        title: "The SEED Encryption Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2005,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc4269",
        summary: "SEED, a Korean 128-bit block cipher. Present here only so that a request for \
                  it resolves to a refusal with a reason.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7465",
        title: "Prohibiting RC4 Cipher Suites",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2015,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7465",
        summary: "Forbids RC4 in TLS, citing the keystream biases that recover repeatedly \
                  encrypted plaintext. Cited by the RC4 entry, which refuses it.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 2104",
        title: "HMAC: Keyed-Hashing for Message Authentication",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 1997,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc2104",
        summary: "The original HMAC definition, equivalent to FIPS 198-1's.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 3394",
        title: "Advanced Encryption Standard (AES) Key Wrap Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2002,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc3394",
        summary: "AES-KW, with the published test vectors this library checks against. Those \
                  vectors are bundled in `testvectors/aes-kw.json`.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 3526",
        title: "More Modular Exponential (MODP) Diffie-Hellman groups for Internet Key \
                Exchange (IKE)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2003,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc3526",
        summary: "The MODP safe-prime groups 14 to 18, 2048 to 8192 bits, derived from the \
                  digits of pi, with generator 2: IKE's, and SSH's diffie-hellman-group14, \
                  group16 and group18 key exchanges.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5649",
        title: "Advanced Encryption Standard (AES) Key Wrap with Padding Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2009,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5649",
        summary: "AES-KWP, extending key wrap to inputs that are not a multiple of eight bytes.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5869",
        title: "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5869",
        summary: "HKDF. The extract step concentrates entropy, the expand step stretches it, \
                  and conflating the two is the usual mistake.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5958",
        title: "Asymmetric Key Packages",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5958",
        summary: "PKCS#8 as the IETF now states it, including EncryptedPrivateKeyInfo: the \
                  key file that a passphrase protects.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 6979",
        title: "Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic \
                Curve Digital Signature Algorithm (ECDSA)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2013,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc6979",
        summary: "Deriving the ECDSA nonce from the key and message by HMAC, so uniqueness \
                  holds by construction and signing needs no random source. Step h accumulates \
                  until the output covers the order's bit length, which matters at P-521.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5639",
        title: "Elliptic Curve Cryptography (ECC) Brainpool Standard Curves and Curve Generation",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5639",
        summary: "The Brainpool curves: pseudo-random prime-field curves with a general a, published as an Informational RFC, at 160 to 512 bits. The r1 curves at 256, 384 and 512 bits are implemented here; the twisted t1 curves are not. SP 800-186 Appendix H.1 allows them for interoperability.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7027",
        title: "Elliptic Curve Cryptography (ECC) Brainpool Curves for Transport Layer Security (TLS)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2013,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7027",
        summary: "How the Brainpool curves are used in TLS, with Diffie-Hellman test vectors for brainpoolP256r1, P384r1 and P512r1 in its Appendix A, which this library's ECDH self-tests and tests use.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7693",
        title: "The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2015,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7693",
        summary: "BLAKE2b and BLAKE2s, with keying built in rather than bolted on through HMAC.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "BLAKE3 2020",
        title: "BLAKE3: one function, fast everywhere",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2020,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf",
        summary: "O'Connor, Aumasson, Neves and Wilcox-O'Hearn. The specification of BLAKE3, a \
                  tree hash built on BLAKE2s's compression function with fewer rounds. No \
                  standards body defines it, so its authors' document is cited. It has no DOI; \
                  the link is to the authors' repository.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Schneier 1994",
        title: "Description of a new variable-length key, 64-bit block cipher (Blowfish)",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 1994,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1007/3-540-58108-1_24",
        summary: "Fast Software Encryption, LNCS 809. Blowfish, whose key schedule bcrypt \
                  turns into its expensive step. Its 64-bit block makes it unfit for \
                  encryption today; it is here only as bcrypt's foundation.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Provos-Mazieres 1999",
        title: "A Future-Adaptable Password Scheme",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 1999,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf",
        summary: "Provos and Mazieres, USENIX Annual Technical Conference, FREENIX track. \
                  bcrypt: Blowfish's key schedule repeated 2^cost times. No standards body \
                  defines it; the $2a$, $2b$ and $2y$ prefixes came later, from OpenBSD and \
                  others, to mark bug fixes. It has no DOI; the link is to USENIX's copy.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "yescrypt 1.1",
        title: "yescrypt, a password-based key derivation function and password hashing scheme",
        body: Body::Reference,
        scope: Scope::Algorithm,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.openwall.com/yescrypt/",
        summary: "Openwall's scrypt derivative, recognised in the Password Hashing Competition \
                  and the default crypt(3) hash of current Debian, Ubuntu and Fedora. It is \
                  defined by its reference implementation, yescrypt-ref.c and \
                  yescrypt-common.c; there is no specification apart from that code.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SEC 2 v2.0",
        title: "SEC 2: Recommended Elliptic Curve Domain Parameters, Version 2.0",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.secg.org/sec2-v2.pdf",
        summary: "Standards for Efficient Cryptography 2 (SEC 2), Certicom Research, January 2010. The domain parameters of secp256k1, section 2.4.1, which Bitcoin and Ethereum sign with. A consortium document, not a standards body's. It has no DOI; the link is to the SECG's copy. SP 800-186 Appendix H.2 allows secp256k1 for blockchain-related applications.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Shamir 1979",
        title: "How to Share a Secret",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 1979,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1145/359168.359176",
        summary: "Communications of the ACM 22(11), 612-613. Threshold secret sharing by \
                  polynomial interpolation over a finite field: any k of n shares recover the \
                  secret, and fewer reveal nothing about it. No standards body defines the \
                  scheme, so the paper that does is cited.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Ma et al. 2013",
        title: "Postprocessing for quantum random number generators: entropy evaluation and randomness extraction",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2013,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1103/PhysRevA.87.062327",
        summary: "Ma et al. describe min-entropy evaluation and a seeded Toeplitz extractor. This paper is not a standard.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Shannon 1949",
        title: "Communication Theory of Secrecy Systems",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 1949,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1002/j.1538-7305.1949.tb00928.x",
        summary: "C. E. Shannon, Bell System Technical Journal 28(4), 656-715, October 1949. \
                  Defines perfect secrecy and proves that the one-time pad, a uniformly random \
                  key as long as the message and used once, achieves it, and that no cipher \
                  achieves it with less key than message. A paper, not a standard: no \
                  standards body defines the one-time pad, so the paper that proves its \
                  security is cited.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "Wegman-Carter 1981",
        title: "New Hash Functions and Their Use in Authentication and Set Equality",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 1981,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1016/0022-0000(81)90033-7",
        summary: "M. N. Wegman and J. L. Carter, Journal of Computer and System Sciences \
                  22(3), 265-279, June 1981. Strongly universal hash families, and \
                  authentication by a function drawn at random from one, with a forgery \
                  probability bounded against an unbounded forger. A paper, not a standard: no \
                  standards body defines the construction, so the paper that does is cited.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "SP 800-208",
        title: "Recommendation for Stateful Hash-Based Signature Schemes",
        body: Body::Nist,
        scope: Scope::Algorithm,
        year: 2020,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.6028/NIST.SP.800-208",
        summary: "Approves LMS and XMSS, with their multi-tree forms HSS and XMSS^MT, and the \
                  SHA-256/192 and SHAKE256 parameter sets. What CNSA 2.0 names for signing \
                  firmware and software.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8554",
        title: "Leighton-Micali Hash-Based Signatures",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8554",
        summary: "LM-OTS one-time signatures, LMS trees of them, and HSS hierarchies of trees, \
                  with SHA-256. The verification algorithms and the formats.",
        requirements: &RFC8554_REQS,
    },
    Standard {
        id: "RFC 9858",
        title: "Additional Parameter Sets for HSS/LMS Hash-Based Signatures",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9858",
        summary: "The SHA-256/192, SHAKE256/256 and SHAKE256/192 parameter sets of SP 800-208, \
                  with their typecodes and test cases.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8391",
        title: "XMSS: eXtended Merkle Signature Scheme",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2018,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8391",
        summary: "WOTS+ one-time signatures, XMSS trees of them, and XMSS^MT hierarchies of \
                  trees, with the hash-function addressing, the keyed functions and the \
                  formats. Its SHA-256 sets are SP 800-208's; it publishes no test vectors.",
        requirements: &RFC8391_REQS,
    },
    Standard {
        id: "Signal PQXDH r3",
        title: "The PQXDH Key Agreement Protocol",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://signal.org/docs/specifications/pqxdh/",
        summary: "Kret and Schmidt, revision 3, 2023-05-24, last updated 2024-01-23; placed in \
                  the public domain. X3DH with a post-quantum KEM added to the handshake. \
                  ic-ratchet follows it with separate signing and agreement identity keys \
                  instead of XEdDSA (Ed25519 and X25519, or for its CNSA 2.0 suite ECDSA \
                  P-384 and ECDH P-384, a curve the document does not name) and its own \
                  protocol strings, so it is not wire-compatible. No test vectors are \
                  published. It has no DOI; the link is to Signal's copy.",
        requirements: &SIGNAL_PQXDH_REQS,
    },
    Standard {
        id: "Signal Double Ratchet r4",
        title: "The Double Ratchet Algorithm",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://signal.org/docs/specifications/doubleratchet/",
        summary: "Perrin (ed.), Marlinspike and Schmidt, revision 4, 2025-11-04; placed in the \
                  public domain. The Double Ratchet with header encryption, the Sparse \
                  Post-Quantum Ratchet (section 5) and the Triple Ratchet that combines them \
                  (section 6). Its KDF_SCKA_CK recommendation repeats KDF_SCKA_INIT's text; \
                  ic-ratchet's correction is in its crate documentation. No test vectors are \
                  published. It has no DOI; the link is to Signal's copy.",
        requirements: &SIGNAL_DR_REQS,
    },
    Standard {
        id: "Signal ML-KEM Braid r1",
        title: "The ML-KEM Braid Protocol",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://signal.org/docs/specifications/mlkembraid/",
        summary: "Schmidt, revision 1, 2025-02-21, last updated 2025-09-26; placed in the \
                  public domain. A sparse continuous key agreement from ML-KEM's incremental \
                  interface, with erasure-coded chunks and an authenticator. No test vectors \
                  are published. It has no DOI; the link is to Signal's copy.",
        requirements: &SIGNAL_BRAID_REQS,
    },
    Standard {
        id: "RFC 9180",
        title: "Hybrid Public Key Encryption",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2022,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9180",
        summary: "HPKE: a KEM, a KDF and an AEAD composed into encryption to a public key, with \
                  an exporter. The base mode is what Encrypted Client Hello and MLS use.",
        requirements: &RFC9180_REQS,
    },
    Standard {
        id: "RFC 7748",
        title: "Elliptic Curves for Security",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2016,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7748",
        summary: "Curve25519 and Curve448, and the X25519 and X448 functions over them.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7919",
        title: "Negotiated Finite Field Diffie-Hellman Ephemeral Parameters for TLS",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2016,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7919",
        summary: "The five named safe-prime groups ffdhe2048 to ffdhe8192, derived from the \
                  digits of e, with their strengths and the shortest private exponents that \
                  keep them.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8017",
        title: "PKCS #1: RSA Cryptography Specifications Version 2.2",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2016,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8017",
        summary: "RSA encryption and signatures: OAEP, PSS and the v1.5 paddings, with the \
                  DigestInfo prefixes that section 9.2 specifies.",
        requirements: &RFC8017_REQS,
    },
    Standard {
        id: "RFC 8018",
        title: "PKCS #5: Password-Based Cryptography Specification Version 2.1",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2017,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8018",
        summary: "PBKDF2 as the IETF states it, matching SP 800-132.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8032",
        title: "Edwards-Curve Digital Signature Algorithm (EdDSA)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2017,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8032",
        summary: "Ed25519 and Ed448: deterministic signatures with no per-message randomness \
                  and no nonce to reuse.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 3161",
        title: "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2001,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc3161",
        summary: "The time-stamp token: a CMS SignedData over a TSTInfo stating a hash, a \
                  time, a policy and a serial number, signed by a TSA whose certificate is \
                  for id-kp-timeStamping. Updated by RFC 5816.",
        requirements: &RFC3161_REQS,
    },
    Standard {
        id: "RFC 5816",
        title: "ESSCertIDv2 Update for RFC 3161",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5816",
        summary: "Lets a time-stamp token identify its TSA's certificate by ESSCertIDv2, \
                  under a hash other than SHA-1, in place of RFC 3161's ESSCertID.",
        requirements: &RFC5816_REQS,
    },
    Standard {
        id: "RFC 5035",
        title: "Enhanced Security Services (ESS) Update: Adding CertID Algorithm Agility",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2007,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5035",
        summary: "SigningCertificateV2 and ESSCertIDv2: a signed attribute naming the \
                  signer's certificate by a hash, SHA-256 by default, and optionally its \
                  issuer and serial number; the first identifies the signing certificate.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5652",
        title: "Cryptographic Message Syntax (CMS)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2009,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5652",
        summary: "SignedData and SignerInfo, and the signed attributes content-type and \
                  message-digest that bind a signature to its content; a time-stamp token \
                  is one.",
        requirements: &RFC5652_REQS,
    },
    Standard {
        id: "RFC 9052",
        title: "CBOR Object Signing and Encryption (COSE): Structures and Process",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2022,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9052",
        summary: "COSE's message structures and headers: COSE_Sign1 and the Sig_structure it \
                  signs, crit, and the protected and unprotected buckets. Appendix C.2.1 is the \
                  ES256 COSE_Sign1 this library verifies.",
        requirements: &RFC9052_REQS,
    },
    Standard {
        id: "RFC 9053",
        title: "CBOR Object Signing and Encryption (COSE): Initial Algorithms",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2022,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9053",
        summary: "COSE's ECDSA and EdDSA identifiers: ES256, ES384, ES512 with signatures as \
                  fixed-width r || s rather than DER, and EdDSA (-8).",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8230",
        title: "Using RSA Algorithms with CBOR Object Signing and Encryption (COSE) Messages",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2017,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8230",
        summary: "PS256, PS384 and PS512: RSASSA-PSS in COSE, MGF1 over the same hash, a salt \
                  as long as the hash, and keys of 2048 bits or more.",
        requirements: &RFC8230_REQS,
    },
    Standard {
        id: "RFC 9360",
        title: "CBOR Object Signing and Encryption (COSE): Header Parameters for Carrying and \
                Referencing X.509 Certificates",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9360",
        summary: "x5chain (label 33): the signer's certificates, leaf first, one as a byte \
                  string and several as an array.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9864",
        title: "Fully-Specified Algorithms for JSON Object Signing and Encryption (JOSE) and \
                CBOR Object Signing and Encryption (COSE)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9864",
        summary: "Algorithm identifiers that name the curve: Ed25519 (-19) and Ed448 (-53) in \
                  place of the polymorphic EdDSA, which it deprecates.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9964",
        title: "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and \
                Encryption (COSE)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9964",
        summary: "COSE and JOSE algorithm identifiers for FIPS 204 pure ML-DSA with an empty \
                  context string: ML-DSA-44 (-48), ML-DSA-65 (-49) and ML-DSA-87 (-50), carrying \
                  raw FIPS 204 signature bytes over the COSE Sig_structure.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9882",
        title: "Use of the ML-DSA Signature Algorithm in the Cryptographic Message Syntax (CMS)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9882",
        summary: "CMS SignedData conventions for FIPS 204 pure ML-DSA (empty context, absent \
                  signatureAlgorithm parameters) and Table 1 suitable digest algorithms with \
                  signedAttrs (SHA-256/384/512 for ML-DSA-44, SHA-384/512 for ML-DSA-65, \
                  SHA-512 for ML-DSA-87), used by RFC 3161 time-stamp token verification.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8949",
        title: "Concise Binary Object Representation (CBOR)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2020,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8949",
        summary: "CBOR, and in section 4.2.1 its core deterministic encoding: shortest heads, \
                  definite lengths and map keys in bytewise order, which COSE's signed bytes \
                  are written in here. The reader takes any well-formed definite-length \
                  CBOR, and this encoding only when asked to.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9380",
        title: "Hashing to Elliptic Curves",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9380",
        summary: "hash_to_field, expand_message_xmd and the curve maps, with suites for the \
                  NIST curves among others. Appendices J and K carry the vectors this library \
                  is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9807",
        title: "The OPAQUE Augmented Password-Authenticated Key Exchange (aPAKE) Protocol",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2025,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9807",
        summary: "OPAQUE, from the CFRG: registration, the envelope, and the OPAQUE-3DH login, \
                  with recommended configurations. Appendix C carries the P-256 vectors this \
                  library is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9497",
        title: "Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2023,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9497",
        summary: "The OPRF, VOPRF and POPRF protocols and their ciphersuites, from the CFRG. \
                  Appendix A.3 carries the P256-SHA256 vectors this library is checked \
                  against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7914",
        title: "The scrypt Password-Based Key Derivation Function",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2016,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7914",
        summary: "scrypt: PBKDF2-HMAC-SHA256 around ROMix, a sequential memory-hard mix over \
                  Salsa20/8. Section 12 carries the four vectors this library is checked \
                  against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 4253",
        title: "The Secure Shell (SSH) Transport Layer Protocol",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2006,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc4253",
        summary: "SSH's binary packet protocol and key exchange. Section 7.2 derives the six \
                  transport keys from K, H and the session identifier, the KDF SP 800-135 \
                  section 5.2 approves.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5753",
        title: "Use of Elliptic Curve Cryptography (ECC) Algorithms in Cryptographic Message \
                Syntax (CMS)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2010,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5753",
        summary: "ECDH key agreement and ECDSA in CMS. Key agreement derives its \
                  key-encryption key with the ANS X9.63 KDF, SharedInfo being the DER of \
                  ECC-CMS-SharedInfo (section 7.2).",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8418",
        title: "Use of the Elliptic Curve Diffie-Hellman Key Agreement Algorithm with X25519 \
                and X448 in the Cryptographic Message Syntax (CMS)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2018,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8418",
        summary: "X25519 and X448 key agreement in CMS, deriving the key-encryption key with \
                  the ANS X9.63 KDF (section 2.1) or HKDF (section 2.2).",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8439",
        title: "ChaCha20 and Poly1305 for IETF Protocols",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2018,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8439",
        summary: "ChaCha20-Poly1305. Fast and constant-time in software without hardware \
                  support, which is why it is the right default where AES-NI is absent.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 10073",
        title: "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in \
                X.509 Public Key Infrastructure",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc10073",
        summary: "ML-DSA and a traditional signature over one pre-hashed, labelled message, \
                  both required. A Proposed Standard of the LAMPS working group, November \
                  2026, published from draft-ietf-lamps-pq-composite-sigs-19 with its \
                  labels, prefix, object identifiers and encodings unchanged. Appendix E \
                  carries the vectors this library is checked against, the same values as \
                  the draft's.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-ietf-lamps-pq-composite-kem-23",
        title: "Composite ML-KEM for use in X.509 Public Key Infrastructure",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/23/",
        summary: "ML-KEM and a traditional KEM -- RSA-OAEP, or ECDH, X25519 or X448 promoted to \
                  one -- under a SHA3-256 combiner over both secrets, the traditional \
                  ciphertext and public key, and a per-algorithm label. An Internet-Draft of \
                  the LAMPS working group, not yet an RFC: its labels, encodings and object \
                  identifiers may change before it becomes one. Appendix G carries the vectors \
                  this library is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-connolly-cfrg-xwing-kem-11",
        title: "X-Wing: general-purpose hybrid post-quantum KEM",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/",
        summary: "ML-KEM-768 and X25519 under a SHA3-256 combiner that also hashes the X25519 \
                  ciphertext and public key, so the shared secret holds while either component \
                  does. An individual Internet-Draft, not yet an RFC: its label and layout may \
                  change before it becomes one. Its three test vectors, also in Appendix C, are \
                  the ones this library is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-irtf-cfrg-concrete-hybrid-kems-04",
        title: "Concrete Hybrid PQ/T Key Encapsulation Mechanisms",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/04/",
        summary: "Three hybrid KEMs built with the CG framework: MLKEM768-X25519, MLKEM768-P256 and \
                  MLKEM1024-P384, each a SHA3-256 combiner over an ML-KEM and a nominal group. An \
                  Internet-Draft, not yet an RFC. Appendix B.3 carries the ten MLKEM1024-P384 vectors \
                  this library is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-irtf-cfrg-hybrid-kems-12",
        title: "Hybrid PQ/T Key Encapsulation Mechanisms",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/12/",
        summary: "The generic frameworks for combining a post-quantum KEM with a traditional one or a \
                  nominal group, among them the CG framework with the C2PRI combiner, and the \
                  properties each needs of its components. An Internet-Draft, not yet an RFC.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-ietf-hpke-pq-05",
        title: "Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/",
        summary: "HPKE KEMs for ML-KEM alone and for the hybrids MLKEM768-P256, MLKEM1024-P384 \
                  and X-Wing, each taken as its own document defines it, with DeriveKeyPair by \
                  SHAKE256 LabeledDerive and keys and encapsulations serialized as themselves. \
                  A working-group Internet-Draft, not yet an RFC. Appendix A carries the \
                  vectors this library is checked against (A.1 through A.6, A.11 and A.12 end to \
                  end, and A.13's KEM half), also in its repository at tag \
                  draft-ietf-hpke-pq-05.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-ietf-hpke-hpke-06",
        title: "Hybrid Public Key Encryption",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/06/",
        summary: "The revision of RFC 9180, an Internet-Draft in the RFC Editor's queue, not yet \
                  an RFC. Cited here for section 4.4's LabeledDerive, the one-stage key schedule \
                  and exporter for SHAKE128 (0x0010) and SHAKE256 (0x0011), and Export-Only \
                  AEAD (0xFFFF) with Nk = Nn = 0; RFC 9180's two-stage key schedule is unchanged \
                  for HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512. Its TurboSHAKE KDFs (0x0012, \
                  0x0013) are not implemented.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-longa-cfrg-frodokem-04",
        title: "FrodoKEM: key encapsulation from learning with errors",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/04/",
        summary: "FrodoKEM-640, -976 and -1344, salted and ephemeral, each with its matrix \
                  generated by AES-128 or SHAKE128. An individual Internet-Draft of 5 December \
                  2026, not yet an RFC. It replaces revision -03 (22 June 2026), from which \
                  the FrodoKEM-1344 implementation was written; -04 changes only its front \
                  matter, so its algorithms, parameters, tables and section numbers are \
                  -03's. Its authors say -03 is aligned with ISO/IEC 18033-2:2006/Amd 2:2026 \
                  for FrodoKEM-976 and -1344; the ISO text was not read here. The \
                  implementation is checked against the designers' known-answer files.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-irtf-cfrg-xchacha-03",
        title: "XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2020,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/",
        summary: "HChaCha20 and the 192-bit-nonce variant of ChaCha20-Poly1305. An Internet-Draft \
                  of the CFRG that expired in July 2020 without becoming an RFC, so it is not \
                  normative; it is cited because nothing else defines the construction that \
                  libsodium, Go and Tink share. Sections 2.2.1 and A.3 carry the vectors this \
                  library is checked against.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "draft-ietf-sshm-chacha20-poly1305-04",
        title: "Secure Shell (SSH) authenticated encryption cipher: chacha20-poly1305",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2026,
        status: StandardStatus::Informational,
        superseded_by: &[],
        url: "https://datatracker.ietf.org/doc/draft-ietf-sshm-chacha20-poly1305/04/",
        summary: "OpenSSH's chacha20-poly1305@openssh.com, written up by the SSHM working \
                  group from OpenSSH's PROTOCOL.chacha20poly1305, which OpenSSH removed in its \
                  favour in 2025. An Internet-Draft, so not normative. Appendix A is the worked \
                  example this library is checked against. It names the two key halves K_1 \
                  and K_2 the other way round from OpenSSH's file; the roles by position \
                  agree.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 8452",
        title: "AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2019,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc8452",
        summary: "The nonce-misuse-resistant mode. Repeating a nonce leaks only whether two \
                  plaintexts were equal, rather than costing the authentication key as it does \
                  in GCM. Appendix C carries the vectors this library still wants.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 3610",
        title: "Counter with CBC-MAC (CCM)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2003,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc3610",
        summary: "CCM as 802.11i uses it, the same construction SP 800-38C approves. Section \
                  8 carries 24 packet vectors with every intermediate value, which is what \
                  makes a wrong B0 flags byte findable.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 5297",
        title: "Synthetic Initialization Vector (SIV) Authenticated Encryption Using the \
                Advanced Encryption Standard (AES)",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2008,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc5297",
        summary: "AES-SIV: deterministic authenticated encryption from S2V, a CMAC-based PRF \
                  over a vector of strings, and CTR mode keyed by its output. Appendix A \
                  carries a deterministic example and a nonce-based one with two \
                  associated-data strings.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 7253",
        title: "The OCB Authenticated-Encryption Algorithm",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2014,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc7253",
        summary: "OCB3 with AES: single-pass authenticated encryption, one block-cipher call \
                  per block. Appendix A carries sixteen samples, the internal values of one, \
                  and an iterated check that covers every key size and tag length it defines.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "IEEE 1619-2018",
        title: "IEEE Standard for Cryptographic Protection of Data on Block-Oriented Storage \
                Devices",
        body: Body::Literature,
        scope: Scope::Algorithm,
        year: 2018,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://doi.org/10.1109/IEEESTD.2019.8637988",
        summary: "XTS-AES, the tweakable mode of the storage-encryption standard, with \
                  ciphertext stealing for data units that are not a multiple of 16 bytes. It \
                  revises the 2007 edition; SP 800-38E is what adds that the two key halves \
                  must differ. A paid publication of the IEEE, not a document of a standards \
                  body this registry has a category for, so it is cited by DOI like the \
                  literature.",
        requirements: &NO_REQS,
    },
    Standard {
        id: "RFC 9106",
        title: "Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work \
                Applications",
        body: Body::Ietf,
        scope: Scope::Algorithm,
        year: 2021,
        status: StandardStatus::Current,
        superseded_by: &[],
        url: "https://www.rfc-editor.org/rfc/rfc9106",
        summary: "Argon2. Memory-hard, which is what denies an attacker the hardware advantage \
                  that PBKDF2 concedes. Not FIPS-approved.",
        requirements: &NO_REQS,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ImplStatus;
    use std::collections::BTreeSet;
    use std::format;
    use std::path::PathBuf;
    use std::vec::Vec;

    /// The workspace root, found by walking up from this crate.
    fn workspace_root() -> PathBuf {
        let mut here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for _ in 0..4 {
            if here.join("Cargo.toml").is_file() && here.join("crates").is_dir() {
                return here;
            }
            if !here.pop() {
                break;
            }
        }
        panic!("could not find the workspace root");
    }

    /// Every document a registry entry cites must be described here.
    ///
    /// This is the first half of the coupling: the registry cannot start citing
    /// something the knowledgebase has never heard of.
    #[test]
    fn every_cited_standard_is_in_the_knowledgebase() {
        let mut missing: BTreeSet<&str> = BTreeSet::new();
        for e in REGISTRY {
            for s in e.standards {
                if standard(s).is_none() {
                    missing.insert(s);
                }
            }
        }
        assert!(
            missing.is_empty(),
            "registry entries cite documents the knowledgebase does not describe: {missing:?}"
        );
    }

    /// And the second half: nothing here is unused unless it says why.
    ///
    /// Without this the knowledgebase could accumulate documents nobody
    /// implements, which is how a reference turns into a wish list.
    #[test]
    fn every_standard_is_cited_or_marked_as_context() {
        for s in STANDARDS {
            if s.is_cited() {
                continue;
            }
            // The only uncited documents allowed are the ones that govern the
            // module rather than an algorithm, and they must declare it.
            assert_eq!(
                s.scope,
                Scope::Module,
                "{} is in the knowledgebase but no entry cites it, and it is not declared as governing the module",
                s.id
            );
        }
        // And the converse: a module-scoped document must not be cited by an
        // entry, or the distinction has stopped meaning anything.
        for s in STANDARDS {
            if s.scope == Scope::Module {
                assert!(
                    !s.is_cited(),
                    "{} is declared module-scoped but an entry cites it",
                    s.id
                );
            }
        }
    }

    /// The check that makes this a fixture rather than a document.
    ///
    /// A requirement claiming to be met names a file and a symbol, and both
    /// must be real. Rename the function and this fails, which is the whole
    /// point: the knowledgebase cannot drift away from the code silently.
    #[test]
    fn every_met_requirement_points_at_code_that_exists() {
        let root = workspace_root();
        let mut checked = 0;
        for (std_doc, req) in requirements() {
            let (file, symbol) = match req.compliance {
                Compliance::Met { file, symbol } => (file, symbol),
                // A partial claim names code too, and is held to the same
                // standard. Otherwise "partial" becomes the place unverifiable
                // claims go to hide.
                Compliance::Partial { file, symbol, gap } => {
                    assert!(
                        gap.len() > 40,
                        "{} is partial and must say what is missing",
                        req.id
                    );
                    (file, symbol)
                }
                _ => continue,
            };
            let path = root.join(file);
            assert!(
                path.is_file(),
                "{} ({}) names a file that does not exist: {file}",
                req.id,
                std_doc.id
            );
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{} cannot read {file}: {e}", req.id));
            assert!(
                text.contains(symbol),
                "{} ({}) names {symbol:?}, which does not appear in {file}",
                req.id,
                std_doc.id
            );
            checked += 1;
        }
        assert!(
            checked >= 12,
            "too few requirements are wired to code: {checked}"
        );
    }

    /// Requirements must bear on algorithms that exist.
    #[test]
    fn requirement_targets_resolve() {
        for (std_doc, req) in requirements() {
            for target in req.applies_to {
                assert!(
                    REGISTRY.iter().any(|e| e.id == *target),
                    "{} ({}) applies to {target:?}, which is not a registry entry",
                    req.id,
                    std_doc.id
                );
            }
        }
    }

    /// Identifiers are the join keys for every export, so they must be unique.
    #[test]
    fn identifiers_are_unique() {
        let mut seen = BTreeSet::new();
        for s in STANDARDS {
            assert!(seen.insert(s.id), "duplicate standard id {}", s.id);
        }
        let mut seen = BTreeSet::new();
        for (_, r) in requirements() {
            assert!(seen.insert(r.id), "duplicate requirement id {}", r.id);
        }
    }

    /// `superseded_by` must name documents that are here.
    #[test]
    fn supersession_links_resolve() {
        for s in STANDARDS {
            for target in s.superseded_by {
                assert!(
                    standard(target).is_some(),
                    "{} is superseded by {target:?}, which is not described",
                    s.id
                );
            }
            if s.status == StandardStatus::Superseded {
                assert!(
                    !s.superseded_by.is_empty(),
                    "{} is marked superseded but names no successor",
                    s.id
                );
            }
        }
    }

    /// An algorithm the library offers must not rest solely on a withdrawn
    /// document.
    ///
    /// This is the invariant that keeps the knowledgebase honest about the
    /// registry: if Triple DES were ever promoted to available, this would
    /// fail, and it should.
    #[test]
    fn nothing_available_rests_only_on_a_withdrawn_document() {
        for e in REGISTRY {
            if e.status != ImplStatus::Available {
                continue;
            }
            let live = e
                .standards
                .iter()
                .any(|id| standard(id).map(|s| s.status.is_current()).unwrap_or(false));
            assert!(
                live,
                "{} is available but every document it cites is withdrawn or superseded",
                e.id
            );
        }
    }

    /// URLs follow each publisher's scheme rather than being transcribed one at
    /// a time.
    ///
    /// The module doc says this is a constructed locator, not a verified link.
    /// Asserting the rule is what makes that claim meaningful.
    #[test]
    fn locators_follow_the_publisher_scheme() {
        for s in STANDARDS {
            match s.body {
                Body::Nist => assert!(
                    s.url.starts_with("https://doi.org/10.6028/NIST."),
                    "{} does not use the NIST DOI scheme: {}",
                    s.id,
                    s.url
                ),
                // An Internet-Draft never reached the RFC editor, so it is
                // located on the datatracker by its own name and revision, and
                // cannot claim to be in force.
                Body::Ietf if s.id.starts_with("draft-") => {
                    let (name, rev) = s.id.rsplit_once('-').expect("a draft names its revision");
                    assert_eq!(
                        s.url,
                        format!("https://datatracker.ietf.org/doc/{name}/{rev}/"),
                        "{} does not use the datatracker scheme",
                        s.id
                    );
                    assert_eq!(
                        s.status,
                        StandardStatus::Informational,
                        "{} is a draft, not a standard",
                        s.id
                    );
                }
                Body::Ietf => assert!(
                    s.url.starts_with("https://www.rfc-editor.org/rfc/rfc"),
                    "{} does not use the RFC editor scheme: {}",
                    s.id,
                    s.url
                ),
                // A paper with no DOI has to say so, so that the exception is
                // stated in the entry rather than discovered here.
                Body::Literature => assert!(
                    s.url.starts_with("https://doi.org/10.") || s.summary.contains("It has no DOI"),
                    "{} does not use a DOI and does not say it has none: {}",
                    s.id,
                    s.url
                ),
                // Code is not a specification, and the entry has to admit it.
                Body::Reference => assert!(
                    s.url.starts_with("https://")
                        && s.summary
                            .contains("defined by its reference implementation"),
                    "{} must link the release and say it has no specification: {}",
                    s.id,
                    s.url
                ),
            }
        }
    }

    /// Every document must actually say something.
    #[test]
    fn documents_are_described() {
        for s in STANDARDS {
            assert!(!s.title.is_empty(), "{} has no title", s.id);
            assert!(s.summary.len() > 40, "{} has a thin summary", s.id);
            // Shannon's 1949 paper, for the one-time pad, is the oldest.
            assert!(s.year >= 1949 && s.year <= 2026, "{} has an odd year", s.id);
        }
        for (_, r) in requirements() {
            assert!(!r.statement.is_empty(), "{} has no statement", r.id);
            assert!(!r.rationale.is_empty(), "{} has no rationale", r.id);
            assert!(!r.section.is_empty(), "{} cites no section", r.id);
        }
    }

    /// Nothing here may claim validation. The one requirement about it must
    /// resolve to a refusal.
    #[test]
    fn the_knowledgebase_does_not_claim_validation() {
        let (_, req) = requirement("fips-140-3-validation-claim").expect("the entry must exist");
        assert_eq!(req.obligation, Obligation::ShallNot);
        assert!(
            req.rationale.contains("no certificate"),
            "the rationale must state plainly that there is no certificate"
        );
        for s in STANDARDS {
            for (_, r) in requirements() {
                assert!(
                    !r.statement.contains("is validated"),
                    "{} appears to claim validation",
                    r.id
                );
            }
            assert!(
                !s.summary.contains("validated by"),
                "{} appears to claim validation",
                s.id
            );
        }
    }

    /// Prose must not carry the wreckage of its own line wrapping.
    ///
    /// These strings reach the CLI, the MCP responses and every export. When a
    /// wrapped literal goes wrong, the source indentation ends up *inside* the
    /// string, and it surfaces as a stray gap in the middle of a sentence that
    /// looks like a bug in whatever is displaying it rather than a data problem
    /// here.
    ///
    /// This has now happened twice, which is why it is a test rather than a
    /// resolution to be careful. It covers the registry as well, since the same
    /// prose fields and the same wrapping style are used there, and the first
    /// thing it caught was damage already committed in that file.
    #[test]
    fn prose_has_no_embedded_whitespace_runs() {
        fn check(what: &str, text: &str) {
            // Two spaces. Written via a constant so a whitespace-normalising
            // pass over this file cannot quietly turn the check into "contains
            // a space", which every string does.
            const RUN: &str = "  ";
            assert_eq!(RUN.len(), 2, "the guard's own pattern was rewritten");
            assert!(!text.contains(RUN), "{what} has a run of spaces: {text:?}");
            assert!(!text.contains('\t'), "{what} has a tab: {text:?}");
            assert!(!text.contains('\n'), "{what} has a newline: {text:?}");
        }

        for s in STANDARDS {
            check(&format!("{} title", s.id), s.title);
            check(&format!("{} summary", s.id), s.summary);
        }
        for (_, r) in requirements() {
            check(&format!("{} statement", r.id), r.statement);
            check(&format!("{} rationale", r.id), r.rationale);
            match r.compliance {
                Compliance::Partial { gap, .. } => check(&format!("{} gap", r.id), gap),
                Compliance::NotApplicable { why } | Compliance::Unmet { why } => {
                    check(&format!("{} reason", r.id), why)
                }
                Compliance::Met { .. } => {}
            }
        }
        for e in REGISTRY {
            check(&format!("{} summary", e.id), e.summary);
            check(&format!("{} notes", e.id), e.notes);
            for c in e.constraints {
                check(&format!("{}/{} requirement", e.id, c.id), c.requirement);
                check(&format!("{}/{} consequence", e.id, c.id), c.consequence);
            }
        }
    }

    /// Lookups work by the citation string the registry uses, case-insensitively.
    #[test]
    fn lookup_works_the_way_callers_will_use_it() {
        assert_eq!(standard("FIPS 203").map(|s| s.id), Some("FIPS 203"));
        assert_eq!(standard("fips 203").map(|s| s.id), Some("FIPS 203"));
        assert!(standard("FIPS 999").is_none());

        let (doc, req) = requirement("fips-203-encaps-key-check").unwrap();
        assert_eq!(doc.id, "FIPS 203");
        assert_eq!(req.obligation, Obligation::Shall);

        let for_kem: Vec<_> = standards_for("ml-kem-768").map(|s| s.id).collect();
        assert!(for_kem.contains(&"FIPS 203"), "got {for_kem:?}");

        let algs: Vec<_> = standard("FIPS 203").unwrap().algorithms().collect();
        assert!(algs.contains(&"ml-kem-768"), "got {algs:?}");
    }
}
