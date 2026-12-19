//! Intent-driven algorithm selection.
//!
//! [`Query`] answers "which algorithms match these predicates?".
//! This module answers the question an agent actually has: *"I need to do X
//! under constraints Y — what should I call, and what will bite me?"*
//!
//! The output is a [`Recommendation`] carrying the chosen algorithm, the
//! reasoning, the rejected alternatives with *why* they were rejected, and the
//! constraints the caller must honour. An agent can act on it; a human can
//! audit it.
//!
//! ```
//! use ic_ontology::select::{recommend, Intent, Policy};
//!
//! let r = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED).unwrap();
//! assert_eq!(r.primary.id, "aes-256-gcm");
//!
//! // The default answers from the CNSA 2.0 profile.
//! let r = recommend(Intent::HashData, Policy::DEFAULT).unwrap();
//! assert_eq!(r.primary.id, "sha2-384");
//!
//! // The rankings before that, for a caller that opts back to them.
//! let r = recommend(Intent::HashData, Policy::DEFAULT.compat()).unwrap();
//! assert_eq!(r.primary.id, "sha2-256");
//! ```
//!
//! # The default is CNSA 2.0, hybrid
//!
//! Under [`Preference::Cnsa2`], which [`Policy::DEFAULT`],
//! [`Policy::POST_QUANTUM`] and [`Policy::FIPS_APPROVED`] carry, each intent
//! answers from [`crate::profile::CNSA_2_0`]: AES-256-GCM, SHA-384,
//! HMAC-SHA-384, HKDF-SHA-384, MLKEM1024-P384 for key agreement, HPKE with
//! MLKEM1024-P384 to encrypt to a public key, and the ML-DSA-87 + ECDSA P-384
//! composite for signatures. For the two intents the profile does not name,
//! it answers with the strongest approved option the registry has:
//! PBKDF2-HMAC-SHA-512 and HMAC_DRBG over SHA-512. The post-quantum hybrids
//! built on X25519, Ed25519 and Ed448 are the fallback, named as rejected or
//! as the alternative, never the answer while the CNSA choice is available.
//! Key agreement, encryption to a public key and signatures are never
//! answered with a classical scheme alone, nor with ML-KEM or ML-DSA alone
//! (`no-lattice-alone`). No HPKE suite is approved-mode, so under a FIPS
//! policy encryption to a public key has no answer; [`decline_reason`] says
//! what to build instead.
//!
//! Neither hybrid is approved-mode, and an approved-only build leaves both out,
//! so under a FIPS policy key agreement and signatures are answered with ECDH
//! and ECDSA on P-384, approved and CNSA 1.0's (Table II), flagged not
//! quantum-safe ([`Recommendation::quantum_safe`] is `false`), with the
//! reason and the way to reach CNSA 2.0 ([`decline_reason`]'s text) in the
//! rationale and a serious constraint on each entry. Never the lattice half
//! alone, and nothing weaker than P-384; where the policy also rules out
//! P-384, the answer is [`NoRecommendation::NothingSatisfiesPolicy`].
//! [`Policy::compat`] opts back to the rankings this library used before,
//! which answer those with ECDH and ECDSA on P-256.

use crate::assumptions::{rests_on, stands, strength_under, Assumption, Assumptions};
use crate::query::Query;
use crate::types::{Class, Constraint, Entry, FipsStatus, ImplStatus, Purpose, Strength};

/// What the caller is trying to accomplish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Intent {
    /// Encrypt a message so it cannot be read or altered.
    EncryptMessage,
    /// Detect modification of data, with no key involved.
    HashData,
    /// Authenticate a message with a shared key.
    AuthenticateMessage,
    /// Turn a shared secret or master key into application keys.
    DeriveKey,
    /// Turn a user password into a key, or store it for later verification.
    HashPassword,
    /// Establish a shared secret with a remote peer.
    AgreeKey,
    /// Sign data so a third party can verify authorship.
    SignData,
    /// Generate unpredictable bytes.
    GenerateRandom,
    /// Encrypt a conversation end to end between people or agents, with
    /// forward secrecy and recovery after compromise.
    E2eeMessaging,
    /// Encrypt a message to a recipient's public key in one shot, with no
    /// session and no reply: a push token sealed to a gateway's key, a file
    /// sealed to a person's.
    EncryptToPublicKey,
}

impl Intent {
    /// Stable identifier used in CLI and MCP output.
    pub const fn id(self) -> &'static str {
        match self {
            Self::EncryptMessage => "encrypt-message",
            Self::HashData => "hash-data",
            Self::AuthenticateMessage => "authenticate-message",
            Self::DeriveKey => "derive-key",
            Self::HashPassword => "hash-password",
            Self::AgreeKey => "agree-key",
            Self::SignData => "sign-data",
            Self::GenerateRandom => "generate-random",
            Self::E2eeMessaging => "e2ee-messaging",
            Self::EncryptToPublicKey => "encrypt-to-public-key",
        }
    }

    /// Every intent, for enumeration.
    pub const ALL: &'static [Intent] = &[
        Intent::EncryptMessage,
        Intent::HashData,
        Intent::AuthenticateMessage,
        Intent::DeriveKey,
        Intent::HashPassword,
        Intent::AgreeKey,
        Intent::SignData,
        Intent::GenerateRandom,
        Intent::E2eeMessaging,
        Intent::EncryptToPublicKey,
    ];

    /// Parse an intent from its identifier.
    pub fn from_id(id: &str) -> Option<Intent> {
        Self::ALL.iter().copied().find(|i| i.id() == id)
    }

    /// The class and purpose this intent maps onto, and the family where the
    /// two do not pin it down.
    ///
    /// `AgreeKey` deliberately leaves the class open: a Diffie-Hellman scheme
    /// and a KEM are different objects that serve the same goal, and a
    /// post-quantum migration needs the KEM to surface for this intent.
    /// `EncryptToPublicKey` is HPKE's: a bare KEM establishes a key and
    /// encrypts nothing, and keying an AEAD from one by hand is a construction
    /// of the caller's own.
    const fn shape(self) -> (Option<Class>, Purpose, Option<&'static str>) {
        match self {
            Self::EncryptMessage => (Some(Class::Aead), Purpose::Confidentiality, None),
            Self::HashData => (Some(Class::Hash), Purpose::Integrity, None),
            Self::AuthenticateMessage => (Some(Class::Mac), Purpose::Authentication, None),
            Self::DeriveKey => (Some(Class::Kdf), Purpose::KeyDerivation, None),
            Self::HashPassword => (Some(Class::PasswordKdf), Purpose::PasswordHashing, None),
            Self::AgreeKey => (None, Purpose::KeyEstablishment, None),
            Self::SignData => (Some(Class::Signature), Purpose::NonRepudiation, None),
            Self::GenerateRandom => (Some(Class::Drbg), Purpose::RandomGeneration, None),
            Self::E2eeMessaging => (Some(Class::SecureMessaging), Purpose::Confidentiality, None),
            Self::EncryptToPublicKey => (Some(Class::Kem), Purpose::Confidentiality, Some(HPKE)),
        }
    }
}

/// Deployment constraints that shape the choice.
///
/// `PartialEq` is derived because a policy is plain configuration and callers
/// compare them — to tell whether a detected policy differs from a constant, or
/// to assert one in a test. Deriving it also means adding a field cannot
/// quietly leave an equality check comparing only the old ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Only algorithms usable in the FIPS approved mode are acceptable.
    pub require_fips: bool,
    /// Minimum classical security strength in bits.
    pub min_classical_bits: u16,
    /// Minimum quantum security strength in bits; above zero this excludes
    /// every classical asymmetric scheme.
    pub min_quantum_bits: u16,
    /// The target has AES hardware acceleration.
    ///
    /// The portable backend has none, so absent a hardware backend this makes
    /// ChaCha20-Poly1305 the faster choice by a wide margin.
    pub aes_hardware: bool,
    /// Assumptions the answer must not rest on, however the rest of the policy
    /// reads: each is taken to be broken. A candidate that rests on one is
    /// never the primary or the alternative, and is listed in `rejected` with
    /// the assumption named. A hybrid is the exception where it still
    /// [`stands`]: at least two of its components
    /// survive, one of them quantum-safe if it was, and it is then judged at
    /// the strength they leave it. When nothing is left, the answer is
    /// [`NoRecommendation::NothingSatisfiesPolicy`].
    ///
    /// This is how a deployment stops using a whole family at run time: see
    /// `ic_fips::disable_assumption`.
    pub excluded: Assumptions,
    /// Which ranking orders the candidates: CNSA 2.0 first, the default, or
    /// the rankings before it. See [`Preference`].
    pub prefer: Preference,
}

/// Which ranking [`recommend`] applies to the candidates a policy leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Preference {
    /// CNSA 2.0 first, deployed hybrid with P-384, the default.
    ///
    /// Each intent answers from [`crate::profile::CNSA_2_0`], and the
    /// post-quantum hybrids on X25519, Ed25519 and Ed448 are the fallback.
    /// Key agreement and signatures never answer with a classical scheme alone
    /// or a lattice scheme alone: where no hybrid satisfies the policy, as
    /// under a FIPS requirement, the answer is
    /// [`NoRecommendation::NothingSatisfiesPolicy`].
    #[default]
    Cnsa2,
    /// The rankings this library used before CNSA 2.0 became the default:
    /// ChaCha20-Poly1305 without AES hardware, SHA-256, HMAC-SHA-256,
    /// HKDF-SHA-256, Argon2id, X25519 and Ed25519 (ECDH and ECDSA on P-256
    /// under FIPS), and under a post-quantum floor MLKEM1024-P384 and the
    /// ML-DSA-87 + Ed448 composite. Opt back to them with [`Policy::compat`].
    Compat,
}

impl Preference {
    /// Stable identifier used in CLI and MCP output.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Cnsa2 => "cnsa-2.0",
            Self::Compat => "compat",
        }
    }
}

impl Policy {
    /// The default: CNSA 2.0 first ([`Preference::Cnsa2`]), 128-bit floor, no
    /// FIPS requirement, no AES hardware assumed.
    pub const DEFAULT: Policy = Policy {
        require_fips: false,
        min_classical_bits: 128,
        min_quantum_bits: 0,
        aes_hardware: false,
        excluded: Assumptions::EMPTY,
        prefer: Preference::Cnsa2,
    };

    /// Everything must be usable in the FIPS approved mode of operation,
    /// ranked CNSA 2.0 first. Neither hybrid is approved-mode, so key
    /// agreement and signatures have no answer under it; [`Policy::compat`]
    /// gives the classical approved answers.
    pub const FIPS_APPROVED: Policy = Policy {
        require_fips: true,
        min_classical_bits: 128,
        min_quantum_bits: 0,
        aes_hardware: false,
        excluded: Assumptions::EMPTY,
        prefer: Preference::Cnsa2,
    };

    /// This policy, also excluding `a`: nothing that rests on it is
    /// recommended. Chain it to exclude several.
    pub const fn without(self, a: Assumption) -> Policy {
        Policy {
            excluded: self.excluded.with(a),
            ..self
        }
    }

    /// This policy under the rankings before CNSA 2.0 became the default:
    /// the opt-back for a caller that relied on them. See
    /// [`Preference::Compat`].
    pub const fn compat(self) -> Policy {
        Policy {
            prefer: Preference::Compat,
            ..self
        }
    }

    /// The default policy, with `aes_hardware` filled in from the CPU.
    ///
    /// Under the CNSA 2.0 ranking AES-256-GCM is the answer either way, and
    /// the flag only changes what the rationale says about speed. Under
    /// [`Policy::compat`], on a machine with AES-NI, it flips the
    /// authenticated-encryption recommendation from ChaCha20-Poly1305 to
    /// AES-256-GCM, which is the faster answer there.
    pub fn detected() -> Policy {
        Policy {
            aes_hardware: crate::runtime::backend().fast_bulk_symmetric(),
            ..Policy::DEFAULT
        }
    }

    /// A FIPS policy with `aes_hardware` filled in from the CPU.
    pub fn detected_fips() -> Policy {
        Policy {
            aes_hardware: crate::runtime::backend().fast_bulk_symmetric(),
            ..Policy::FIPS_APPROVED
        }
    }

    /// A 192-bit floor with a FIPS requirement, as CNSA 1.0-aligned profiles
    /// ask for.
    ///
    /// This is a threshold, and CNSA 2.0 is not one: it names algorithms, all
    /// post-quantum for public-key use. For that, see
    /// [`crate::profile::CNSA_2_0`].
    ///
    /// This is what moves the answer from P-256 to P-384: the curves differ
    /// only in strength, so the selector picks on the number rather than on a
    /// hard-coded preference. It keeps the rankings it was written for
    /// ([`Preference::Compat`]), so its answers are unchanged;
    /// [`Policy::DEFAULT`] is the CNSA 2.0 one.
    pub const CNSA: Policy = Policy {
        require_fips: true,
        min_classical_bits: 192,
        min_quantum_bits: 0,
        aes_hardware: false,
        excluded: Assumptions::EMPTY,
        prefer: Preference::Compat,
    };

    /// Resist a future quantum adversary. Under the CNSA 2.0 ranking it gives
    /// the same answers as [`Policy::DEFAULT`], which already resists one.
    pub const POST_QUANTUM: Policy = Policy {
        require_fips: false,
        min_classical_bits: 128,
        min_quantum_bits: 128,
        aes_hardware: false,
        excluded: Assumptions::EMPTY,
        prefer: Preference::Cnsa2,
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An algorithm that was considered and passed over.
#[derive(Debug, Clone, Copy)]
pub struct Rejected {
    /// The algorithm's identifier.
    pub id: &'static str,
    /// Why it was not chosen.
    pub reason: &'static str,
}

/// The result of a selection.
#[derive(Debug, Clone, Copy)]
pub struct Recommendation {
    /// The intent this answers.
    pub intent: Intent,
    /// The recommended algorithm.
    pub primary: &'static Entry,
    /// `primary`'s strength under the policy: the entry's own rating, or, for
    /// a hybrid the policy's exclusions have cut down, what its standing
    /// components give ([`strength_under`]). `primary.strength` is the
    /// rating, which does not change with the policy; report this one.
    pub strength: Strength,
    /// Why this one.
    pub rationale: &'static str,
    /// A second choice, when one exists.
    pub alternative: Option<&'static Entry>,
    /// Algorithms considered and passed over, with reasons.
    pub rejected: [Option<Rejected>; 3],
    /// The constraints the caller must honour to use `primary` safely.
    pub must_observe: &'static [Constraint],
}

impl Recommendation {
    /// Iterate the rejected candidates.
    pub fn rejected(&self) -> impl Iterator<Item = &Rejected> {
        self.rejected.iter().flatten()
    }

    /// Whether the answer resists a quantum adversary: `false` for a
    /// classical key agreement or signature, which Shor's algorithm breaks.
    /// Under a FIPS policy the CNSA 2.0 ranking answers key agreement and
    /// signing with ECDH and ECDSA on P-384, flagged this way, because
    /// neither hybrid is approved-mode; the rationale and the entry's
    /// constraints say how to reach CNSA 2.0 from there.
    /// With assumptions excluded, a hybrid is quantum-safe only through a
    /// standing quantum-safe component, which [`Recommendation::strength`]
    /// accounts for.
    pub fn quantum_safe(&self) -> bool {
        self.strength.quantum > 0
    }
}

/// Why no algorithm could satisfy the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoRecommendation {
    /// The registry knows a suitable algorithm, but it is not implemented here.
    ///
    /// Only an algorithm the caller could rely on elsewhere is named: one
    /// that is implemented here but not vouched for (`Experimental`), or one
    /// that is `Planned` and approved by a published FIPS. An `Excluded`
    /// entry is refused, and a `Planned` one with no published standard
    /// behind it, such as HQC or FN-DSA, is not an answer to obtain
    /// elsewhere: both give [`NoRecommendation::NothingSatisfiesPolicy`].
    KnownButUnavailable {
        /// The algorithm the caller should obtain elsewhere.
        id: &'static str,
    },
    /// Nothing in the registry satisfies the policy at all.
    NothingSatisfiesPolicy,
}

/// Entries implemented here that are never an answer on their own: every
/// FrodoKEM and eFrodoKEM set, whose shared secret belongs only in a hybrid
/// that includes a classical (ECDH) share (their `frodokem-only-in-a-hybrid`
/// constraint).
/// [`recommend`] drops them before it ranks anything, so no policy and no
/// exclusion makes one the primary, the alternative, or the algorithm
/// `KnownButUnavailable` names. With Module-LWE excluded, post-quantum key
/// agreement answers the hybrid that carries FrodoKEM-1344-SHAKE,
/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384, instead. They stay in the
/// registry, where a request for one by name finds it.
pub const NEVER_STANDALONE: &[&str] = &[
    "frodokem-640-shake",
    "frodokem-640-aes",
    "frodokem-976-shake",
    "frodokem-976-aes",
    "frodokem-1344-shake",
    "frodokem-1344-aes",
    "efrodokem-640-shake",
    "efrodokem-640-aes",
    "efrodokem-976-shake",
    "efrodokem-976-aes",
    "efrodokem-1344-shake",
    "efrodokem-1344-aes",
];

/// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384, the hybrid key agreement
/// offered only where a policy rules out the smaller ones.
const TRIPLE: &str = "mlkem1024-frodokem1344-ecdh-p384";

/// Why either ranking chose [`TRIPLE`].
const TRIPLE_RATIONALE: &str = "This policy rules out MLKEM1024-P384 and X-Wing, so the \
     answer is the three-way hybrid: ML-KEM-1024, FrodoKEM-1344-SHAKE and ECDH on P-384 under \
     an SP 800-227 combiner over SHA-512, whose shared secret holds while any one of them \
     does, and is offered while at least two of them stand and one of those is quantum-safe. \
     With Module-LWE excluded it runs on FrodoKEM, which rests on plain LWE rather than module \
     lattices, and P-384, so it stays quantum-safe. It is IronCrypto's own \
     construction, which nothing else interoperates with, not FIPS approved, and large: a \
     23,185-byte encapsulation key and a 23,361-byte ciphertext.";

/// Whether `e`, matching a policy, may be named as the answer this build
/// lacks: implemented but not vouched for, or planned and approved by a
/// published FIPS. A refused (`Excluded`) entry never is, and nor is a
/// planned one whose standard is unpublished or that no FIPS approves:
/// telling a caller to obtain HQC or FrodoKEM elsewhere would be a
/// recommendation of something this library has not accepted.
fn suitable_elsewhere(e: &Entry) -> bool {
    // Standalone use would bypass mandatory offline provisioning.
    if matches!(
        e.id,
        "one-time-pad" | "wegman-carter-mac" | "toeplitz-extractor"
    ) {
        return false;
    }
    match e.status {
        ImplStatus::Available | ImplStatus::Experimental => true,
        ImplStatus::Planned => e.fips == FipsStatus::Approved,
        ImplStatus::Excluded => false,
    }
}

/// Choose an algorithm for `intent` under `policy`.
///
/// Returns [`NoRecommendation::KnownButUnavailable`] rather than silently
/// downgrading when the correct answer exists but this build does not provide
/// it — the failure mode that would otherwise push an agent into using an
/// unapproved algorithm to satisfy a FIPS requirement.
///
/// In a build with `--cfg ic_approved_only` every policy requires FIPS
/// approval, because nothing else is in the build to recommend: the answer
/// is then the one [`Policy::FIPS_APPROVED`] gives, with the approved-mode
/// reason on each option passed over.
pub fn recommend(intent: Intent, policy: Policy) -> Result<Recommendation, NoRecommendation> {
    let policy = Policy {
        require_fips: policy.require_fips || cfg!(ic_approved_only),
        ..policy
    };
    let (class, purpose, family) = intent.shape();

    let base = Query::new().purpose(purpose).standalone_only();
    let base = match class {
        Some(c) => base.class(c),
        None => base,
    };
    let base = match family {
        Some(f) => base.family(f),
        None => base,
    };
    let base = base
        .min_classical_bits(policy.min_classical_bits)
        .min_quantum_bits(policy.min_quantum_bits);
    let base = if policy.require_fips {
        base.fips_approved_only()
    } else {
        base
    };

    // Is there a suitable algorithm at all, implemented or not? The exclusion
    // applies here too: an excluded algorithm is not "suitable but missing",
    // it is ruled out, and nothing should suggest obtaining it elsewhere.
    let excluding = base.excluding(policy.excluded);
    let any_suitable = excluding.run().find(|e| suitable_elsewhere(e));
    let available = excluding.available_only().run().next();

    if available.is_none() {
        return match any_suitable {
            Some(e) => Err(NoRecommendation::KnownButUnavailable { id: e.id }),
            None => Err(NoRecommendation::NothingSatisfiesPolicy),
        };
    }

    let mut rec = rank(intent, policy, excluding)?;
    // An answer always stands under the policy, so its strength under it is
    // meaningful (`strength_under`'s condition).
    rec.strength = strength_under(rec.primary.id, policy.excluded).unwrap_or(rec.primary.strength);
    if !policy.excluded.is_empty() {
        // What the answer would have been without the exclusion, so that each
        // candidate it removed is named rather than silently absent.
        let unexcluded = build_if_any(intent, policy, base);
        if let Some(u) = unexcluded {
            for e in [Some(u.primary), u.alternative].into_iter().flatten() {
                note_excluded(&mut rec, e, policy.excluded);
            }
            for r in u.rejected() {
                if let Some(e) = crate::query::get(r.id) {
                    note_excluded(&mut rec, e, policy.excluded);
                }
            }
        }
        // Whatever the curated text rejected for other reasons, but which also
        // falls to an excluded assumption, is rejected for that, too.
        for slot in rec.rejected.iter_mut().flatten() {
            if let Some(a) = falls_to(slot.id, policy.excluded) {
                slot.reason = excluded_reason(a);
            }
        }
    }
    Ok(rec)
}

/// [`rank`], unless the policy leaves it nothing to rank.
fn build_if_any(intent: Intent, policy: Policy, base: Query) -> Option<Recommendation> {
    base.available_only().run().next()?;
    rank(intent, policy, base).ok()
}

/// Rank the available candidates under the policy's [`Preference`].
///
/// Encryption to a public key is ranked in one place for both, by
/// [`to_public_key`], which can refuse where [`build`] would fall back.
fn rank(intent: Intent, policy: Policy, base: Query) -> Result<Recommendation, NoRecommendation> {
    match policy.prefer {
        _ if intent == Intent::EncryptToPublicKey => to_public_key(policy, base),
        Preference::Cnsa2 => cnsa(intent, policy, base),
        Preference::Compat => Ok(build(intent, policy, base)),
    }
}

/// Why the CNSA 2.0 answer for key agreement is not a hybrid under a FIPS
/// policy, and how to reach CNSA 2.0 from ECDH on P-384.
macro_rules! agree_pairing {
    () => {
        "Neither hybrid key agreement is approved-mode: MLKEM1024-P384, the CNSA 2.0 \
         answer, is left out of FIPS answers and of an approved-only build, and the default \
         never answers with ML-KEM-1024 alone (no-lattice-alone). To reach CNSA 2.0, pair \
         ECDH on P-384 with ML-KEM-1024 and derive the key from both secrets with an \
         approved KDF (SP 800-56C combination); in TLS, SecP384r1MLKEM1024 does this inside \
         HKDF-SHA-384. For ECDH on P-256, opt back with Policy::compat (ic recommend \
         --compat)."
    };
}

/// As [`agree_pairing`], for signatures.
macro_rules! sign_pairing {
    () => {
        "Neither hybrid signature is approved-mode: the ML-DSA-87 + ECDSA P-384 composite, \
         the CNSA 2.0 answer, is left out of FIPS answers and of an approved-only build, and \
         the default never answers with ML-DSA-87 alone (no-lattice-alone). To reach CNSA \
         2.0, sign with ML-DSA-87 and with ECDSA P-384 and require both to verify. For \
         ECDSA P-256, opt back with Policy::compat (ic recommend --compat)."
    };
}

/// Why no HPKE suite answers under a FIPS policy, and what to build instead.
macro_rules! to_public_key_fips {
    () => {
        "No HPKE suite is approved-mode: HPKE's key schedule is not SP 800-56C's key \
         derivation as written, and the hybrid KEMs' combiners are not approved schemes, so \
         HPKE with MLKEM1024-P384, the CNSA 2.0 answer, is left out of FIPS answers and of an \
         approved-only build, and nothing is substituted for it. Under a FIPS requirement, \
         build the encryption from approved parts and have an assessor accept it: ECDH on \
         P-384 between a fresh ephemeral key and the recipient's static key (ic recommend \
         agree-key --fips), paired with ML-KEM-1024 to reach CNSA 2.0, a key derived from \
         both secrets with an approved KDF (SP 800-56C), and AES-256-GCM. That is a \
         construction of your own, with no standard format to interoperate with."
    };
}

/// Why the CNSA 2.0 ranking cannot answer key agreement or signatures with a
/// hybrid, and how to reach CNSA 2.0 anyway, where that is particular to the
/// ranking; why no ranking answers encryption to a public key under FIPS;
/// `None` where there is no more to say.
///
/// The case it covers: key agreement or signatures under a FIPS policy, or in
/// an approved-only build. Neither hybrid is approved-mode, and the selector
/// does not fall back to the lattice half (`no-lattice-alone`), so it answers
/// ECDH or ECDSA on P-384, flagged not quantum-safe
/// ([`Recommendation::quantum_safe`]), with this text in the rationale. If
/// the policy rules P-384 out too, it declines with
/// [`NoRecommendation::NothingSatisfiesPolicy`], and this is the reason to
/// show beside it.
///
/// Encryption to a public key under a FIPS policy, from either ranking: no
/// HPKE suite is approved-mode, so the answer is always
/// [`NoRecommendation::NothingSatisfiesPolicy`], and this says what to build
/// from approved parts instead.
pub fn decline_reason(intent: Intent, policy: Policy) -> Option<&'static str> {
    let fips = policy.require_fips || cfg!(ic_approved_only);
    if !fips {
        return None;
    }
    match (intent, policy.prefer) {
        (Intent::EncryptToPublicKey, _) => Some(to_public_key_fips!()),
        (Intent::AgreeKey, Preference::Cnsa2) => Some(agree_pairing!()),
        (Intent::SignData, Preference::Cnsa2) => Some(sign_pairing!()),
        _ => None,
    }
}

/// The CNSA 2.0 ranking: [`crate::profile::CNSA_2_0`]'s choices, deployed
/// hybrid, then the post-quantum fallbacks, and nothing weaker.
///
/// Each intent has an ordered list of candidates. The first that the policy
/// leaves available is the answer and the next is the alternative. There is
/// no generic fallback, as [`build`] has: for key agreement it could answer
/// with a lattice scheme alone or a classical curve, so an empty list is a
/// refusal.
fn cnsa(intent: Intent, policy: Policy, base: Query) -> Result<Recommendation, NoRecommendation> {
    let available = |id: &str| {
        crate::query::get(id).filter(|e| base.matches(e) && e.status == ImplStatus::Available)
    };
    let fips = policy.require_fips;
    let not_approved = "Not approved for the FIPS approved mode of operation.";
    let r = |id: &'static str, reason: &'static str| Some(Rejected { id, reason });

    let (candidates, mut rejected): (&[&str], [Option<Rejected>; 3]) = match intent {
        Intent::EncryptMessage => (
            &["aes-256-gcm", "chacha20-poly1305"],
            [
                r(
                    "chacha20-poly1305",
                    if fips {
                        not_approved
                    } else {
                        "A 256-bit key, and the second option where a protocol defines it, as \
                         TLS 1.3 does. CNSA 2.0 names AES-256, so it is not the first. On a CPU \
                         without AES instructions it is far faster than the portable AES."
                    },
                ),
                r(
                    "aes-128-gcm",
                    "Approved, but CNSA 2.0 names AES with 256-bit keys only, and AES-128 \
                     keeps 64-bit strength against a quantum search.",
                ),
                r(
                    "aes-cbc",
                    "Unauthenticated; needs a separate MAC and invites padding oracles.",
                ),
            ],
        ),
        Intent::HashData => (
            &["sha2-384", "sha2-512"],
            [
                r(
                    "sha2-256",
                    "Approved and universally interoperable, but CNSA 2.0 names SHA-384 or \
                     SHA-512. Choose it where a protocol fixes it.",
                ),
                r(
                    "sha3-256",
                    "Equally sound, but CNSA 2.0 allows SHA-3 only for internal hardware \
                     functionality, such as boot-up integrity checks.",
                ),
                r(
                    "sha-1",
                    "Chosen-prefix collisions are practical; disallowed.",
                ),
            ],
        ),
        Intent::AuthenticateMessage => (
            &["hmac-sha2-384", "hmac-sha2-512"],
            [
                r(
                    "hmac-sha2-256",
                    "Approved and interoperable, but over SHA-256, which CNSA 2.0 does not \
                     name. Choose it where a protocol fixes it.",
                ),
                r(
                    "cmac-aes-256",
                    "Approved, but slow here and only preferable with AES hardware and no \
                     hash accelerator.",
                ),
                r("poly1305", "One-time keys only; use an AEAD instead."),
            ],
        ),
        Intent::DeriveKey => (
            &["hkdf-sha2-384", "hkdf-sha2-512"],
            [
                r(
                    "hkdf-sha2-256",
                    "Correct for the same inputs, but over SHA-256, which CNSA 2.0 does not \
                     name. Choose it where a protocol fixes it.",
                ),
                r(
                    "sp800-108-counter-hmac-sha2-256",
                    "Preferable when the input is already a uniform key-derivation key.",
                ),
                r(
                    "pbkdf2-hmac-sha2-512",
                    "For passwords only; needlessly slow for key material.",
                ),
            ],
        ),
        Intent::HashPassword => (
            &["pbkdf2-hmac-sha2-512", "pbkdf2-hmac-sha2-384"],
            [
                r(
                    "argon2id",
                    if fips {
                        "Memory-hard and stronger, but not approved for the FIPS approved mode \
                         of operation."
                    } else {
                        "Memory-hard, so stronger against a GPU, but not approved, and CNSA 2.0 \
                         names no password hash to put above the approved one. Choose it with \
                         Policy::compat (ic recommend --compat) where approval is not a \
                         requirement."
                    },
                ),
                r(
                    "pbkdf2-hmac-sha2-256",
                    "Approved and as slow per iteration, but over SHA-256, which CNSA 2.0 does \
                     not name.",
                ),
                r(
                    "sha2-256",
                    "A bare hash is far too fast to protect a password.",
                ),
            ],
        ),
        Intent::GenerateRandom => (
            &["hmac-drbg-sha2-512", "ctr-drbg-aes-256"],
            [
                r(
                    "hmac-drbg-sha2-256",
                    "The same mechanism at the same 256-bit strength, over SHA-256, which CNSA \
                     2.0 does not name. ic_drbg::Rng ran on it before CNSA 2.0 became the \
                     default.",
                ),
                r(
                    "ctr-drbg-aes-256",
                    "Requires exactly 48 bytes of already-uniform entropy.",
                ),
                None,
            ],
        ),
        // A hybrid, never ML-KEM-1024 alone. Outside FIPS, never a classical
        // curve alone either. Neither hybrid is approved-mode, so under a
        // FIPS policy the answer is ECDH on P-384, approved and CNSA 1.0's
        // curve, flagged not quantum-safe, with how to pair it; nothing
        // weaker than P-384. See `decline_reason`.
        Intent::AgreeKey if fips => (
            &["mlkem1024-p384", "ecdh-p384"],
            [
                r(
                    "ml-kem-1024",
                    "CNSA 2.0's key-establishment algorithm, but only as one half of a hybrid. \
                     Alone it bets everything on Module-LWE (no-lattice-alone). Pair it with \
                     ECDH on P-384 under an approved KDF.",
                ),
                r(
                    "mlkem1024-p384",
                    "The CNSA 2.0 answer, but not approved-mode: its combiner is SHA3-256 \
                     over an IRTF draft.",
                ),
                r(
                    "ecdh-p256",
                    "Approved, but weaker than CNSA 1.0's P-384, so the CNSA 2.0 ranking \
                     does not answer it; ask with --compat for it.",
                ),
            ],
        ),
        // The three-way hybrid is last, and never the alternative (see
        // below): it is offered only where a policy rules out both smaller
        // hybrids, such as with Module-LWE excluded.
        Intent::AgreeKey => (
            &["mlkem1024-p384", "x-wing", TRIPLE],
            [
                r(
                    "ml-kem-1024",
                    "CNSA 2.0's key-establishment algorithm, but only as one half of a hybrid. \
                     Alone it bets everything on Module-LWE (no-lattice-alone).",
                ),
                r(
                    "x-wing",
                    "The post-quantum fallback, not the default: ML-KEM-768 with X25519, the \
                     construction TLS's X25519MLKEM768 uses, at category 3 and outside CNSA \
                     2.0. Use it where the peer has nothing at category 5, and say so.",
                ),
                r(
                    "x25519",
                    "Classical key agreement alone, like ECDH on P-256 or P-384, is never the \
                     default: a quantum computer would break it, and traffic recorded now \
                     could be decrypted then.",
                ),
            ],
        ),
        // The composite, then the composites on EdDSA, which are the
        // post-quantum fallback, and SLH-DSA, which rests on no lattice, where
        // the policy leaves no composite. Never ML-DSA alone, never a
        // classical signature alone. Under a FIPS policy, where the composite
        // is not approved-mode, ECDSA P-384, flagged not quantum-safe, as for
        // key agreement. SLH-DSA is approved-mode, but it is not CNSA 2.0's,
        // so a FIPS policy does not reach it.
        Intent::SignData if fips => (
            &["mldsa87-ecdsa-p384-sha512", "ecdsa-p384-sha384"],
            [
                r(
                    "ml-dsa-87",
                    "CNSA 2.0's signature algorithm, but only beside a classical signature that \
                     must also verify. Alone it bets everything on Module-LWE and Module-SIS \
                     (no-lattice-alone). Sign with it and with ECDSA P-384, and require both.",
                ),
                r(
                    "mldsa87-ecdsa-p384-sha512",
                    "The CNSA 2.0 answer, but not approved-mode: the composite \
                     construction (RFC 10073) is not a NIST-approved scheme.",
                ),
                r(
                    "ecdsa-p256-sha256",
                    "Approved, but weaker than CNSA 1.0's P-384, so the CNSA 2.0 ranking \
                     does not answer it; ask with --compat for it.",
                ),
            ],
        ),
        Intent::SignData => (
            if fips {
                &["mldsa87-ecdsa-p384-sha512"]
            } else {
                &[
                    "mldsa87-ecdsa-p384-sha512",
                    "mldsa87-ed448-shake256",
                    "slh-dsa",
                ]
            },
            [
                r(
                    "ml-dsa-87",
                    "CNSA 2.0's signature algorithm, but only beside a classical signature that \
                     must also verify. Alone it bets everything on Module-LWE and Module-SIS \
                     (no-lattice-alone).",
                ),
                r(
                    "mldsa87-ed448-shake256",
                    "The post-quantum fallback, not the default: ML-DSA-87 with Ed448, and \
                     likewise ML-DSA-65 with Ed25519 at category 3. Their classical halves are \
                     EdDSA, which CNSA 2.0 does not include. Use them where a peer verifies \
                     nothing else, and say so.",
                ),
                r(
                    "ecdsa-p384-sha384",
                    "CNSA 1.0's signature, and the composite's classical half. Alone, like \
                     ECDSA P-256 or Ed25519, it is classical: only to authenticate TLS and SSH \
                     until the composite has a codepoint there.",
                ),
            ],
        ),
        // Ranked for both preferences in one place; `rank` sends it there
        // first.
        Intent::EncryptToPublicKey => return to_public_key(policy, base),
        // A messaging protocol, which the profile, a list of algorithms, does
        // not name. ic-ratchet's CNSA 2.0 suite is built from the profile's
        // P-384, ML-KEM-1024, SHA-512 and AES-256-GCM, with MLKEM1024-P384
        // (and its SHA3-256 combiner) for sealed sender; the X25519 suite,
        // also a post-quantum hybrid, is the fallback. Neither is
        // approved-mode, so a FIPS policy has no answer.
        Intent::E2eeMessaging => (
            &["ic-ratchet-cnsa2", "ic-ratchet-pqxdh-triple"],
            [
                r(
                    "ic-ratchet-pqxdh-triple",
                    "The X25519 suite: a post-quantum hybrid too, but X25519, Ed25519, SHA-256 \
                     and ChaCha20-Poly1305 are outside CNSA 2.0. The fallback for peers without \
                     a P-384 identity, reported as such.",
                ),
                r(
                    "hpke-x25519-sha256",
                    "Encrypts each message to a public key on its own: no forward secrecy \
                     within a conversation and no recovery after a key is stolen.",
                ),
                r(
                    "x-wing",
                    "A KEM, not a messaging protocol; ic-ratchet's X25519 suite uses it for \
                     sealed sender.",
                ),
            ],
        ),
    };

    let mut found = candidates.iter().filter_map(|id| available(id));
    let primary = found
        .next()
        .ok_or(NoRecommendation::NothingSatisfiesPolicy)?;
    let alternative = match intent {
        // The fallback for signatures is SLH-DSA, approved and on no lattice,
        // rather than a composite on EdDSA, which the default never generates.
        Intent::SignData if primary.id == "mldsa87-ecdsa-p384-sha512" => available("slh-dsa"),
        // The three-way hybrid answers only when nothing smaller does: it is
        // never offered beside one of them.
        _ => found.find(|e| e.id != TRIPLE),
    };
    // A candidate is never also listed as passed over.
    for slot in rejected.iter_mut() {
        if slot.is_some_and(|x| x.id == primary.id) {
            *slot = None;
        }
    }
    Ok(Recommendation {
        intent,
        primary,
        strength: primary.strength,
        rationale: cnsa_rationale(primary.id),
        alternative,
        rejected,
        must_observe: primary.constraints,
    })
}

/// Why the CNSA 2.0 ranking chose `id`.
fn cnsa_rationale(id: &str) -> &'static str {
    match id {
        // One text whatever the CPU, so that the answer does not change from
        // machine to machine; the documented sample depends on that.
        "aes-256-gcm" => {
            "AES-256-GCM is CNSA 2.0's authenticated encryption, AES with 256-bit keys, and \
             keeps 128-bit strength against a quantum adversary. On a CPU without AES \
             instructions the portable constant-time AES is far slower, and ChaCha20-Poly1305 \
             is the second option where a protocol defines it."
        }
        "chacha20-poly1305" => {
            "ChaCha20-Poly1305, with a 256-bit key, is the second option where a protocol \
             defines it; AES-256-GCM, CNSA 2.0's, is ruled out by this policy."
        }
        "sha2-384" => {
            "SHA-384 is CNSA 2.0's preferred hash: approved, faster than SHA-256 on 64-bit \
             targets, and immune to length extension."
        }
        "sha2-512" => "SHA-512 is CNSA 2.0's alternative to SHA-384, and meets this policy.",
        "hmac-sha2-384" => "HMAC-SHA-384 is HMAC over CNSA 2.0's preferred hash, and approved.",
        "hmac-sha2-512" => "HMAC-SHA-512 is HMAC over CNSA 2.0's alternative hash, and approved.",
        "hkdf-sha2-384" => {
            "HKDF-SHA-384 extracts then expands, so it is correct for non-uniform input such as \
             a Diffie-Hellman or KEM shared secret, and it is the KDF CNSA 2.0's TLS profile \
             requires."
        }
        "hkdf-sha2-512" => {
            "HKDF-SHA-512 extracts then expands over CNSA 2.0's alternative hash, and meets \
             this policy."
        }
        "pbkdf2-hmac-sha2-512" => {
            "CNSA 2.0 names no password hash, so this is the strongest approved option the \
             registry has: PBKDF2, the only approved password-based KDF, over HMAC-SHA-512, \
             CNSA 2.0's wider hash, which also narrows a GPU's advantage over SHA-256. Use at \
             least 600000 iterations and a fresh 128-bit salt; it is not memory-hard, so the \
             iteration count is the only lever you have."
        }
        "pbkdf2-hmac-sha2-384" => {
            "CNSA 2.0 names no password hash; PBKDF2 over HMAC-SHA-384 is approved and over \
             CNSA 2.0's hash. Use at least 600000 iterations and a fresh 128-bit salt."
        }
        "hmac-drbg-sha2-512" => {
            "CNSA 2.0 names no random bit generator, so this is the strongest approved option \
             the registry has: HMAC_DRBG over SHA-512, CNSA 2.0's hash, at 256-bit security \
             strength, which conditions its own entropy input. Reach for it through \
             ic_drbg::Rng, which runs it, seeds it from the OS and reseeds on schedule."
        }
        "ctr-drbg-aes-256" => {
            "CTR_DRBG over AES-256, CNSA 2.0's cipher, approved. It needs exactly 48 bytes of \
             already-uniform entropy; ic_drbg::Rng is the easier way to draw random bytes."
        }
        "mlkem1024-p384" => {
            "CNSA 2.0 names ML-KEM-1024, and this library deploys no lattice scheme alone, so \
             the answer is ML-KEM-1024 with ECDH on P-384, CNSA 1.0's curve: the shared \
             secret holds while either does, at security category 5. In TLS use \
             SecP384r1MLKEM1024 (RFC 10024), whose secret enters HKDF-SHA-384; this \
             construction's combiner is SHA3-256, which CNSA 2.0 allows only inside \
             hardware. It is an IRTF draft, not yet an RFC: pin revision 04 with your peers."
        }
        TRIPLE => TRIPLE_RATIONALE,
        "x-wing" => {
            "The post-quantum fallback: X-Wing combines ML-KEM-768 with X25519, so the shared \
             secret holds while either does. MLKEM1024-P384, the CNSA 2.0 choice, is ruled out \
             by this policy. Category 3, and outside CNSA 2.0. It is an Internet-Draft; pin \
             revision 11 with your peers."
        }
        "mldsa87-ecdsa-p384-sha512" => {
            "CNSA 2.0 names ML-DSA-87, and this library deploys no lattice scheme alone, so the \
             answer is the composite of ML-DSA-87 and ECDSA P-384, CNSA 1.0's signature: it \
             verifies only if both do, so it stands while either does, at category 5. Where a \
             format has no codepoint for it, sign with both separately and require both. It is \
             RFC 10073, unchanged on the wire from draft 19."
        }
        "mldsa87-ed448-shake256" => {
            "The post-quantum fallback: ML-DSA-87 with Ed448, both required. The CNSA 2.0 \
             composite, with ECDSA P-384, is ruled out by this policy, and Ed448 is outside \
             CNSA 2.0."
        }
        // Reached only under a FIPS policy, where neither hybrid is
        // approved-mode.
        "ecdh-p384" => concat!(
            "Not quantum-safe. ECDH on P-384, approved and CNSA 1.0's curve (Table II), is the \
             strongest approved key agreement the registry has, and nothing weaker is offered. \
             Shor's algorithm breaks it, so traffic recorded now could be decrypted by a future \
             quantum computer. ",
            agree_pairing!()
        ),
        "ecdsa-p384-sha384" => concat!(
            "Not quantum-safe. ECDSA on P-384 with SHA-384, approved and CNSA 1.0's signature \
             (Table II), is the strongest approved signature the registry has, and nothing \
             weaker is offered. Shor's algorithm breaks it, so a future quantum computer could \
             forge signatures that must still verify then. ",
            sign_pairing!()
        ),
        "slh-dsa" => {
            "No composite satisfies this policy. SLH-DSA rests on hash functions alone, so no \
             lattice or curve result touches it, and it is approved under FIPS 205; it is not \
             CNSA 2.0's. Signatures are 8 to 50 KB and signing is slow."
        }
        "ic-ratchet-cnsa2" => {
            "PQXDH with ML-KEM-1024 and ECDH P-384, then the Triple Ratchet on P-384, SHA-512 \
             and AES-256-GCM: every message keyed from both a curve and ML-KEM, keys erased as \
             they are used, recovery after a device compromise. It follows the CNSA 2.0 \
             recommendations and is ic-ratchet's default suite; its sealed sender uses \
             MLKEM1024-P384, whose SHA3-256 combiner CNSA 2.0 allows only inside hardware. Not \
             FIPS-approved, not wire-compatible with Signal, and its P-384 substitution in \
             PQXDH awaits external review."
        }
        "ic-ratchet-pqxdh-triple" => {
            "The post-quantum fallback: PQXDH with ML-KEM-1024 and the Triple Ratchet over \
             X25519, outside CNSA 2.0. The CNSA 2.0 suite is ruled out by this policy. Not \
             FIPS-approved, and not wire-compatible with Signal."
        }
        _ => "The next choice in the CNSA 2.0 ranking that satisfies this policy.",
    }
}

/// The family [`Intent::EncryptToPublicKey`] answers from.
const HPKE: &str = "HPKE";

/// HPKE with MLKEM1024-P384: the CNSA 2.0 answer to encrypting to a public
/// key, as `ic_hpke::pq::Suite::CNSA`.
const HPKE_CNSA: &str = "hpke-mlkem1024-p384";

/// Encryption to a public key, under either ranking.
///
/// The CNSA 2.0 ranking answers HPKE with MLKEM1024-P384, then HPKE with
/// X-Wing, the post-quantum fallback, and nothing classical: as for key
/// agreement. The compat ranking answers as key agreement did before CNSA 2.0,
/// DHKEM on X25519 then P-256, and the hybrids above a quantum floor. Neither
/// answers HPKE with ML-KEM-1024 alone (`no-lattice-alone`): where nothing
/// else is left, the answer is [`NoRecommendation::NothingSatisfiesPolicy`],
/// not a fallback to it. No HPKE suite is approved-mode, so a FIPS policy
/// never gets this far; [`decline_reason`] says what to build instead.
fn to_public_key(policy: Policy, base: Query) -> Result<Recommendation, NoRecommendation> {
    const HYBRIDS: [&str; 2] = [HPKE_CNSA, "hpke-x-wing"];
    const CLASSICAL: [&str; 2] = ["hpke-x25519-sha256", "hpke-p256-sha256"];
    let available = |id: &str| {
        crate::query::get(id).filter(|e| base.matches(e) && e.status == ImplStatus::Available)
    };
    let tiers: &[&[&str]] = match policy.prefer {
        Preference::Compat => &[&CLASSICAL, &HYBRIDS],
        _ => &[&HYBRIDS],
    };
    let (primary, alternative) = tiers
        .iter()
        .find_map(|ids| {
            let mut found = ids.iter().filter_map(|id| available(id));
            found.next().map(|p| (p, found.next()))
        })
        .ok_or(NoRecommendation::NothingSatisfiesPolicy)?;
    let r = |id: &'static str, reason: &'static str| Some(Rejected { id, reason });
    let rejected = [
        if CLASSICAL.contains(&primary.id) {
            r(
                HPKE_CNSA,
                "Post-quantum, and the default's answer: HPKE with ML-KEM-1024 and ECDH on \
                 P-384, at category 5, as ic_hpke::pq::Suite::CNSA. Drop --compat \
                 (Policy::compat), or pass --post-quantum, to choose it.",
            )
        } else {
            r(
                "hpke-x25519-sha256",
                "RFC 9180's DHKEM suites, on X25519, P-256 or P-384, are classical alone: a \
                 quantum computer would break the key agreement, and a message sealed now \
                 could be opened then. Use one only for a recipient that offers nothing else, \
                 and say so; --compat ranks them first.",
            )
        },
        r(
            "hpke-ml-kem-1024",
            "HPKE with ML-KEM-1024 alone (KEM 0x0042) bets everything on Module-LWE \
             (no-lattice-alone). Only for a recipient that offers nothing else; never the \
             answer here.",
        ),
        r(
            "mlkem1024-p384",
            "The KEM without HPKE. Keying an AEAD from its shared secret by hand, through \
             HKDF, is a construction of your own: no standard, no test vectors, no peer that \
             interoperates, and the context binding and nonces are yours to get right. HPKE's \
             key schedule is the standard way to do it.",
        ),
    ];
    Ok(Recommendation {
        intent: Intent::EncryptToPublicKey,
        primary,
        strength: primary.strength,
        rationale: to_public_key_rationale(primary.id),
        alternative,
        rejected,
        must_observe: primary.constraints,
    })
}

/// Why [`to_public_key`] chose `id`.
fn to_public_key_rationale(id: &str) -> &'static str {
    match id {
        HPKE_CNSA => {
            "HPKE's base mode (draft-ietf-hpke-pq-05) with the MLKEM1024-P384 KEM: ML-KEM-1024 \
             with ECDH on P-384, so the key holds while either does, at security category 5. \
             Seal with ic_hpke::pq::Suite::CNSA, which adds HKDF-SHA384 and AES-256-GCM, so \
             that KEM, KDF and AEAD are all in this library's CNSA 2.0 profile; never key an \
             AEAD from the KEM by hand. The KEM's combiner is SHA3-256, which CNSA 2.0 allows \
             only inside hardware: where a TLS connection would serve, use SecP384r1MLKEM1024 \
             there, and ask an assessor before a national security system relies on this. \
             Base mode does not authenticate the sender. It is an Internet-Draft, not yet an \
             RFC: pin revision 05 with your peers. HPKE with X-Wing is the category 3 \
             fallback, outside CNSA 2.0, for a recipient without this KEM."
        }
        "hpke-x-wing" => {
            "The post-quantum fallback: HPKE's base mode (draft-ietf-hpke-pq-05) with X-Wing, \
             ML-KEM-768 with X25519, so the key holds while either does. HPKE with \
             MLKEM1024-P384, the CNSA 2.0 choice, is ruled out by this policy. Category 3, and \
             outside CNSA 2.0. Base mode does not authenticate the sender. It is an \
             Internet-Draft, not yet an RFC: pin revision 05 with your peers."
        }
        "hpke-x25519-sha256" => {
            "Not quantum-safe. The rankings before CNSA 2.0: HPKE (RFC 9180) with \
             DHKEM(X25519, HKDF-SHA256), an RFC, widely interoperable and hard to misuse. A \
             quantum computer would break its key agreement, and a message sealed now could be \
             opened then; drop --compat for HPKE with MLKEM1024-P384. Base mode does not \
             authenticate the sender."
        }
        "hpke-p256-sha256" => {
            "Not quantum-safe. The rankings before CNSA 2.0, with X25519 ruled out by this \
             policy: HPKE (RFC 9180) with DHKEM(P-256, HKDF-SHA256). A quantum computer would \
             break its key agreement, and a message sealed now could be opened then; drop \
             --compat for HPKE with MLKEM1024-P384. Base mode does not authenticate the \
             sender."
        }
        _ => "The next choice in the ranking that satisfies this policy.",
    }
}

/// The excluded assumption `id` falls to, if it does not
/// [`stand`](crate::assumptions::stands) without them: the first of them it
/// rests on. `None` for an entry that stands, which includes a hybrid that
/// rests on an excluded assumption but keeps enough components without it.
fn falls_to(id: &str, excluded: Assumptions) -> Option<Assumption> {
    if stands(id, excluded) != Some(false) {
        return None;
    }
    rests_on(id).and_then(|r| r.first_in(excluded))
}

/// Record that `e` was passed over because of an excluded assumption, if it
/// falls to one and is not already listed. A full list gives up its last slot.
fn note_excluded(rec: &mut Recommendation, e: &'static Entry, excluded: Assumptions) {
    let Some(a) = falls_to(e.id, excluded) else {
        return;
    };
    let reason = excluded_reason(a);
    if let Some(slot) = rec.rejected.iter_mut().flatten().find(|r| r.id == e.id) {
        slot.reason = reason;
        return;
    }
    let item = Some(Rejected { id: e.id, reason });
    match rec.rejected.iter_mut().find(|s| s.is_none()) {
        Some(s) => *s = item,
        None => rec.rejected[2] = item,
    }
}

macro_rules! excluded_reasons {
    ($($v:ident => $id:literal),* $(,)?) => {
        /// The reason given for passing over an algorithm that rests on `a`.
        fn excluded_reason(a: Assumption) -> &'static str {
            #[allow(unreachable_patterns)] // the catch-all is for a variant added later
            match a {
                $(Assumption::$v => concat!(
                    "Rests on the ", $id, " assumption, which this policy excludes."
                ),)*
                _ => "Rests on an assumption this policy excludes.",
            }
        }
    };
}

excluded_reasons! {
    Rsa => "rsa",
    EcDiscreteLog => "ec-discrete-log",
    ModuleLwe => "module-lwe",
    ModuleSis => "module-sis",
    Aes => "aes",
    ChaCha => "chacha",
    Salsa20 => "salsa20",
    Sha2 => "sha-2",
    Keccak => "keccak",
    Blake2 => "blake2",
    Sha1 => "sha-1",
    Md5 => "md5",
    Blowfish => "blowfish",
    Des => "des",
    Rc4 => "rc4",
    Rc2 => "rc2",
    Idea => "idea",
    Cast5 => "cast5",
    Seed => "seed",
    Ntru => "ntru",
    Lwe => "lwe",
    QcSyndromeDecoding => "qc-syndrome-decoding",
    GoppaDecoding => "goppa-decoding",
    OneWayFunctions => "one-way-functions",
}

/// Rank the available candidates for an intent.
fn build(intent: Intent, policy: Policy, base: Query) -> Recommendation {
    let pick = |id: &str| crate::query::get(id).filter(|e| base.matches(e));
    let available = |id: &str| pick(id).filter(|e| e.status == ImplStatus::Available);

    let (primary, rationale, alternative, rejected) = match intent {
        Intent::EncryptMessage => {
            // Without AES hardware the portable AES backend is far slower than
            // ChaCha20, so the ranking flips on `aes_hardware` — but a FIPS
            // policy removes ChaCha20 from consideration entirely.
            let chacha = available("chacha20-poly1305");
            let aes = available("aes-256-gcm");
            match (policy.require_fips, policy.aes_hardware, chacha, aes) {
                (false, false, Some(c), a) => (
                    c,
                    "ChaCha20-Poly1305 is authenticated, needs no hardware support, and on a CPU \
                     without AES instructions is far faster than the portable constant-time AES.",
                    a,
                    [
                        Some(Rejected {
                            id: "aes-256-gcm",
                            reason: "Approved and equally secure, but this CPU has no AES \
                                     instructions, so the portable backend is far slower.",
                        }),
                        Some(Rejected {
                            id: "aes-cbc",
                            reason: "Unauthenticated; needs a separate MAC and invites padding \
                                     oracles.",
                        }),
                        None,
                    ],
                ),
                (_, _, c, Some(a)) => (
                    a,
                    "AES-256-GCM is the approved authenticated cipher and retains 128-bit strength \
                     against a quantum adversary.",
                    c,
                    [
                        Some(Rejected {
                            id: "chacha20-poly1305",
                            reason: if policy.require_fips {
                                "Not approved for the FIPS approved mode of operation."
                            } else {
                                "Faster in software, but AES hardware makes AES-GCM the better \
                                 choice."
                            },
                        }),
                        Some(Rejected {
                            id: "aes-ctr",
                            reason: "Unauthenticated; it is the confidentiality half of GCM.",
                        }),
                        None,
                    ],
                ),
                (_, _, Some(c), None) => (c, "The only available authenticated cipher.", None, [None, None, None]),
                _ => fallback(base),
            }
        }
        Intent::HashData => {
            let sha256 = available("sha2-256");
            let sha512 = available("sha2-512");
            let sha3 = available("sha3-256");
            match (sha256, sha512) {
                (Some(a), b) => (
                    a,
                    "SHA-256 is approved, universally interoperable, and fast on every target.",
                    b,
                    [
                        Some(Rejected {
                            id: "sha3-256",
                            reason: "Equally sound; choose it only when algorithm diversity from \
                                     SHA-2 is a requirement.",
                        }),
                        Some(Rejected {
                            id: "sha-1",
                            reason: "Chosen-prefix collisions are practical; disallowed.",
                        }),
                        None,
                    ],
                ),
                (None, Some(b)) => (
                    b,
                    "SHA-512 meets the requested strength.",
                    sha3,
                    [None, None, None],
                ),
                _ => fallback(base),
            }
        }
        Intent::AuthenticateMessage => match available("hmac-sha2-256") {
            Some(a) => (
                a,
                "HMAC-SHA-256 is approved, fast, and the interoperable default.",
                available("hmac-sha2-512"),
                [
                    Some(Rejected {
                        id: "cmac-aes-256",
                        reason:
                            "Approved, but slow here and only preferable with AES hardware and \
                                 no hash accelerator.",
                    }),
                    Some(Rejected {
                        id: "poly1305",
                        reason: "One-time keys only; use the ChaCha20-Poly1305 AEAD instead.",
                    }),
                    None,
                ],
            ),
            None => fallback(base),
        },
        Intent::DeriveKey => match available("hkdf-sha2-256") {
            Some(a) => (
                a,
                "HKDF extracts then expands, so it is correct for non-uniform input such as a \
                 Diffie-Hellman shared secret.",
                available("sp800-108-counter-hmac-sha2-256"),
                [
                    Some(Rejected {
                        id: "sp800-108-counter-hmac-sha2-256",
                        reason:
                            "Preferable when the input is already a uniform key-derivation key.",
                    }),
                    Some(Rejected {
                        id: "pbkdf2-hmac-sha2-256",
                        reason: "For passwords only; needlessly slow for key material.",
                    }),
                    None,
                ],
            ),
            None => fallback(base),
        },
        Intent::HashPassword => {
            let argon2 = available("argon2id");
            let pbkdf2 = available("pbkdf2-hmac-sha2-256");
            match (argon2, pbkdf2) {
                // Outside FIPS, memory-hardness is the whole point: PBKDF2 is
                // attacked far faster on a GPU than it is defended on a CPU.
                (Some(a), p) => (
                    a,
                    "Argon2id is memory-hard, so an attacker must spend RAM as well as time. Its \
                     first half-pass indexes data-independently and the rest data-dependently, \
                     which is why RFC 9106 recommends it over the other two variants.",
                    p,
                    [
                        Some(Rejected {
                            id: "pbkdf2-hmac-sha2-256",
                            reason: "Approved, but not memory-hard: choose it only when FIPS \
                                     approval is a requirement.",
                        }),
                        Some(Rejected {
                            id: "sha2-256",
                            reason: "A bare hash is far too fast to protect a password.",
                        }),
                        None,
                    ],
                ),
                (None, Some(p)) => (
                    p,
                    "PBKDF2 is the only approved password-based KDF. Use at least 600000 \
                     iterations and a fresh 128-bit salt; it is not memory-hard, so the iteration \
                     count is the only lever you have.",
                    None,
                    [
                        Some(Rejected {
                            id: "argon2id",
                            reason: "Memory-hard and stronger, but not approved for the FIPS \
                                     approved mode of operation.",
                        }),
                        Some(Rejected {
                            id: "sha2-256",
                            reason: "A bare hash is far too fast to protect a password.",
                        }),
                        None,
                    ],
                ),
                _ => fallback(base),
            }
        }
        Intent::AgreeKey => {
            let x25519 = available("x25519");
            let p256 = available("ecdh-p256");
            match (x25519, p256) {
                // Outside a FIPS policy, X25519 is the safer default: no point
                // validation to get wrong, and no invalid-curve attack surface.
                (Some(x), p) => (
                    x,
                    "X25519 is fast and hard to misuse. Run the shared secret through HKDF \
                     together with both public keys before using it.",
                    p,
                    [
                        Some(Rejected {
                            id: "ecdh-p256",
                            reason: "Approved and implemented here, but it needs peer-key \
                                     validation that X25519 does not.",
                        }),
                        Some(Rejected {
                            id: "ml-kem-768",
                            reason: "Post-quantum and implemented, but larger and slower. \
                                     Pass --post-quantum to choose it, and prefer a hybrid \
                                     with the classical scheme over either alone.",
                        }),
                        None,
                    ],
                ),
                (None, Some(p)) => (
                    p,
                    "ECDH P-256 is the approved key agreement scheme. Peer public keys are \
                     validated against the curve equation, and the shared secret must go through \
                     a KDF before use.",
                    None,
                    [
                        Some(Rejected {
                            id: "x25519",
                            reason: "Not approved for the FIPS approved mode of operation.",
                        }),
                        Some(Rejected {
                            id: "ml-kem-768",
                            reason: "Post-quantum and implemented, but larger and slower. \
                                     Pass --post-quantum to choose it, and prefer a hybrid \
                                     with the classical scheme over either alone.",
                        }),
                        None,
                    ],
                ),
                // A post-quantum policy leaves neither classical scheme. The
                // answer is a hybrid, never ML-KEM alone: lattice
                // cryptanalysis is young, and X-Wing keeps X25519's strength
                // if it falls. Under FIPS, where X25519 is not approved,
                // ML-KEM-1024 is named with the rule to pair it with P-384:
                // the highest level, as CIRG's statement of 2026-11-30
                // recommends after a quantum Module-LWE algorithm (see
                // `Assumption::ModuleLwe`'s findings).
                //
                // Where the hybrid at category 5 is in the build, it comes
                // first: MLKEM1024-P384, with X-Wing, smaller and more widely
                // deployed, as the alternative.
                (None, None) => match (
                    available("mlkem1024-p384"),
                    available("x-wing"),
                    available("ml-kem-1024"),
                ) {
                    (Some(h), _, _) => (
                        h,
                        "MLKEM1024-P384 combines ML-KEM-1024 with ECDH on P-384 under SHA3-256, \
                         so the shared secret holds while either does, at security category 5. \
                         After a 2026 quantum algorithm for Module-LWE at large ring degrees, \
                         which does not reach FIPS 203's, CIRG recommends the highest level each \
                         application can support, and encourages hybrids that combine schemes \
                         based on different mathematical foundations. It is an IRTF draft, not \
                         yet an RFC: pin revision 04 with your peers.",
                        available("x-wing"),
                        [
                            Some(Rejected {
                                id: "ml-kem-1024",
                                reason: "Only as one half of a hybrid. Alone it bets everything \
                                          on Module-LWE.",
                            }),
                            Some(Rejected {
                                id: "x-wing",
                                reason: "Category 3, with a lattice half of ML-KEM-768. Smaller \
                                          and the more widely deployed: choose it where size \
                                          dominates, and say so.",
                            }),
                            None,
                        ],
                    ),
                    (None, Some(x), _) => (
                        x,
                        "X-Wing combines ML-KEM-768 with X25519 under SHA3-256, so the shared \
                         secret holds while either does. Prefer it to ML-KEM alone: lattice \
                         cryptanalysis is young, and a hybrid keeps today's security if it \
                         breaks. It is an Internet-Draft; pin revision 11 with your peers. Its \
                         lattice half is category 3; where the application can carry category \
                         5, run ML-KEM-1024 with ECDH on P-384 beside it and derive the key \
                         from both.",
                        available("ml-kem-1024"),
                        [
                            Some(Rejected {
                                id: "ml-kem-768",
                                reason:
                                    "Only as one half of a hybrid. Alone it bets everything on \
                                         Module-LWE; combine it with ECDH on P-256 or P-384 \
                                         where a FIPS policy rules out X25519.",
                            }),
                            Some(Rejected {
                                id: "ml-kem-1024",
                                reason: "Category 5, the most margin if quantum attacks on \
                                         Module-LWE improve, and like any ML-KEM set only as one \
                                         half of a hybrid: with ECDH on P-384, at about a third \
                                         more size and time than X-Wing.",
                            }),
                            None,
                        ],
                    ),
                    (None, None, Some(m)) => (
                        m,
                        "ML-KEM-1024 is FIPS 203's highest parameter set, security category 5. \
                         After a 2026 quantum algorithm for Module-LWE at large ring degrees, \
                         which does not reach FIPS 203's, CIRG recommends the highest level each \
                         application can support. Never deploy it alone: run ECDH on P-384 \
                         beside it and derive the session key from both secrets (SP 800-56C), \
                         so a lattice break leaves the curve's security standing.",
                        available("ml-kem-768"),
                        [
                            Some(Rejected {
                                id: "ml-kem-512",
                                reason: "Implemented and ACVP-checked, with the smallest keys and \
                                         ciphertexts, but at category 1 it has the thinnest \
                                         margin against lattice cryptanalysis, which is young. \
                                         Choose it deliberately where size dominates.",
                            }),
                            Some(Rejected {
                                id: "ml-kem-768",
                                reason: "Category 3, the set most protocols standardise on, at \
                                         about three quarters of ML-KEM-1024's size and time. \
                                         Choose it where the application cannot carry \
                                         category 5, and say so.",
                            }),
                            None,
                        ],
                    ),
                    // With Module-LWE ruled out, the three-way hybrid,
                    // which keeps FrodoKEM on plain LWE beside P-384.
                    (None, None, None) => match available(TRIPLE) {
                        Some(t) => (
                            t,
                            TRIPLE_RATIONALE,
                            None,
                            [
                                Some(Rejected {
                                    id: "mlkem1024-p384",
                                    reason: "Ruled out by this policy, which excludes what one \
                                             of its two parts rests on: it would run on the \
                                             other alone.",
                                }),
                                Some(Rejected {
                                    id: "x-wing",
                                    reason: "Ruled out by this policy for the same reason: \
                                             ML-KEM-768 and X25519 are its only two parts.",
                                }),
                                None,
                            ],
                        ),
                        None => fallback(base),
                    },
                },
            }
        }
        Intent::SignData => {
            let ed = available("ed25519");
            let ecdsa = available("ecdsa-p256-sha256");
            match (ed, ecdsa) {
                (Some(e), other) => (
                    e,
                    "Ed25519 signs deterministically, so there is no nonce to leak or repeat, and \
                     it has no point-validation step to get wrong.",
                    other,
                    [
                        Some(Rejected {
                            id: "ecdsa-p256-sha256",
                            reason: "Approved and implemented here; choose it when you need FIPS \
                                     approval or interoperability with X.509 and TLS.",
                        }),
                        Some(Rejected {
                            id: "ml-dsa-65",
                            reason: "Post-quantum and implemented, but larger and slower. \
                                     Pass --post-quantum to choose it, and prefer a hybrid \
                                     with the classical scheme over either alone.",
                        }),
                        Some(Rejected {
                            id: "rsa-pss-sha256",
                            reason: "Approved and implemented here, but a 2048-bit modulus buys \
                                     112-bit strength for signatures an order of magnitude \
                                     larger and slower. Choose it only to meet an existing \
                                     interface.",
                        }),
                    ],
                ),
                (None, Some(p)) => (
                    p,
                    "ECDSA P-256 is the approved signature scheme. This implementation derives \
                     its nonce per RFC 6979, so the usual ECDSA nonce-reuse failure cannot occur.",
                    None,
                    [
                        Some(Rejected {
                            id: "ed25519",
                            reason: "Not approved for the FIPS approved mode of operation.",
                        }),
                        Some(Rejected {
                            id: "ml-dsa-65",
                            reason: "Post-quantum and implemented, but larger and slower. \
                                     Pass --post-quantum to choose it, and prefer a hybrid \
                                     with the classical scheme over either alone.",
                        }),
                        Some(Rejected {
                            id: "rsa-pss-sha256",
                            reason: "Also approved, but slower and far larger at the same \
                                     strength. Choose it only to meet an existing \
                                     interface.",
                        }),
                    ],
                ),
                // A post-quantum policy leaves neither classical scheme. The
                // answer is a composite, never ML-DSA alone, with SLH-DSA as
                // the alternative that rests on no lattice at all. Under
                // FIPS, where Ed25519 is not approved, ML-DSA is named with
                // the rule to sign with ECDSA beside it. Both at category 5,
                // as CIRG's statement of 2026-11-30 recommends.
                (None, None) => match (available("mldsa87-ed448-shake256"), available("ml-dsa-87"))
                {
                    (Some(c), _) => (
                        c,
                        "The ML-DSA-87 + Ed448 composite signs with both and verifies only if \
                         both check, so it stands while either does. Prefer it to ML-DSA alone: \
                         lattice cryptanalysis is young. Category 5, the highest, as CIRG \
                         recommends after a 2026 quantum algorithm for module lattices at large \
                         ring degrees. It is RFC 10073, unchanged on the wire from draft 19.",
                        available("slh-dsa"),
                        [
                            Some(Rejected {
                                id: "mldsa65-ed25519-sha512",
                                reason: "Category 3, with signatures about a quarter smaller. \
                                         Choose it where the application cannot carry \
                                         category 5, and say so.",
                            }),
                            Some(Rejected {
                                id: "slh-dsa",
                                reason: "Rests on hash functions alone, so no lattice result \
                                         touches it, and approved under FIPS 205; signatures are \
                                         8 to 50 KB and signing is slow. Choose it where that \
                                         independence matters more than size.",
                            }),
                            Some(Rejected {
                                id: "ml-dsa-87",
                                reason: "Only beside a classical signature that must also verify. \
                                         Alone it bets everything on Module-LWE and Module-SIS.",
                            }),
                        ],
                    ),
                    (None, Some(m)) => (
                        m,
                        "ML-DSA-87 is FIPS 204's highest parameter set, security category 5, as \
                         CIRG recommends after a 2026 quantum algorithm for module lattices at \
                         large ring degrees, which does not reach FIPS 204's. Never deploy it \
                         alone: sign with ECDSA on P-384 beside it and require both signatures \
                         to check, so a lattice break leaves the curve's security standing. \
                         SLH-DSA, also approved, rests on no lattice at all.",
                        available("slh-dsa"),
                        [
                            Some(Rejected {
                                id: "ml-dsa-44",
                                reason: "Implemented and ACVP-checked, with the smallest keys and \
                                         signatures, but at category 2 it has the thinnest \
                                         margin against lattice cryptanalysis, which is young. \
                                         Choose it deliberately where size dominates.",
                            }),
                            Some(Rejected {
                                id: "ml-dsa-65",
                                reason: "Category 3, with signatures about a quarter smaller. \
                                         Choose it where the application cannot carry \
                                         category 5, and say so.",
                            }),
                            None,
                        ],
                    ),
                    (None, None) => fallback(base),
                },
            }
        }
        Intent::GenerateRandom => match available("hmac-drbg-sha2-256") {
            Some(a) => (
                a,
                "HMAC_DRBG conditions its own entropy input. Reach for it through ic_drbg::Rng, \
                 which seeds from the OS and reseeds on schedule.",
                available("ctr-drbg-aes-256"),
                [
                    Some(Rejected {
                        id: "ctr-drbg-aes-256",
                        reason: "Requires exactly 48 bytes of already-uniform entropy.",
                    }),
                    None,
                    None,
                ],
            ),
            None => fallback(base),
        },
        // CNSA 2.0 first, the X25519 suite as the post-quantum fallback: both
        // are hybrids, and neither is offered without the other's name.
        Intent::E2eeMessaging => match (
            available("ic-ratchet-cnsa2"),
            available("ic-ratchet-pqxdh-triple"),
        ) {
            (Some(c), x) => (
                c,
                "PQXDH with ML-KEM-1024 and ECDH P-384, then the Triple Ratchet on P-384, \
                 SHA-512 and AES-256-GCM: every message keyed from both a curve and ML-KEM, \
                 keys erased as they are used, recovery after a device compromise. It follows \
                 the CNSA 2.0 recommendations and is ic-ratchet's default suite. Not \
                 FIPS-approved, not wire-compatible with Signal, and its P-384 substitution \
                 in PQXDH awaits external review.",
                x,
                [
                    Some(Rejected {
                        id: "ic-ratchet-pqxdh-triple",
                        reason: "The X25519 suite: post-quantum hybrid too, but X25519, \
                                 Ed25519, SHA-256 and ChaCha20-Poly1305 are outside CNSA 2.0. \
                                 The fallback for peers without a P-384 identity, reported \
                                 as such.",
                    }),
                    Some(Rejected {
                        id: "hpke-x25519-sha256",
                        reason: "Encrypts each message to a public key on its own: no forward \
                                 secrecy within a conversation and no recovery after a key is \
                                 stolen.",
                    }),
                    Some(Rejected {
                        id: "x-wing",
                        reason: "A KEM, not a messaging protocol; ic-ratchet's X25519 suite \
                                 uses it for sealed sender.",
                    }),
                ],
            ),
            (None, Some(a)) => (
                a,
                "PQXDH with ML-KEM-1024 and the Triple Ratchet key every message from both \
                 X25519 and ML-KEM, erase keys as they are used, and recover after a device \
                 compromise. Not FIPS-approved, and not wire-compatible with Signal.",
                None,
                [
                    Some(Rejected {
                        id: "hpke-x25519-sha256",
                        reason: "Encrypts each message to a public key on its own: no forward \
                                 secrecy within a conversation and no recovery after a key is \
                                 stolen.",
                    }),
                    Some(Rejected {
                        id: "x-wing",
                        reason: "A KEM, not a messaging protocol; ic-ratchet uses it for \
                                 sealed sender.",
                    }),
                    None,
                ],
            ),
            (None, None) => fallback(base),
        },
        // Not reached: `rank` answers this intent with `to_public_key`, which
        // refuses where `fallback` could name HPKE with ML-KEM-1024 alone.
        Intent::EncryptToPublicKey => fallback(base),
    };

    Recommendation {
        strength: primary.strength,
        intent,
        primary,
        rationale,
        alternative,
        rejected,
        must_observe: primary.constraints,
    }
}

/// Fall back to the first matching entry when the curated ranking has nothing
/// to say — for example under an unusual strength floor.
fn fallback(
    base: Query,
) -> (
    &'static Entry,
    &'static str,
    Option<&'static Entry>,
    [Option<Rejected>; 3],
) {
    let mut it = base.available_only().run();
    let primary = it
        .next()
        .expect("recommend() checked that a candidate exists");
    let alternative = it.next();
    // "The only" was true while every family had one member; with three
    // ML-KEM parameter sets it would have told a caller there was no choice
    // when there was.
    let rationale = if alternative.is_some() {
        "The first of several available algorithms matching the requested class and strength; \
         no curated ranking covers this policy, so compare the alternative before choosing."
    } else {
        "The only available algorithm matching the requested class and strength."
    };
    (primary, rationale, alternative, [None, None, None])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Severity;

    /// The detected policies differ from their constants in exactly one field.
    ///
    /// Both are built with struct update syntax, which silently picks up any
    /// field added to `Policy` later — that is the point — but it also means a
    /// typo swapping the base constant would go unnoticed. `detected_fips`
    /// building on `DEFAULT` instead of `FIPS_APPROVED` would drop the FIPS
    /// requirement while still looking correct.
    #[test]
    fn the_detected_policies_only_override_the_hardware_flag() {
        let hw = crate::runtime::backend().fast_bulk_symmetric();

        let d = Policy::detected();
        assert_eq!(d.aes_hardware, hw, "detected() must read the CPU");
        assert_eq!(
            Policy {
                aes_hardware: Policy::DEFAULT.aes_hardware,
                ..d
            },
            Policy::DEFAULT,
            "detected() must otherwise be DEFAULT"
        );

        let f = Policy::detected_fips();
        assert_eq!(f.aes_hardware, hw, "detected_fips() must read the CPU");
        assert!(f.require_fips, "detected_fips() must actually require FIPS");
        assert_eq!(
            Policy {
                aes_hardware: Policy::FIPS_APPROVED.aes_hardware,
                ..f
            },
            Policy::FIPS_APPROVED,
            "detected_fips() must otherwise be FIPS_APPROVED"
        );
    }

    #[test]
    fn fips_policy_selects_aes_gcm_over_chacha() {
        let r = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED).unwrap();
        assert_eq!(r.primary.id, "aes-256-gcm");
        assert!(r
            .rejected()
            .any(|x| x.id == "chacha20-poly1305" && x.reason.contains("approved mode")));
    }

    /// Under the rankings before CNSA 2.0, a CPU without AES instructions
    /// gets ChaCha20-Poly1305.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn without_aes_hardware_chacha_wins_under_compat() {
        let r = recommend(Intent::EncryptMessage, Policy::DEFAULT.compat()).unwrap();
        assert_eq!(r.primary.id, "chacha20-poly1305");
        assert_eq!(r.alternative.map(|e| e.id), Some("aes-256-gcm"));
    }

    #[test]
    fn with_aes_hardware_the_compat_ranking_flips() {
        let policy = Policy {
            aes_hardware: true,
            ..Policy::DEFAULT.compat()
        };
        let r = recommend(Intent::EncryptMessage, policy).unwrap();
        assert_eq!(r.primary.id, "aes-256-gcm");
    }

    /// Under the CNSA 2.0 ranking AES-256-GCM comes first with or without
    /// AES hardware, and ChaCha20-Poly1305 is the second option.
    #[test]
    fn the_cnsa_ranking_puts_aes_256_gcm_first_on_any_cpu() {
        for aes_hardware in [false, true] {
            let policy = Policy {
                aes_hardware,
                ..Policy::DEFAULT
            };
            let r = recommend(Intent::EncryptMessage, policy).unwrap();
            assert_eq!(r.primary.id, "aes-256-gcm", "aes_hardware {aes_hardware}");
            if !cfg!(ic_approved_only) {
                assert_eq!(r.alternative.map(|e| e.id), Some("chacha20-poly1305"));
            }
            assert!(r.rejected().any(|x| x.id == "aes-128-gcm"));
        }
    }

    #[test]
    fn recommendations_carry_the_constraints_that_matter() {
        let r = recommend(Intent::EncryptMessage, Policy::FIPS_APPROVED).unwrap();
        assert!(r
            .must_observe
            .iter()
            .any(|c| c.id == "unique-nonce-per-key"));
    }

    #[test]
    fn fips_policy_never_substitutes_an_unapproved_scheme() {
        // Ed25519 and X25519 are available but unapproved; under the rankings
        // before CNSA 2.0 the approved alternatives must be chosen, never the
        // convenient ones.
        let fips = Policy::FIPS_APPROVED.compat();
        let r = recommend(Intent::SignData, fips).unwrap();
        assert_eq!(r.primary.id, "ecdsa-p256-sha256");
        assert!(r
            .rejected()
            .any(|x| x.id == "ed25519" && x.reason.contains("approved mode")));

        let r = recommend(Intent::AgreeKey, fips).unwrap();
        assert_eq!(r.primary.id, "ecdh-p256");
        assert!(r
            .rejected()
            .any(|x| x.id == "x25519" && x.reason.contains("approved mode")));
    }

    /// Under the CNSA 2.0 ranking a FIPS policy has no answer for key
    /// agreement or signatures: neither hybrid is approved-mode, and it does
    /// not fall back to the lattice half or to a classical scheme alone. The
    /// symmetric intents still answer, approved.
    #[test]
    fn under_fips_the_cnsa_ranking_answers_p384_flagged_not_quantum_safe() {
        for policy in [Policy::FIPS_APPROVED, Policy::detected_fips()] {
            for (intent, want, lattice, constraint) in [
                (
                    Intent::AgreeKey,
                    "ecdh-p384",
                    "ML-KEM-1024",
                    "pair-with-ml-kem-1024",
                ),
                (
                    Intent::SignData,
                    "ecdsa-p384-sha384",
                    "ML-DSA-87",
                    "pair-with-ml-dsa-87",
                ),
            ] {
                let r = recommend(intent, policy).unwrap();
                assert_eq!(r.primary.id, want, "{}", intent.id());
                assert!(r.primary.fips.permitted_in_approved_mode());
                // Flagged: not quantum-safe, in the type and in the words.
                assert!(!r.quantum_safe(), "{want} reported quantum-safe");
                assert!(
                    r.rationale.starts_with("Not quantum-safe."),
                    "{}",
                    r.rationale
                );
                // Why, and how to reach CNSA 2.0: decline_reason's text.
                let pairing = decline_reason(intent, policy).expect("the pairing text");
                assert!(r.rationale.ends_with(pairing), "{}", r.rationale);
                assert!(pairing.contains(lattice) && pairing.contains("approved-mode"));
                assert!(pairing.contains("no-lattice-alone") && pairing.contains("compat"));
                let c = r
                    .must_observe
                    .iter()
                    .find(|c| c.id == constraint)
                    .expect("the pairing constraint");
                assert!(
                    c.requirement.contains("not quantum-safe") && c.requirement.contains(lattice)
                );
                // Nothing weaker beside it.
                assert!(r.alternative.is_none(), "{:?}", r.alternative.map(|a| a.id));
                // And with P-384 ruled out, a refusal, never P-256.
                let no_curves = policy.without(Assumption::EcDiscreteLog);
                assert_eq!(
                    recommend(intent, no_curves).unwrap_err(),
                    NoRecommendation::NothingSatisfiesPolicy
                );
                // Above a quantum floor nothing approved remains: a refusal.
                let pq = Policy {
                    min_quantum_bits: 128,
                    ..policy
                };
                assert_eq!(
                    recommend(intent, pq).unwrap_err(),
                    NoRecommendation::NothingSatisfiesPolicy
                );
                // The compat ranking keeps its P-256 answer, by name only.
                let compat = recommend(intent, policy.compat()).unwrap();
                assert!(compat.primary.id.contains("p256"), "{}", compat.primary.id);
            }
            for (intent, want) in [
                (Intent::EncryptMessage, "aes-256-gcm"),
                (Intent::HashData, "sha2-384"),
                (Intent::AuthenticateMessage, "hmac-sha2-384"),
                (Intent::DeriveKey, "hkdf-sha2-384"),
                (Intent::HashPassword, "pbkdf2-hmac-sha2-512"),
                (Intent::GenerateRandom, "hmac-drbg-sha2-512"),
            ] {
                let r = recommend(intent, policy).unwrap();
                assert_eq!(r.primary.id, want, "{}", intent.id());
                assert!(r.primary.fips.permitted_in_approved_mode());
                assert!(decline_reason(intent, policy).is_none());
            }
        }
        // Not outside FIPS, and not under compat.
        if !cfg!(ic_approved_only) {
            assert!(decline_reason(Intent::AgreeKey, Policy::DEFAULT).is_none());
        }
        assert!(decline_reason(Intent::AgreeKey, Policy::FIPS_APPROVED.compat()).is_none());
    }

    /// Outside a FIPS policy the compat ranking keeps the Curve25519 options,
    /// with the approved alternatives offered rather than hidden.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn compat_prefers_curve25519_but_offers_the_approved_option() {
        let r = recommend(Intent::SignData, Policy::DEFAULT.compat()).unwrap();
        assert_eq!(r.primary.id, "ed25519");
        assert_eq!(r.alternative.map(|e| e.id), Some("ecdsa-p256-sha256"));

        let r = recommend(Intent::AgreeKey, Policy::DEFAULT.compat()).unwrap();
        assert_eq!(r.primary.id, "x25519");
        assert_eq!(r.alternative.map(|e| e.id), Some("ecdh-p256"));
    }

    /// The default answers are the CNSA 2.0 profile's choices, with no flags
    /// and with the post-quantum floor alike; for the two intents the profile
    /// does not name, the strongest approved option, and for end-to-end
    /// messaging, ic-ratchet's CNSA 2.0 suite. In an approved-only build the
    /// profile has no hybrid to choose, and neither does `recommend`.
    #[test]
    fn the_default_answers_are_the_cnsa_2_0_profiles_choices() {
        let cnsa = &crate::profile::CNSA_2_0;
        for policy in [
            Policy::DEFAULT,
            Policy::POST_QUANTUM,
            Policy::detected(),
            Policy::default(),
        ] {
            for intent in Intent::ALL {
                let ours = recommend(*intent, policy).ok().map(|r| r.primary.id);
                let want = match intent {
                    Intent::HashPassword => Some("pbkdf2-hmac-sha2-512"),
                    Intent::GenerateRandom => Some("hmac-drbg-sha2-512"),
                    // The registry rates SHA-384's collision resistance at 96
                    // bits against a quantum adversary, under the 128-bit
                    // floor, so that floor takes CNSA 2.0's alternative.
                    Intent::HashData if policy.min_quantum_bits > 96 => Some("sha2-512"),
                    // In an approved-only build no hybrid exists, so the profile
                    // has no choice, and the ranking answers P-384, flagged;
                    // above a quantum floor, nothing.
                    Intent::AgreeKey if cfg!(ic_approved_only) => {
                        (policy.min_quantum_bits == 0).then_some("ecdh-p384")
                    }
                    Intent::SignData if cfg!(ic_approved_only) => {
                        (policy.min_quantum_bits == 0).then_some("ecdsa-p384-sha384")
                    }
                    // A protocol, which the profile does not name: ic-ratchet's
                    // CNSA 2.0 suite, absent from an approved-only build.
                    Intent::E2eeMessaging => {
                        (!cfg!(ic_approved_only)).then_some("ic-ratchet-cnsa2")
                    }
                    _ => cnsa.choose(*intent).map(|e| e.id),
                };
                assert_eq!(ours, want, "{} under {policy:?}", intent.id());
                if let Some(id) = ours {
                    let e = crate::query::get(id).unwrap();
                    assert!(
                        cnsa.permits(id)
                            || matches!(
                                intent,
                                Intent::HashPassword
                                    | Intent::GenerateRandom
                                    | Intent::E2eeMessaging
                            ),
                        "{id} is outside the profile"
                    );
                    assert!(e.status == ImplStatus::Available);
                    // The messaging answer is not a member, but is built from
                    // members, SHA-512's HMAC and HKDF, and the SHA3-256 of
                    // MLKEM1024-P384's combiner, and nothing else.
                    if *intent == Intent::E2eeMessaging {
                        for edge in e.edges {
                            if edge.relation != crate::types::Relation::BuiltOn {
                                continue;
                            }
                            assert!(
                                cnsa.permits(edge.target)
                                    || ["hmac-sha2-512", "hkdf-sha2-512", "sha3-256"]
                                        .contains(&edge.target),
                                "{id} is built on {}",
                                edge.target
                            );
                        }
                    }
                }
            }
        }
        // The hybrids, by name, where the build has them.
        if !cfg!(ic_approved_only) {
            let id = |i| recommend(i, Policy::DEFAULT).unwrap().primary.id;
            assert_eq!(id(Intent::AgreeKey), "mlkem1024-p384");
            assert_eq!(id(Intent::SignData), "mldsa87-ecdsa-p384-sha512");
            assert_eq!(id(Intent::EncryptMessage), "aes-256-gcm");
            assert_eq!(id(Intent::HashData), "sha2-384");
            assert_eq!(id(Intent::AuthenticateMessage), "hmac-sha2-384");
            assert_eq!(id(Intent::DeriveKey), "hkdf-sha2-384");
        }
    }

    /// Key agreement and signatures under the default never answer, or offer
    /// as the alternative, a classical scheme alone or a lattice scheme alone.
    #[test]
    fn no_default_answer_is_classical_or_lattice_alone() {
        let alone = |id: &str| {
            let e = crate::query::get(id).unwrap();
            e.strength.quantum == 0 || id.starts_with("ml-kem") || id.starts_with("ml-dsa")
        };
        // Not FIPS_APPROVED, nor anything in an approved-only build: there the
        // answer is P-384, flagged, by the owner's decision (see
        // `under_fips_the_cnsa_ranking_answers_p384_flagged_not_quantum_safe`).
        if cfg!(ic_approved_only) {
            return;
        }
        for policy in [Policy::DEFAULT, Policy::POST_QUANTUM] {
            for intent in [Intent::AgreeKey, Intent::SignData] {
                let Ok(r) = recommend(intent, policy) else {
                    continue;
                };
                assert!(!alone(r.primary.id), "{}: {}", intent.id(), r.primary.id);
                if let Some(a) = r.alternative {
                    assert!(!alone(a.id), "{}: alternative {}", intent.id(), a.id);
                }
            }
        }
    }

    /// The X25519MLKEM768 construction and the EdDSA composites are named as
    /// the post-quantum fallback, not as the default.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn the_rejected_text_names_the_pq_fallbacks_as_fallbacks() {
        let r = recommend(Intent::AgreeKey, Policy::DEFAULT).unwrap();
        let x = r
            .rejected()
            .find(|x| x.id == "x-wing")
            .expect("x-wing listed");
        assert!(x.reason.contains("X25519MLKEM768"), "{}", x.reason);
        assert!(
            x.reason.contains("fallback, not the default"),
            "{}",
            x.reason
        );
        assert_eq!(r.alternative.map(|e| e.id), Some("x-wing"));

        let r = recommend(Intent::SignData, Policy::DEFAULT).unwrap();
        let ed = r
            .rejected()
            .find(|x| x.id == "mldsa87-ed448-shake256")
            .expect("the Ed448 composite listed");
        for word in ["Ed448", "Ed25519", "fallback, not the default"] {
            assert!(ed.reason.contains(word), "{word}: {}", ed.reason);
        }
        assert!(r.rejected().any(|x| x.id == "ml-dsa-87"));
    }

    /// A post-quantum policy now gets an answer rather than an apology.
    ///
    /// These two assertions used to be the opposite: both intents returned
    /// `KnownButUnavailable`, because ML-KEM-768 and ML-DSA-65 were registered
    /// `experimental` and `recommend` will not hand back something it cannot
    /// vouch for. They are checked against NIST's published ACVP vectors now --
    /// 50 cases for the KEM, 55 for the signature scheme -- so the status is
    /// `Available` and the answer exists.
    ///
    /// Since 2026-11-30 the answer is a hybrid: MLKEM1024-P384 for key agreement and
    /// the ML-DSA-87 + Ed448 composite for signatures, with ML-KEM and
    /// ML-DSA alone listed as rejected. Lattice cryptanalysis is young, and a
    /// hybrid keeps the classical half's security if it breaks. Signatures
    /// are at category 5, as CIRG's statement of that day recommends, and so
    /// is key agreement now: MLKEM1024-P384, with X-Wing (category 3, smaller)
    /// as the alternative.
    ///
    /// Since CNSA 2.0 became the default, `POST_QUANTUM` answers signatures
    /// with the ML-DSA-87 + ECDSA P-384 composite; the assertions below are
    /// the compat ranking's, which keeps the Ed448 composite.
    #[test]
    fn a_post_quantum_policy_now_has_answers() {
        let pq = Policy::POST_QUANTUM.compat();
        if cfg!(ic_approved_only) {
            // Neither hybrid is in the build: under compat the pure schemes
            // come back, and `a_lattice_scheme_is_never_recommended_alone`
            // holds them to the critical rule. The default declines: at this
            // quantum floor its approved P-384 answer does not qualify.
            let r = recommend(Intent::AgreeKey, pq).unwrap();
            assert_eq!(r.primary.id, "ml-kem-1024");
            let r = recommend(Intent::SignData, pq).unwrap();
            assert_eq!(r.primary.id, "ml-dsa-87");
            for intent in [Intent::AgreeKey, Intent::SignData] {
                assert!(recommend(intent, Policy::POST_QUANTUM).is_err());
            }
            return;
        }
        let r = recommend(Intent::AgreeKey, pq).unwrap();
        assert_eq!(r.primary.id, "mlkem1024-p384");
        assert!(r.primary.strength.quantum >= 192);
        assert!(r.rejected.iter().flatten().any(|x| x.id == "ml-kem-1024"));
        assert!(r.rejected.iter().flatten().any(|x| x.id == "x-wing"));
        assert_eq!(r.alternative.map(|e| e.id), Some("x-wing"));

        let r = recommend(Intent::SignData, pq).unwrap();
        assert_eq!(r.primary.id, "mldsa87-ed448-shake256");
        assert!(r.primary.strength.quantum >= 192);
        // the alternative rests on no lattice at all
        assert_eq!(r.alternative.map(|e| e.id), Some("slh-dsa"));
        assert!(r.rejected.iter().flatten().any(|x| x.id == "ml-dsa-87"));
        assert!(r
            .rejected
            .iter()
            .flatten()
            .any(|x| x.id == "mldsa65-ed25519-sha512"));
    }

    /// No post-quantum policy, with or without FIPS, recommends a lattice
    /// scheme alone without the rule to pair it, at critical severity.
    ///
    /// Under FIPS neither hybrid is approved (X25519 and Ed25519 are not), so
    /// the pure scheme is named; what keeps that safe is the constraint that
    /// travels with it. This is the test that fails if the constraint is
    /// dropped or weakened while an entry is edited.
    ///
    /// The CNSA 2.0 ranking declines there instead; this holds the compat
    /// ranking, which still names the lattice scheme, to the rule.
    #[test]
    fn a_lattice_scheme_is_never_recommended_alone() {
        let fips_pq = Policy {
            require_fips: true,
            min_classical_bits: 128,
            min_quantum_bits: 128,
            aes_hardware: false,
            excluded: Assumptions::EMPTY,
            prefer: Preference::Compat,
        };
        for policy in [
            Policy::POST_QUANTUM,
            Policy::POST_QUANTUM.compat(),
            fips_pq,
            Policy {
                prefer: Preference::Cnsa2,
                ..fips_pq
            },
        ] {
            for intent in [Intent::AgreeKey, Intent::SignData] {
                let Ok(r) = recommend(intent, policy) else {
                    continue;
                };
                if r.primary.id.starts_with("ml-kem") || r.primary.id.starts_with("ml-dsa") {
                    let hybrid = r
                        .must_observe
                        .iter()
                        .find(|c| c.id == "deploy-post-quantum-in-a-hybrid")
                        .unwrap_or_else(|| panic!("{} has no hybrid rule", r.primary.id));
                    assert_eq!(hybrid.severity, Severity::Critical, "{}", r.primary.id);
                }
            }
        }
        if !cfg!(ic_approved_only) {
            // the highest parameter sets, as CIRG recommends
            assert_eq!(
                recommend(Intent::AgreeKey, fips_pq).unwrap().primary.id,
                "ml-kem-1024"
            );
            assert_eq!(
                recommend(Intent::SignData, fips_pq).unwrap().primary.id,
                "ml-dsa-87"
            );
        }
    }

    /// Declining is still what happens when nothing fits.
    ///
    /// This is the property the two tests above used to carry: `recommend`
    /// would rather say it has nothing than substitute something weaker. It
    /// used to be reachable through `KnownButUnavailable`, which no longer
    /// occurs anywhere in the policy space -- everything the registry knows and
    /// that satisfies a policy is implemented. `NothingSatisfiesPolicy` is
    /// where the behaviour lives now, and it is reached often.
    #[test]
    fn a_policy_nothing_satisfies_is_declined_not_approximated() {
        // No hash offers quantum resistance at this level, and the answer must
        // be a refusal rather than the strongest thing available.
        let err = recommend(
            Intent::HashData,
            Policy {
                require_fips: false,
                min_classical_bits: 0,
                min_quantum_bits: 512,
                aes_hardware: false,
                excluded: Assumptions::EMPTY,
                prefer: Preference::Cnsa2,
            },
        )
        .unwrap_err();
        assert_eq!(err, NoRecommendation::NothingSatisfiesPolicy);

        // And a classical strength nothing here reaches.
        let err = recommend(
            Intent::SignData,
            Policy {
                require_fips: true,
                min_classical_bits: 512,
                min_quantum_bits: 0,
                aes_hardware: false,
                excluded: Assumptions::EMPTY,
                prefer: Preference::Compat,
            },
        )
        .unwrap_err();
        assert_eq!(err, NoRecommendation::NothingSatisfiesPolicy);
    }

    #[test]
    fn symmetric_intents_survive_a_post_quantum_policy() {
        let r = recommend(Intent::EncryptMessage, Policy::POST_QUANTUM).unwrap();
        assert_eq!(r.primary.strength.quantum, 128);
    }

    /// Every intent resolves under the default, in an approved-only build too,
    /// where key agreement and signatures are answered with P-384, flagged
    /// not quantum-safe.
    #[test]
    fn every_intent_resolves_under_the_default_policy() {
        for intent in Intent::ALL {
            let outcome = recommend(*intent, Policy::DEFAULT);
            // No messaging protocol and no HPKE suite is approved, so an
            // approved-only build, which answers every policy as FIPS, has
            // none to offer.
            if cfg!(ic_approved_only)
                && matches!(intent, Intent::E2eeMessaging | Intent::EncryptToPublicKey)
            {
                assert_eq!(
                    outcome.unwrap_err(),
                    NoRecommendation::NothingSatisfiesPolicy
                );
                continue;
            }
            assert!(
                outcome.is_ok(),
                "{} produced no recommendation: {:?}",
                intent.id(),
                outcome.err()
            );
        }
        for intent in Intent::ALL {
            let outcome = recommend(*intent, Policy::DEFAULT.compat());
            // As above: the compat ranking has no messaging protocol or HPKE
            // suite to offer in an approved-only build either.
            if cfg!(ic_approved_only)
                && matches!(intent, Intent::E2eeMessaging | Intent::EncryptToPublicKey)
            {
                assert_eq!(
                    outcome.unwrap_err(),
                    NoRecommendation::NothingSatisfiesPolicy
                );
                continue;
            }
            assert!(outcome.is_ok(), "{}", intent.id());
        }
    }

    #[test]
    fn recommended_algorithms_are_always_actually_available() {
        for intent in Intent::ALL {
            for policy in [
                Policy::DEFAULT,
                Policy::FIPS_APPROVED,
                Policy::POST_QUANTUM,
                Policy::DEFAULT.compat(),
                Policy::FIPS_APPROVED.compat(),
                Policy::POST_QUANTUM.compat(),
            ] {
                if let Ok(r) = recommend(*intent, policy) {
                    assert_eq!(r.primary.status, ImplStatus::Available, "{}", intent.id());
                    assert!(!r.primary.rust_path.is_empty());
                    if policy.require_fips {
                        assert!(
                            r.primary.fips.permitted_in_approved_mode(),
                            "{} recommended an unapproved algorithm under a FIPS policy",
                            intent.id()
                        );
                    }
                }
            }
        }
    }

    /// A recommendation must satisfy every field of the policy that asked for
    /// it, across the whole policy space rather than three named points.
    ///
    /// The test above this one walks `DEFAULT`, `FIPS_APPROVED` and
    /// `POST_QUANTUM`, and of the four fields in a `Policy` it compares one:
    /// `require_fips`. The two strength minimums are what an agent sets when it
    /// has a requirement it cannot express any other way, and nothing checked
    /// that the answer honoured them. Being handed a classical scheme after
    /// asking for quantum resistance is the worst shape of wrong answer here --
    /// silent, and in the direction of weakness.
    ///
    /// Declining is always acceptable: this library would rather say it has
    /// nothing than substitute something weaker, and
    /// `fips_policy_never_substitutes_an_unapproved_scheme` covers that
    /// separately. What is checked here is that an answer, when there is one,
    /// is not weaker than what was asked for.
    #[test]
    fn no_recommendation_is_weaker_than_the_policy_that_asked_for_it() {
        let mut answered = 0;
        let mut declined = 0;

        for intent in Intent::ALL {
            for require_fips in [false, true] {
                for min_classical_bits in [0u16, 112, 128, 192, 256] {
                    for min_quantum_bits in [0u16, 128, 192] {
                        for (aes_hardware, prefer) in [
                            (false, Preference::Cnsa2),
                            (true, Preference::Cnsa2),
                            (false, Preference::Compat),
                            (true, Preference::Compat),
                        ] {
                            let policy = Policy {
                                require_fips,
                                min_classical_bits,
                                min_quantum_bits,
                                aes_hardware,
                                excluded: Assumptions::EMPTY,
                                prefer,
                            };
                            let Ok(r) = recommend(*intent, policy) else {
                                declined += 1;
                                continue;
                            };
                            answered += 1;

                            let what = r.primary.id;
                            let strength = r.primary.strength;

                            assert!(
                                r.primary.status == ImplStatus::Available,
                                "{} recommended {what}, which is not available",
                                intent.id()
                            );
                            assert!(
                                !require_fips || r.primary.fips.permitted_in_approved_mode(),
                                "{} recommended {what} under a FIPS policy",
                                intent.id()
                            );
                            assert!(
                                strength.classical >= min_classical_bits,
                                "{} asked for {min_classical_bits} classical bits and got \
                                 {what}, which has {}",
                                intent.id(),
                                strength.classical
                            );
                            assert!(
                                strength.quantum >= min_quantum_bits,
                                "{} asked for {min_quantum_bits} quantum bits and got \
                                 {what}, which has {}",
                                intent.id(),
                                strength.quantum
                            );

                            // The alternative is offered to be chosen, so it is
                            // held to the same policy as the primary. One that
                            // does not satisfy it is a trap: the reason to
                            // mention it is that the caller might take it.
                            if let Some(alt) = r.alternative {
                                assert!(
                                    alt.status == ImplStatus::Available,
                                    "{} offered {} as an alternative and it is not available",
                                    intent.id(),
                                    alt.id
                                );
                                assert!(
                                    !require_fips || alt.fips.permitted_in_approved_mode(),
                                    "{} offered {} under a FIPS policy",
                                    intent.id(),
                                    alt.id
                                );
                                assert!(
                                    alt.strength.classical >= min_classical_bits
                                        && alt.strength.quantum >= min_quantum_bits,
                                    "{} offered {} as an alternative, which is weaker than \
                                     the policy allows",
                                    intent.id(),
                                    alt.id
                                );
                            }
                        }
                    }
                }
            }
        }

        // Floors. Every combination declining would satisfy every assertion
        // above, and so would a loop that never ran.
        let total = answered + declined;
        assert_eq!(
            total,
            Intent::ALL.len() * 2 * 5 * 3 * 4,
            "the policy space was not walked"
        );
        assert!(
            answered > total / 2,
            "only {answered} of {total} policies produced an answer, which is too \
             few for this to have tested much"
        );
        assert!(
            declined > 0,
            "nothing was declined anywhere in the space, so the strict policies \
             are not as strict as they look"
        );
    }

    /// End-to-end messaging names ic-ratchet with its constraints, and a FIPS
    /// policy gets an honest "nothing satisfies this", not a substitute.
    #[test]
    fn e2ee_messaging_is_ic_ratchet_and_nothing_under_fips() {
        let err = recommend(Intent::E2eeMessaging, Policy::FIPS_APPROVED).unwrap_err();
        assert_eq!(err, NoRecommendation::NothingSatisfiesPolicy);
        if cfg!(ic_approved_only) {
            return;
        }
        for policy in [Policy::DEFAULT, Policy::POST_QUANTUM] {
            let r = recommend(Intent::E2eeMessaging, policy).unwrap();
            // CNSA 2.0 first, the X25519 suite named as the alternative.
            assert_eq!(r.primary.id, "ic-ratchet-cnsa2");
            assert_eq!(r.alternative.map(|e| e.id), Some("ic-ratchet-pqxdh-triple"));
            assert!(r
                .must_observe
                .iter()
                .any(|c| c.id == "ratchet-cnsa2-suite-bound"));
        }
    }

    /// Encryption to a public key is HPKE with MLKEM1024-P384, the profile's
    /// choice, with HPKE with X-Wing as the alternative, from the default
    /// and above every quantum floor the hybrid meets, whatever the CPU;
    /// above X-Wing's category, with no alternative. The serious combiner
    /// constraint comes with it, and the alternatives a caller would reach
    /// for are named with why not.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn encrypt_to_public_key_is_hpke_with_mlkem1024_p384() {
        let cnsa = &crate::profile::CNSA_2_0;
        for policy in [
            Policy::DEFAULT,
            Policy::POST_QUANTUM,
            Policy::detected(),
            Policy {
                aes_hardware: true,
                ..Policy::DEFAULT
            },
            Policy {
                min_quantum_bits: 192,
                ..Policy::DEFAULT
            },
        ] {
            let r = recommend(Intent::EncryptToPublicKey, policy).unwrap();
            assert_eq!(r.primary.id, "hpke-mlkem1024-p384", "{policy:?}");
            assert_eq!(Some(r.primary.id), cnsa.choose(r.intent).map(|e| e.id));
            assert_eq!(r.intent, Intent::EncryptToPublicKey);
            assert_eq!(r.alternative.map(|e| e.id), Some("hpke-x-wing"));
            assert!(r.quantum_safe());
            assert!(r.rationale.contains("Suite::CNSA"), "{}", r.rationale);
            assert!(r.rationale.contains("assessor"), "{}", r.rationale);
            let combiner = r
                .must_observe
                .iter()
                .find(|c| c.id == "sha3-combiner-under-cnsa-2.0")
                .expect("the combiner constraint");
            assert_eq!(combiner.severity, Severity::Serious);
            assert!(r
                .must_observe
                .iter()
                .any(|c| c.id == "hpke-fresh-encapsulation" && c.severity == Severity::Critical));
            for (id, why) in [
                ("hpke-x25519-sha256", "classical alone"),
                ("hpke-ml-kem-1024", "no-lattice-alone"),
                ("mlkem1024-p384", "construction of your own"),
            ] {
                let x = r
                    .rejected()
                    .find(|x| x.id == id)
                    .unwrap_or_else(|| panic!("{id} is not listed"));
                assert!(x.reason.contains(why), "{id}: {}", x.reason);
                assert!(crate::query::get(id).is_some(), "{id}");
            }
        }
        // Above X-Wing's category 3, the hybrid alone.
        for policy in [
            Policy {
                min_quantum_bits: 256,
                ..Policy::DEFAULT
            },
            Policy {
                min_classical_bits: 256,
                ..Policy::DEFAULT
            },
        ] {
            let r = recommend(Intent::EncryptToPublicKey, policy).unwrap();
            assert_eq!(r.primary.id, "hpke-mlkem1024-p384");
            assert!(r.alternative.is_none(), "{:?}", r.alternative.map(|a| a.id));
        }
    }

    /// The compat ranking answers as key agreement does there: the DHKEM
    /// suite on X25519, then P-256, flagged not quantum-safe, with the
    /// default's answer named; above a quantum floor, the hybrid.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn encrypt_to_public_key_under_compat_follows_agree_key() {
        for aes_hardware in [false, true] {
            let compat = Policy {
                aes_hardware,
                ..Policy::DEFAULT.compat()
            };
            let r = recommend(Intent::EncryptToPublicKey, compat).unwrap();
            assert_eq!(r.primary.id, "hpke-x25519-sha256");
            assert_eq!(r.alternative.map(|e| e.id), Some("hpke-p256-sha256"));
            assert!(!r.quantum_safe());
            assert!(
                r.rationale.starts_with("Not quantum-safe."),
                "{}",
                r.rationale
            );
            assert!(r.rejected().any(|x| x.id == "hpke-mlkem1024-p384"));
            // As agree-key's compat answer is classical, and X25519.
            assert_eq!(
                recommend(Intent::AgreeKey, compat).unwrap().primary.id,
                "x25519"
            );

            let r = recommend(Intent::EncryptToPublicKey, Policy::POST_QUANTUM.compat()).unwrap();
            assert_eq!(r.primary.id, "hpke-mlkem1024-p384");
            assert_eq!(r.alternative.map(|e| e.id), Some("hpke-x-wing"));
            assert!(r.rejected().any(|x| x.id == "hpke-x25519-sha256"));
        }
    }

    /// No HPKE suite is approved-mode, so under a FIPS policy, from either
    /// ranking and at any floor, the answer is a refusal, with what to build
    /// from approved parts instead; never a DHKEM suite, never anything
    /// unapproved. Outside FIPS there is no such reason to give.
    #[test]
    fn encrypt_to_public_key_under_fips_declines_with_the_way_forward() {
        for policy in [Policy::FIPS_APPROVED, Policy::detected_fips(), Policy::CNSA] {
            for policy in [
                policy,
                policy.compat(),
                Policy {
                    min_quantum_bits: 128,
                    ..policy
                },
            ] {
                assert_eq!(
                    recommend(Intent::EncryptToPublicKey, policy).unwrap_err(),
                    NoRecommendation::NothingSatisfiesPolicy,
                    "{policy:?}"
                );
                let why = decline_reason(Intent::EncryptToPublicKey, policy).expect("a reason");
                assert!(why.starts_with("No HPKE suite is approved-mode"), "{why}");
                for words in [
                    "agree-key --fips",
                    "ML-KEM-1024",
                    "SP 800-56C",
                    "AES-256-GCM",
                ] {
                    assert!(why.contains(words), "{words}: {why}");
                }
                assert!(!why.to_ascii_lowercase().contains("validated"), "{why}");
            }
        }
        if !cfg!(ic_approved_only) {
            for policy in [
                Policy::DEFAULT,
                Policy::DEFAULT.compat(),
                Policy::POST_QUANTUM,
            ] {
                assert!(decline_reason(Intent::EncryptToPublicKey, policy).is_none());
            }
        }
    }

    #[test]
    fn intent_ids_roundtrip() {
        for i in Intent::ALL {
            assert_eq!(Intent::from_id(i.id()), Some(*i));
        }
    }

    /// Outside FIPS the memory-hard option wins; under FIPS the approved one
    /// does, and each names the other as the road not taken.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn password_hashing_tracks_the_policy() {
        let r = recommend(Intent::HashPassword, Policy::DEFAULT.compat()).unwrap();
        assert_eq!(r.primary.id, "argon2id");
        assert_eq!(r.alternative.map(|e| e.id), Some("pbkdf2-hmac-sha2-256"));
        assert!(r
            .rejected()
            .any(|x| x.id == "pbkdf2-hmac-sha2-256" && x.reason.contains("memory-hard")));

        let r = recommend(Intent::HashPassword, Policy::FIPS_APPROVED.compat()).unwrap();
        assert_eq!(r.primary.id, "pbkdf2-hmac-sha2-256");
        assert!(r
            .rejected()
            .any(|x| x.id == "argon2id" && x.reason.contains("approved mode")));

        // The CNSA 2.0 default names no password hash of its own: the
        // strongest approved one, with Argon2id named and the reason given.
        for policy in [Policy::DEFAULT, Policy::FIPS_APPROVED] {
            let r = recommend(Intent::HashPassword, policy).unwrap();
            assert_eq!(r.primary.id, "pbkdf2-hmac-sha2-512");
            assert!(r.rationale.contains("600000"), "{}", r.rationale);
            assert!(r.rejected().any(|x| x.id == "argon2id"));
        }
    }

    /// An approved-only build has only approved algorithms to offer, so every
    /// policy gets the answer a FIPS policy gets.
    #[cfg(ic_approved_only)]
    #[test]
    fn approved_only_builds_recommend_only_approved_algorithms() {
        for intent in Intent::ALL {
            let fips = recommend(*intent, Policy::FIPS_APPROVED)
                .ok()
                .map(|r| r.primary.id);
            let default = recommend(*intent, Policy::DEFAULT)
                .ok()
                .map(|r| r.primary.id);
            assert_eq!(fips, default, "{}", intent.id());
            if let Ok(r) = recommend(*intent, Policy::DEFAULT) {
                assert!(
                    r.primary.approved_mode_ok(),
                    "{}: {}",
                    intent.id(),
                    r.primary.id
                );
                if let Some(a) = r.alternative {
                    assert!(a.approved_mode_ok(), "{}: {}", intent.id(), a.id);
                }
            }
        }
    }
}

#[cfg(test)]
mod exclusion_tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn rests_on_any(id: &str, excluded: Assumptions) -> bool {
        rests_on(id).is_some_and(|r| r.intersects(excluded))
    }

    /// A changed requirement, not a relaxed test. This test was
    /// `post_quantum_key_agreement_without_module_lwe_has_no_answer`, and
    /// asserted `NothingSatisfiesPolicy`: every post-quantum KEM here then
    /// rested on Module-LWE, so excluding it left nothing. The owner chose
    /// ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384 (2026-12-04) for exactly
    /// this case, so post-quantum key agreement with Module-LWE excluded now
    /// answers it, from both rankings, with no alternative: it runs on
    /// FrodoKEM, on plain LWE, and P-384. With plain LWE excluded as well
    /// nothing quantum-safe is left, and the answer is again
    /// `NothingSatisfiesPolicy`, which the old assertion still holds for. An
    /// approved-only build has no hybrid, and keeps the old answer.
    #[test]
    fn post_quantum_key_agreement_without_module_lwe_answers_the_three_way_hybrid() {
        let base = post_quantum_with_an_answer();
        let p = base.without(Assumption::ModuleLwe);
        // The same policy without the exclusion answers something smaller.
        assert_ne!(
            recommend(Intent::AgreeKey, base).unwrap().primary.id,
            TRIPLE
        );
        let both = p.without(Assumption::Lwe);
        if cfg!(ic_approved_only) {
            assert_eq!(
                recommend(Intent::AgreeKey, p).unwrap_err(),
                NoRecommendation::NothingSatisfiesPolicy
            );
        } else {
            for policy in [
                p,
                p.compat(),
                Policy::DEFAULT.without(Assumption::ModuleLwe),
            ] {
                let r = recommend(Intent::AgreeKey, policy).unwrap();
                assert_eq!(r.primary.id, TRIPLE, "{policy:?}");
                assert!(r.alternative.is_none(), "{policy:?}");
                assert_eq!(r.rationale, TRIPLE_RATIONALE);
                assert_eq!(stands(TRIPLE, policy.excluded), Some(true));
                // The two-way hybrids it replaces are named as passed over.
                assert!(
                    r.rejected
                        .iter()
                        .flatten()
                        .any(|x| x.id == "mlkem1024-p384"),
                    "{policy:?}"
                );
            }
        }
        // The CNSA 2.0 default too, outside an approved-only build, where it
        // would answer ECDH P-384 flagged not quantum-safe.
        let default_both = Policy::DEFAULT
            .without(Assumption::ModuleLwe)
            .without(Assumption::Lwe);
        let policies = if cfg!(ic_approved_only) {
            std::vec![both, both.compat()]
        } else {
            std::vec![both, both.compat(), default_both]
        };
        for policy in policies {
            assert_eq!(
                recommend(Intent::AgreeKey, policy).unwrap_err(),
                NoRecommendation::NothingSatisfiesPolicy,
                "{policy:?}"
            );
        }
    }

    /// The strength a recommendation reports is the answer's under the
    /// policy, not its rating. With Module-LWE excluded the three-way hybrid
    /// answers on FrodoKEM-1344 and P-384, and reports the larger of theirs,
    /// field by field, capped by its rating: computed here from the two
    /// entries, not from `strength_under`. Every answer over a grid of
    /// policies reports `strength_under` for its policy, and `quantum_safe`
    /// follows the reported figure.
    #[test]
    fn a_recommendation_reports_its_strength_under_the_policy() {
        let p = Policy::POST_QUANTUM.without(Assumption::ModuleLwe);
        if !cfg!(ic_approved_only) {
            let r = recommend(Intent::AgreeKey, p).unwrap();
            assert_eq!(r.primary.id, TRIPLE);
            let frodo = crate::get("frodokem-1344-shake").unwrap().strength;
            let p384 = crate::get("ecdh-p384").unwrap().strength;
            let rating = r.primary.strength;
            let want = Strength {
                classical: frodo.classical.max(p384.classical).min(rating.classical),
                quantum: frodo.quantum.max(p384.quantum).min(rating.quantum),
            };
            assert_eq!(r.strength, want);
            assert!(r.quantum_safe());
        }
        let mut sets = std::vec![Assumptions::EMPTY];
        sets.extend(Assumption::ALL.iter().map(|a| Assumptions::EMPTY.with(*a)));
        sets.push(
            Assumptions::EMPTY
                .with(Assumption::ModuleLwe)
                .with(Assumption::Lwe),
        );
        for excluded in sets {
            for base in [Policy::DEFAULT, Policy::POST_QUANTUM] {
                for policy in [base, base.compat()] {
                    let policy = Policy { excluded, ..policy };
                    for intent in Intent::ALL {
                        let Ok(r) = recommend(*intent, policy) else {
                            continue;
                        };
                        assert_eq!(
                            Some(r.strength),
                            strength_under(r.primary.id, excluded),
                            "{} under {policy:?}",
                            r.primary.id
                        );
                        assert_eq!(r.quantum_safe(), r.strength.quantum > 0);
                    }
                }
            }
        }
    }

    /// The three-way hybrid is never the answer, nor the alternative, unless
    /// the policy excludes something: with nothing excluded, the smaller
    /// hybrids answer (`tests/recommend_unchanged.rs` holds every answer
    /// over a grid of policies to what it was before the hybrid existed). In
    /// an approved-only build it is not available and never answers at all.
    #[test]
    fn the_three_way_hybrid_answers_only_under_an_exclusion() {
        let entry = crate::get(TRIPLE).unwrap();
        assert_eq!(
            entry.status == ImplStatus::Available,
            !cfg!(ic_approved_only)
        );
        let mut answered = 0;
        for base in [
            Policy::DEFAULT,
            Policy::FIPS_APPROVED,
            Policy::CNSA,
            Policy::POST_QUANTUM,
        ] {
            for p in [base, base.compat()] {
                for excluded in core::iter::once(Assumptions::EMPTY)
                    .chain(Assumption::ALL.iter().map(|a| Assumptions::EMPTY.with(*a)))
                {
                    let p = Policy { excluded, ..p };
                    for intent in Intent::ALL {
                        let Ok(r) = recommend(*intent, p) else {
                            continue;
                        };
                        if r.alternative.is_some_and(|e| e.id == TRIPLE) {
                            panic!("{} under {p:?}: the alternative", intent.id());
                        }
                        if r.primary.id == TRIPLE {
                            assert!(!excluded.is_empty(), "{p:?}");
                            assert_eq!(*intent, Intent::AgreeKey);
                            answered += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(answered > 0, !cfg!(ic_approved_only));
    }

    /// HQC, FrodoKEM and FN-DSA are planned and Classic McEliece is refused.
    /// None is ever an answer: not as the primary, not as the alternative,
    /// and not as the algorithm `KnownButUnavailable` tells a caller to get
    /// elsewhere, whatever the policy and whatever it excludes. The policies
    /// that exclude every implemented family are the ones where one of them
    /// would otherwise be the only thing left.
    #[test]
    fn unbuilt_post_quantum_schemes_are_never_an_answer() {
        const UNBUILT: [&str; 3] = ["hqc", "fn-dsa", "classic-mceliece"];
        use Assumption::*;
        let lattices = Assumptions::EMPTY.with(ModuleLwe).with(ModuleSis);
        let classical = Assumptions::EMPTY
            .with(Rsa)
            .with(EcDiscreteLog)
            .with(FfDiscreteLog);
        let hashes = Assumptions::EMPTY.with(Sha2).with(Keccak);
        let mut exclusions = std::vec![
            Assumptions::EMPTY,
            lattices,
            lattices.union(classical),
            lattices.union(classical).union(hashes),
        ];
        exclusions.extend(Assumption::ALL.iter().map(|a| Assumptions::EMPTY.with(*a)));
        let bases = [
            Policy::DEFAULT,
            Policy::DEFAULT.compat(),
            Policy::FIPS_APPROVED,
            Policy::POST_QUANTUM,
            Policy::POST_QUANTUM.compat(),
        ];
        for base in bases {
            for excluded in &exclusions {
                let p = Policy {
                    excluded: *excluded,
                    ..base
                };
                for intent in Intent::ALL {
                    match recommend(*intent, p) {
                        Ok(r) => {
                            let picked = [Some(r.primary), r.alternative];
                            for e in picked.into_iter().flatten() {
                                assert!(!UNBUILT.contains(&e.id), "{}: {}", intent.id(), e.id);
                            }
                        }
                        Err(NoRecommendation::KnownButUnavailable { id }) => {
                            assert!(
                                !UNBUILT.contains(&id),
                                "{}: told to obtain {id}",
                                intent.id()
                            );
                        }
                        Err(NoRecommendation::NothingSatisfiesPolicy) => {}
                    }
                }
            }
        }
        // The case that matters: post-quantum key agreement with every
        // implemented family excluded matches HQC, FrodoKEM and Classic
        // McEliece by class, purpose and strength, and is still declined.
        let p = Policy {
            excluded: lattices.union(classical),
            ..Policy::POST_QUANTUM
        };
        assert!(Query::new()
            .purpose(Purpose::KeyEstablishment)
            .min_quantum_bits(p.min_quantum_bits)
            .excluding(p.excluded)
            .run()
            .any(|e| e.id == "hqc"));
        assert_eq!(
            recommend(Intent::AgreeKey, p).unwrap_err(),
            NoRecommendation::NothingSatisfiesPolicy
        );
    }

    /// FrodoKEM, every one of its twelve sets, is implemented but belongs
    /// only in a hybrid, so no set is ever an answer: not the primary, not the
    /// alternative, not the algorithm to obtain elsewhere, under any intent,
    /// any policy (FIPS or not, either ranking, any AES-hardware setting, any
    /// quantum floor) and any exclusion. With Module-LWE excluded it is the
    /// only implemented post-quantum KEM left, and the answer is still
    /// `NothingSatisfiesPolicy`.
    #[test]
    fn frodokem_is_never_recommended() {
        // Every FrodoKEM set is filtered, not only the ones named when the
        // list was written: a set added to the registry and not to the list
        // would otherwise be recommendable, FrodoKEM-640 among them.
        let family: std::vec::Vec<&str> = crate::REGISTRY
            .iter()
            .filter(|e| e.family == "FrodoKEM")
            .map(|e| e.id)
            .collect();
        assert_eq!(family.len(), 12, "{family:?}");
        for id in &family {
            assert!(
                NEVER_STANDALONE.contains(id),
                "{id} is not in NEVER_STANDALONE"
            );
        }
        assert_eq!(NEVER_STANDALONE.len(), family.len());

        use Assumption::*;
        let lattices = Assumptions::EMPTY.with(ModuleLwe).with(ModuleSis);
        let classical = Assumptions::EMPTY
            .with(Rsa)
            .with(EcDiscreteLog)
            .with(FfDiscreteLog);
        let mut exclusions = std::vec![
            Assumptions::EMPTY,
            lattices,
            lattices.union(classical),
            Assumptions::EMPTY.with(ModuleLwe).union(classical),
        ];
        exclusions.extend(Assumption::ALL.iter().map(|a| Assumptions::EMPTY.with(*a)));
        let mut bases = std::vec::Vec::new();
        for base in [
            Policy::DEFAULT,
            Policy::FIPS_APPROVED,
            Policy::CNSA,
            Policy::POST_QUANTUM,
        ] {
            for p in [base, base.compat()] {
                for aes_hardware in [false, true] {
                    for min_quantum_bits in [0, 128, 192, 256] {
                        bases.push(Policy {
                            aes_hardware,
                            min_quantum_bits,
                            ..p
                        });
                    }
                }
            }
        }
        let mut answered = 0;
        for base in &bases {
            for excluded in &exclusions {
                let p = Policy {
                    excluded: *excluded,
                    ..*base
                };
                for intent in Intent::ALL {
                    match recommend(*intent, p) {
                        Ok(r) => {
                            answered += 1;
                            for e in [Some(r.primary), r.alternative].into_iter().flatten() {
                                assert!(
                                    !NEVER_STANDALONE.contains(&e.id),
                                    "{} under {p:?}: {}",
                                    intent.id(),
                                    e.id
                                );
                            }
                        }
                        Err(NoRecommendation::KnownButUnavailable { id }) => assert!(
                            !NEVER_STANDALONE.contains(&id),
                            "{}: told to obtain {id}",
                            intent.id()
                        ),
                        Err(NoRecommendation::NothingSatisfiesPolicy) => {}
                    }
                }
            }
        }
        assert!(answered > 0, "the loop exercised nothing");

        // The case that matters. Without the filter, FrodoKEM matches post-
        // quantum key agreement with Module-LWE excluded by class, purpose,
        // strength and status (in a build that has it); with it, nothing does.
        let p = Policy {
            excluded: Assumptions::EMPTY.with(ModuleLwe),
            ..Policy::POST_QUANTUM
        };
        let unfiltered = Query::new()
            .purpose(Purpose::KeyEstablishment)
            .class(Class::Kem)
            .min_quantum_bits(p.min_quantum_bits)
            .excluding(p.excluded)
            .available_only();
        if !cfg!(ic_approved_only) {
            for id in NEVER_STANDALONE {
                assert!(unfiltered.run().any(|e| e.id == *id), "{id} should match");
            }
        }
        // With the filter, only the hybrid that carries FrodoKEM matches, and
        // it is what both rankings answer (in a build that has it).
        let filtered: std::vec::Vec<&str> =
            unfiltered.standalone_only().run().map(|e| e.id).collect();
        if cfg!(ic_approved_only) {
            assert!(filtered.is_empty(), "{filtered:?}");
        } else {
            assert_eq!(filtered, [TRIPLE]);
        }
        for policy in [p, p.compat()] {
            let got = recommend(Intent::AgreeKey, policy).map(|r| r.primary.id);
            if cfg!(ic_approved_only) {
                assert_eq!(got, Err(NoRecommendation::NothingSatisfiesPolicy));
            } else {
                assert_eq!(got, Ok(TRIPLE));
            }
        }
    }

    /// `POST_QUANTUM`, except in an approved-only build. There the CNSA 2.0
    /// ranking answers neither key agreement nor signing at a quantum floor:
    /// no hybrid is in the build, it answers with no lattice half alone, and
    /// P-384, its approved answer, is not quantum-safe. So the exclusion is
    /// tested on the compat ranking, which names ML-KEM-1024 and ML-DSA-87
    /// with the rule to pair them.
    fn post_quantum_with_an_answer() -> Policy {
        if cfg!(ic_approved_only) {
            assert_eq!(
                recommend(Intent::AgreeKey, Policy::POST_QUANTUM).unwrap_err(),
                NoRecommendation::NothingSatisfiesPolicy
            );
            assert_eq!(
                recommend(Intent::SignData, Policy::POST_QUANTUM).unwrap_err(),
                NoRecommendation::NothingSatisfiesPolicy
            );
            Policy::POST_QUANTUM.compat()
        } else {
            Policy::POST_QUANTUM
        }
    }

    /// Hash-based signatures rest on neither lattice assumption.
    #[test]
    fn post_quantum_signing_without_the_lattice_assumptions_is_hash_based() {
        let p = post_quantum_with_an_answer()
            .without(Assumption::ModuleLwe)
            .without(Assumption::ModuleSis);
        let r = recommend(Intent::SignData, p).unwrap();
        let excluded = p.excluded;
        assert!(
            r.primary.id.starts_with("slh-dsa") || r.primary.id.starts_with("lms"),
            "{}",
            r.primary.id
        );
        assert!(!rests_on_any(r.primary.id, excluded));
        if let Some(a) = r.alternative {
            assert!(!rests_on_any(a.id, excluded), "{}", a.id);
        }
        // What it would have chosen is listed, with the assumption named.
        let ml = r
            .rejected()
            .find(|x| x.id.starts_with("ml-dsa"))
            .expect("an ML-DSA entry is listed as rejected");
        assert!(
            ml.reason.contains("module-lwe") || ml.reason.contains("module-sis"),
            "{}",
            ml.reason
        );
        // And with only one of the two excluded, ML-DSA is still out.
        let p = Policy::POST_QUANTUM.without(Assumption::ModuleSis);
        if let Ok(r) = recommend(Intent::SignData, p) {
            assert!(!r.primary.id.starts_with("ml-dsa"), "{}", r.primary.id);
        }
    }

    /// Encryption to a public key with an assumption excluded. HPKE with
    /// MLKEM1024-P384 and with X-Wing are built on both their halves, so with
    /// either excluded neither stands, and the answer is a refusal: never HPKE
    /// with ML-KEM-1024 alone, which does stand with the curves excluded and
    /// which `fallback` would have named. Under compat with Module-LWE
    /// excluded the DHKEM suite answers, as key agreement's compat answer is
    /// X25519, and the hybrid is named with the assumption it fell to.
    #[test]
    fn encrypt_to_public_key_never_falls_back_to_a_lattice_alone() {
        let to_pk = Intent::EncryptToPublicKey;
        for base in [
            Policy::DEFAULT,
            Policy::POST_QUANTUM,
            Policy::DEFAULT.compat(),
            Policy::POST_QUANTUM.compat(),
        ] {
            for a in Assumption::ALL {
                let p = base.without(*a);
                match recommend(to_pk, p) {
                    Ok(r) => {
                        for e in [Some(r.primary), r.alternative].into_iter().flatten() {
                            for lattice_only in
                                ["hpke-ml-kem-1024", "hpke-ml-kem-768", "hpke-ml-kem-512"]
                            {
                                assert_ne!(e.id, lattice_only, "{} under {p:?}", a.id());
                            }
                        }
                    }
                    Err(NoRecommendation::KnownButUnavailable { id }) => {
                        panic!("{} names {id} to obtain elsewhere", a.id())
                    }
                    Err(NoRecommendation::NothingSatisfiesPolicy) => {}
                }
            }
        }
        if cfg!(ic_approved_only) {
            return;
        }
        // The case the refusal is for: the lattice-alone suites stand.
        let no_curves = Policy::DEFAULT.without(Assumption::EcDiscreteLog);
        for lattice_only in ["hpke-ml-kem-1024", "hpke-ml-kem-768", "hpke-ml-kem-512"] {
            assert_eq!(stands(lattice_only, no_curves.excluded), Some(true));
        }
        for p in [
            no_curves,
            Policy::POST_QUANTUM
                .compat()
                .without(Assumption::EcDiscreteLog),
            Policy::DEFAULT.without(Assumption::ModuleLwe),
            Policy::POST_QUANTUM.without(Assumption::ModuleLwe),
        ] {
            assert_eq!(
                recommend(to_pk, p).unwrap_err(),
                NoRecommendation::NothingSatisfiesPolicy,
                "{p:?}"
            );
        }
        let r = recommend(
            to_pk,
            Policy::DEFAULT.compat().without(Assumption::ModuleLwe),
        )
        .unwrap();
        assert_eq!(r.primary.id, "hpke-x25519-sha256");
        let hybrid = r
            .rejected()
            .find(|x| x.id == "hpke-mlkem1024-p384")
            .expect("the hybrid is named");
        assert!(hybrid.reason.contains("module-lwe"), "{}", hybrid.reason);
    }

    /// No recommendation, primary or alternative, falls to an excluded
    /// assumption, whichever one is excluded and whatever the intent: it
    /// rests on none of them, or it is a hybrid that stands without them
    /// ([`stands`]: at least two components standing, one quantum-safe where
    /// the hybrid claims quantum strength). The second clause is new with
    /// the hybrid semantics; before them, no hybrid could rest on an excluded
    /// assumption and stand.
    #[test]
    fn nothing_recommended_rests_on_an_excluded_assumption() {
        let bases = [Policy::DEFAULT, Policy::FIPS_APPROVED, Policy::POST_QUANTUM];
        for base in bases {
            for a in Assumption::ALL {
                let p = base.without(*a);
                for intent in Intent::ALL {
                    if let Ok(r) = recommend(*intent, p) {
                        for (what, e) in
                            [("primary", Some(r.primary)), ("alternative", r.alternative)]
                        {
                            let Some(e) = e else { continue };
                            assert!(
                                !rests_on_any(e.id, p.excluded)
                                    || (crate::components(e.id).next().is_some()
                                        && stands(e.id, p.excluded) == Some(true)),
                                "{} / {}: {what} {} rests on it",
                                intent.id(),
                                a.id(),
                                e.id
                            );
                        }
                    }
                }
            }
        }
    }

    /// Excluding what the answer does not rest on changes nothing.
    #[test]
    fn classical_encryption_without_lattice_assumptions_is_unchanged() {
        let p = Policy::DEFAULT
            .without(Assumption::ModuleLwe)
            .without(Assumption::ModuleSis);
        for base in [Policy::DEFAULT, Policy::FIPS_APPROVED] {
            let with = recommend(
                Intent::EncryptMessage,
                Policy {
                    excluded: p.excluded,
                    ..base
                },
            )
            .unwrap();
            let without = recommend(Intent::EncryptMessage, base).unwrap();
            assert_eq!(with.primary.id, without.primary.id);
            assert_eq!(
                with.alternative.map(|e| e.id),
                without.alternative.map(|e| e.id)
            );
            assert_eq!(
                with.rejected().map(|r| r.id).collect::<Vec<_>>(),
                without.rejected().map(|r| r.id).collect::<Vec<_>>()
            );
        }
    }

    /// Excluding what the primary rests on moves the answer, and says why.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn an_excluded_primary_is_listed_with_its_assumption() {
        let p = Policy::DEFAULT.without(Assumption::ChaCha);
        let r = recommend(Intent::EncryptMessage, p).unwrap();
        assert_ne!(r.primary.id, "chacha20-poly1305");
        let c = r
            .rejected()
            .find(|x| x.id == "chacha20-poly1305")
            .expect("chacha20-poly1305 is listed as rejected");
        assert!(c.reason.contains("chacha"), "{}", c.reason);
    }

    /// With one-way functions excluded, no answer, alternative or
    /// unavailable name rests on any assumption. Every computational
    /// primitive falls, so most intents have nothing, and the one-time pad
    /// and the Wegman-Carter MAC are never named: they require offline provisioning and are not
    /// FIPS approved, which `suitable_elsewhere` requires. The one answer is
    /// Poly1305, which rests on nothing, for authenticating a message under
    /// the rankings before CNSA 2.0, whose generic fallback reaches it,
    /// outside FIPS and with no quantum floor; the CNSA 2.0
    /// ranking answers only from the profile's HMACs, and refuses.
    #[test]
    fn without_one_way_functions_no_computational_primitive_is_an_answer() {
        use Assumption::OneWayFunctions;
        let mut answered = 0;
        for named in [
            Policy::DEFAULT,
            Policy::FIPS_APPROVED,
            Policy::CNSA,
            Policy::POST_QUANTUM,
        ] {
            for aes_hardware in [false, true] {
                for p in [named, named.compat()] {
                    let p = Policy { aes_hardware, ..p }.without(OneWayFunctions);
                    for intent in Intent::ALL {
                        let poly1305 = *intent == Intent::AuthenticateMessage
                            && p.prefer == Preference::Compat
                            && !p.require_fips
                            && !cfg!(ic_approved_only)
                            && p.min_quantum_bits == 0;
                        match recommend(*intent, p) {
                            Ok(r) => {
                                assert!(poly1305, "{} under {p:?}: {}", intent.id(), r.primary.id);
                                assert_eq!(r.primary.id, "poly1305");
                                assert_eq!(rests_on(r.primary.id), Some(Assumptions::EMPTY));
                                assert!(r.alternative.is_none());
                                assert_eq!(r.strength, r.primary.strength);
                                assert!(r.must_observe.iter().any(|c| {
                                    c.id == "poly1305-physical-entropy-without-one-way-functions"
                                }));
                                // What the unexcluded ranking chose is named,
                                // with the assumption it fell to.
                                let hmac = r
                                    .rejected()
                                    .find(|x| x.id == "hmac-sha2-256")
                                    .expect("HMAC-SHA-256 is listed as rejected");
                                assert!(
                                    hmac.reason.contains("one-way-functions"),
                                    "{}",
                                    hmac.reason
                                );
                                answered += 1;
                            }
                            Err(NoRecommendation::KnownButUnavailable { id }) => {
                                panic!("{} under {p:?} names {id}", intent.id())
                            }
                            Err(NoRecommendation::NothingSatisfiesPolicy) => {
                                assert!(!poly1305, "{} under {p:?}", intent.id());
                            }
                        }
                    }
                }
            }
        }
        // The default policy under the old rankings, with and without AES
        // hardware: of the policies tried, the only ones that are neither
        // FIPS nor post-quantum.
        let expected = if cfg!(ic_approved_only) { 0 } else { 2 };
        assert_eq!(answered, expected);
        // With nothing excluded, neither information-theoretic entry is ever
        // named, as the primary, the alternative or the one to get elsewhere.
        for named in [
            Policy::DEFAULT,
            Policy::FIPS_APPROVED,
            Policy::CNSA,
            Policy::POST_QUANTUM,
        ] {
            for p in [named, named.compat()] {
                for intent in Intent::ALL {
                    let named: Vec<&str> = match recommend(*intent, p) {
                        Ok(r) => [Some(r.primary), r.alternative]
                            .into_iter()
                            .flatten()
                            .map(|e| e.id)
                            .collect(),
                        Err(NoRecommendation::KnownButUnavailable { id }) => vec![id],
                        Err(NoRecommendation::NothingSatisfiesPolicy) => vec![],
                    };
                    for id in ["one-time-pad", "wegman-carter-mac"] {
                        assert!(!named.contains(&id), "{} under {p:?}", intent.id());
                    }
                }
            }
        }
    }
}
