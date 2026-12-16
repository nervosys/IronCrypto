//! # ic-ontology — the machine-readable cryptographic ontology
//!
//! This crate is what makes IronCrypto *agentic-first*. A conventional
//! crypto library documents itself for humans: prose, examples, a changelog.
//! An agent has to guess which primitive fits its task, guess whether its
//! deployment allows it, and guess what will go wrong. Each guess is a chance
//! to ship something broken.
//!
//! The ontology replaces those guesses with data:
//!
//! * **[`registry`]** — every algorithm, described in closed vocabulary terms:
//!   class, purpose, strength against classical *and* quantum adversaries,
//!   FIPS standing, standards, parameter bounds, usage constraints with
//!   severities, relations to other algorithms, and the exact Rust path to
//!   call.
//! * **[`Query`]** — filter by what the task needs, not by name.
//! * **[`select`]** — go straight from an [`Intent`] and a [`Policy`] to a
//!   [`Recommendation`] carrying the choice, the reasoning, the rejected
//!   alternatives, and the rules the caller must honour.
//! * **[`export`]** — emit the whole thing as JSON, JSON-LD, Turtle, or JSON
//!   Schema for tools that do not speak Rust.
//!
//! ## The property that matters most
//!
//! The registry describes algorithms this library does **not** implement, and
//! declines rather than substituting something weaker. Asked for a policy
//! nothing here satisfies, an agent gets a refusal instead of the nearest
//! plausible answer:
//!
//! ```
//! use ic_ontology::select::{recommend, Intent, NoRecommendation, Policy};
//!
//! // No hash offers this much quantum resistance, so the answer is "nothing",
//! // not "the strongest one available".
//! let outcome = recommend(
//!     Intent::HashData,
//!     Policy { min_classical_bits: 0, min_quantum_bits: 512, ..Policy::DEFAULT },
//! );
//! assert_eq!(outcome.unwrap_err(), NoRecommendation::NothingSatisfiesPolicy);
//! ```
//!
//! An honest "no" is worth more to an autonomous caller than a plausible
//! "yes".
//!
//! This example used to be post-quantum key agreement, which returned
//! [`select::NoRecommendation::KnownButUnavailable`] because ML-KEM-768 was
//! implemented but not checked against anyone else's values. It is checked
//! against NIST's ACVP vectors now, so that call succeeds and the example had
//! to move to a policy that still has no answer.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

#[cfg(feature = "std")]
extern crate std;

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

pub mod assumptions;
pub mod profile;
pub mod query;
pub mod registry;
pub mod rules;
pub mod select;
pub mod standards;
pub mod types;

#[cfg(feature = "std")]
pub mod export;
pub mod frameworks;

pub mod runtime;

pub use assumptions::{
    affected_by, components, rests_on, stands, strength_under, survives, Assumption, Assumptions,
    Finding,
};
pub use query::{all, get, related, Query};
pub use registry::REGISTRY;
pub use rules::{Rule, RULES};
pub use select::{recommend, Intent, NoRecommendation, Policy, Preference, Recommendation};
pub use types::{
    Class, Constraint, Edge, Entry, FipsStatus, ImplStatus, Param, Performance, Purpose, Relation,
    Severity, Strength, Unit,
};

/// The ontology's schema version.
///
/// Bumped when the vocabulary changes shape, independently of the library
/// version, so a consumer can tell whether its parser still applies.
pub const ONTOLOGY_VERSION: &str = "1.0";

/// The error catalog, mirroring [`ic_core::ErrorKind`].
///
/// Exposed here so an agent can learn the full failure vocabulary — and each
/// kind's recovery semantics — without triggering the errors first.
pub mod errors {
    use ic_core::ErrorKind;

    /// A described error kind.
    #[derive(Debug, Clone, Copy)]
    pub struct ErrorDoc {
        /// Stable identifier, matching [`ic_core::ErrorKind::id`].
        pub id: &'static str,
        /// What the failure means.
        pub meaning: &'static str,
        /// What the caller should do about it.
        pub recovery: &'static str,
        /// Whether retrying the identical call could succeed.
        pub retryable: bool,
        /// Whether changing the inputs could succeed.
        pub caller_correctable: bool,
    }

    const KINDS: &[(ErrorKind, &str, &str)] = &[
        (
            ErrorKind::InvalidLength,
            "A buffer was the wrong size for the algorithm's contract.",
            "Read the parameter bounds from the ontology entry and resize the buffer.",
        ),
        (
            ErrorKind::InvalidParameter,
            "A key, nonce, or parameter was structurally unacceptable.",
            "Check the entry's parameters and constraints; do not retry unchanged.",
        ),
        (
            ErrorKind::AuthenticationFailed,
            "A MAC, AEAD tag, or signature did not verify.",
            "Treat the data as hostile. Do not use any plaintext produced alongside it, and do not \
             report which byte differed.",
        ),
        (
            ErrorKind::Unsupported,
            "The algorithm is described by the ontology but not implemented in this build.",
            "Query the ontology for an available alternative, or obtain the algorithm elsewhere.",
        ),
        (
            ErrorKind::NotApprovedInFipsMode,
            "The operation is not permitted while the module is in approved mode.",
            "Select an approved algorithm, or leave approved mode deliberately and record that \
             decision.",
        ),
        (
            ErrorKind::SelfTestFailed,
            "A known-answer test failed; the module has entered its error state.",
            "Do not retry. The binary is corrupt or the build is broken; stop and investigate.",
        ),
        (
            ErrorKind::ModuleErrorState,
            "The module is latched in its error state and refuses all service.",
            "Restart the process. A latched error state is not clearable at runtime by design.",
        ),
        (
            ErrorKind::EntropyFailure,
            "The entropy source failed or was unavailable.",
            "Retry; if it persists, seed the DRBG from a source you supply.",
        ),
        (
            ErrorKind::CounterExhausted,
            "A DRBG reseed interval, GCM invocation limit, or sequence number ran out.",
            "Reseed or rekey. Continuing past the limit voids the security claim.",
        ),
        (
            ErrorKind::MalformedEncoding,
            "Input could not be decoded, or was encoded non-canonically.",
            "Fix the encoding. A non-canonical encoding is often an attack, not a bug.",
        ),
        (
            ErrorKind::ProviderUnavailable,
            "Whatever holds the key -- a token, a TPM, a key service -- could not be reached or \
             could not answer. The inputs were not at fault.",
            "Retry, with a delay and a limit. If it persists, the device or the service needs \
             attention; changing the inputs will not help.",
        ),
        (
            ErrorKind::ProviderRefused,
            "Whatever holds the key answered, and refused: a PIN expired or locked, a policy, a \
             missing permission. The inputs were not at fault.",
            "Do not retry: a repeated attempt can lock a token. Report it to whoever administers \
             the key.",
        ),
        (
            ErrorKind::AssumptionDisabled,
            "The algorithm rests on a hardness assumption the operator disabled at run time with \
             ic_fips::disable_assumption. A hybrid that rests on it is refused too, unless at \
             least two of its components stand without it, one of them quantum-safe if the \
             hybrid was, and what all of them rely on, such as the combiner's hash, stands \
             (ic_ontology::stands).",
            "Choose an algorithm that does not rest on it: ask `ic recommend` with --without. The \
             switch is one-way for the life of the process.",
        ),
        (
            ErrorKind::Internal,
            "A library invariant was violated.",
            "This is a bug in IronCrypto. Report it with the context string.",
        ),
    ];

    /// Every error kind, documented.
    pub fn catalog() -> impl Iterator<Item = ErrorDoc> {
        KINDS.iter().map(|(kind, meaning, recovery)| ErrorDoc {
            id: kind.id(),
            meaning,
            recovery,
            retryable: kind.retryable(),
            caller_correctable: kind.caller_correctable(),
        })
    }

    /// Look up one error kind by identifier.
    pub fn get(id: &str) -> Option<ErrorDoc> {
        catalog().find(|d| d.id == id)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Every `ErrorKind` must be in the catalog.
        ///
        /// The test below checks the entries are unique and say something.
        /// Neither property notices an entry that is *absent*, and an
        /// undocumented error is the one case the catalog exists for: an agent
        /// that hits it gets a kind identifier and no guidance.
        ///
        /// Completeness is delegated to `ErrorKind::ALL`, because this type is
        /// `#[non_exhaustive]` and no crate but `ic-core` can match on it
        /// exhaustively. The compiler enforces the list there; this asserts the
        /// catalog covers it.
        /// A string continued across source lines without its trailing
        /// backslash keeps the newline and the next line's indentation, and an
        /// agent reads the run of spaces. It happened here once, to
        /// `AssumptionDisabled`.
        #[test]
        fn error_texts_are_single_spaced_prose() {
            for doc in catalog() {
                for text in [doc.meaning, doc.recovery] {
                    assert!(
                        !text.contains('\n') && !text.contains("  "),
                        "{}: a string lost its line continuation: {text:?}",
                        doc.id
                    );
                }
            }
        }

        #[test]
        fn every_error_kind_is_documented() {
            for kind in ErrorKind::ALL {
                assert!(
                    get(kind.id()).is_some(),
                    "{} has no catalog entry, so an agent that hits it gets an identifier and no guidance",
                    kind.id()
                );
            }
            assert_eq!(
                catalog().count(),
                ErrorKind::ALL.len(),
                "the catalog and the variant list disagree on how many kinds there are"
            );
        }

        #[test]
        fn catalog_is_complete_and_unique() {
            let docs: std::vec::Vec<_> = catalog().collect();
            assert_eq!(docs.len(), KINDS.len());
            for (i, a) in docs.iter().enumerate() {
                for b in docs.iter().skip(i + 1) {
                    assert_ne!(a.id, b.id);
                }
                assert!(!a.meaning.is_empty());
                assert!(!a.recovery.is_empty());
            }
        }

        #[test]
        fn authentication_failure_is_not_retryable_or_correctable() {
            let d = get("authentication-failed").unwrap();
            assert!(!d.retryable);
            assert!(!d.caller_correctable);
        }

        #[test]
        fn what_is_retryable_is_what_may_pass_next_time() {
            assert!(get("entropy-failure").unwrap().retryable);
            assert!(get("provider-unavailable").unwrap().retryable);
            // A refusal retried is how a token gets locked.
            assert!(!get("provider-refused").unwrap().retryable);
            assert!(!get("internal").unwrap().retryable);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_available_entry_names_a_real_module_path() {
        // The path must at least point into one of the workspace crates.
        let prefixes = [
            "ic_core::",
            "ic_hash::",
            "ic_mac::",
            "ic_cipher::",
            "ic_kdf::",
            "ic_drbg::",
            "ic_ec::",
            "ic_rsa::",
            "ic_mlkem::",
            "ic_frodokem::",
            "ic_mldsa::",
            "ic_hpke::",
            "ic_ratchet::",
            "ic_lms::",
            "ic_xmss::",
            "ic_slhdsa::",
            "ic_pkix::",
            "ic_sig::",
        ];
        for e in REGISTRY
            .iter()
            .filter(|e| matches!(e.status, ImplStatus::Available | ImplStatus::Experimental))
        {
            assert!(
                prefixes.iter().any(|p| e.rust_path.starts_with(p)),
                "{} points at {}, which is not a workspace crate",
                e.id,
                e.rust_path
            );
        }
    }

    // Checked when this compiles: an empty version is a build error, not a
    // test failure, and a test of a constant is one clippy rightly calls
    // always false.
    const _: () = assert!(!ONTOLOGY_VERSION.is_empty());
}
