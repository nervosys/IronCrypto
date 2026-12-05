//! Disabling `one-way-functions` at run time refuses every computational
//! primitive and every hybrid, and leaves what rests on no hardness
//! assumption.
//!
//! `ic_fips::disable_assumption` is process-global and one-way, so this file
//! is a process of its own and has one test. The module is never initialized,
//! as in `assumption_agility_outside_fips.rs`: the facade's
//! `assumption_allowed` and `recommend` must follow the switch without it.

#![cfg(not(ic_approved_only))]

use ironcrypto::core_types::ErrorKind;
use ironcrypto::fips::{check_assumptions, disable_assumption, Assumption};
use ironcrypto::ontology::select::NoRecommendation;
use ironcrypto::{assumption_allowed, recommend, Intent, Policy};

#[test]
fn disabling_one_way_functions_leaves_only_the_unconditional() {
    for id in ["aes-256-gcm", "sha2-384", "mlkem1024-p384", "shamir-gf256"] {
        assert!(assumption_allowed(id), "{id}");
    }

    disable_assumption(Assumption::OneWayFunctions);

    // Symmetric, hash-based, lattice, curve and hybrid alike: each rests on a
    // hardness assumption, and every one of those implies one-way functions.
    for id in [
        "aes-256-gcm",
        "chacha20-poly1305",
        "sha2-384",
        "sha3-256",
        "hmac-sha2-384",
        "hkdf-sha2-384",
        "hmac-drbg-sha2-512",
        "pbkdf2-hmac-sha2-512",
        "slh-dsa",
        "ml-kem-1024",
        "ecdh-p384",
        "mlkem1024-p384",
        "mlkem1024-frodokem1344-ecdh-p384",
        "mldsa87-ecdsa-p384-sha512",
    ] {
        assert!(!assumption_allowed(id), "{id}");
        assert_eq!(
            check_assumptions(id).unwrap_err().kind(),
            ErrorKind::AssumptionDisabled,
            "{id}"
        );
    }
    // Information-theoretic: Shamir's scheme and Poly1305 with a one-time
    // key stand.
    for id in ["shamir-gf256", "poly1305"] {
        assert!(assumption_allowed(id), "{id}");
        check_assumptions(id).unwrap();
    }
    // The CNSA 2.0 ranking answers no intent; nothing is named to obtain
    // elsewhere either.
    for intent in Intent::ALL {
        assert!(
            matches!(
                recommend(*intent, Policy::DEFAULT),
                Err(NoRecommendation::NothingSatisfiesPolicy)
            ),
            "{}",
            intent.id()
        );
    }
}
