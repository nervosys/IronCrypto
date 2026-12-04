//! A disabled assumption is honoured by the facade outside FIPS mode.
//!
//! `ic_fips::disable_assumption` is process-global and one-way, so this file
//! is a process of its own and has one test. The module is never initialized:
//! `ic_fips::check` refuses everything in that state, so a caller outside
//! FIPS mode asks `ironcrypto::assumption_allowed` and `ironcrypto::recommend`
//! instead, and they must follow the switch.

#![cfg(not(ic_approved_only))]

use ironcrypto::core_types::ErrorKind;
use ironcrypto::fips::{check_assumptions, disable_assumption, state, Assumption, State};
use ironcrypto::{assumption_allowed, recommend, Intent, Policy};

#[test]
fn the_facade_follows_a_disabled_assumption_without_the_module() {
    assert!(!matches!(state(), State::Operational(_)));
    for id in ["ml-kem-1024", "mlkem1024-p384", "mldsa87-ecdsa-p384-sha512"] {
        assert!(assumption_allowed(id), "{id}");
    }
    assert_eq!(
        recommend(Intent::AgreeKey, Policy::POST_QUANTUM)
            .unwrap()
            .primary
            .id,
        "mlkem1024-p384"
    );

    disable_assumption(Assumption::ModuleLwe);

    // The query and the recommendation both follow it, a hybrid with its
    // lattice half, and neither needs the module to be operational.
    for id in [
        "ml-kem-1024",
        "mlkem1024-p384",
        "x-wing",
        "mldsa87-ecdsa-p384-sha512",
    ] {
        assert!(!assumption_allowed(id), "{id}");
        assert_eq!(
            check_assumptions(id).unwrap_err().kind(),
            ErrorKind::AssumptionDisabled,
            "{id}"
        );
    }
    for id in ["ecdh-p384", "ecdsa-p384-sha384", "sha2-384", "slh-dsa"] {
        assert!(assumption_allowed(id), "{id}");
    }
    assert!(recommend(Intent::AgreeKey, Policy::POST_QUANTUM).is_err());
    let sign = recommend(Intent::SignData, Policy::POST_QUANTUM).unwrap();
    assert!(assumption_allowed(sign.primary.id), "{}", sign.primary.id);
    assert!(
        sign.primary.id.starts_with("slh-dsa"),
        "{}",
        sign.primary.id
    );
    // The CNSA 2.0 default has no hybrid key agreement left, and does not
    // fall back to a classical curve alone.
    assert!(recommend(Intent::AgreeKey, Policy::DEFAULT).is_err());
    // Classical answers under compat are untouched.
    let classical = recommend(Intent::AgreeKey, Policy::DEFAULT.compat()).unwrap();
    assert!(assumption_allowed(classical.primary.id));
    // Still not operational: nothing above initialized the module.
    assert!(!matches!(state(), State::Operational(_)));
}
