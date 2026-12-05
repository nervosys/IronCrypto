//! Disabling an assumption stops everything that rests on it.
//!
//! `ic_fips::disable_assumption` is process-global and one-way, so this file
//! is a process of its own, as `error_state.rs` is, and has one test: nothing
//! else may run before the switch is thrown or after it.

#![cfg(not(ic_approved_only))]

use ironcrypto::core_types::ErrorKind;
use ironcrypto::fips::{
    check, disable_assumption, disabled_assumptions, guarded, initialize, policy_with_disabled,
    ServiceIndicator,
};
use ironcrypto::ontology::select::{recommend, Intent, NoRecommendation, Policy};
use ironcrypto::ontology::{rests_on, Assumption};

#[test]
fn disabling_module_lwe_refuses_everything_that_rests_on_it() {
    initialize().unwrap();
    assert!(disabled_assumptions().is_empty());

    // Before the switch, all of them work.
    for id in [
        "ml-kem-768",
        "x-wing",
        "mlkem1024-p384",
        "mlkem1024-frodokem1344-ecdh-p384",
        "ml-dsa-65",
        "sha2-256",
        "slh-dsa",
    ] {
        check(id).unwrap_or_else(|e| panic!("{id}: {e:?}"));
    }
    let before = recommend(Intent::AgreeKey, policy_with_disabled(Policy::POST_QUANTUM)).unwrap();
    assert_eq!(before.primary.id, "mlkem1024-p384");

    disable_assumption(Assumption::ModuleLwe);
    assert!(disabled_assumptions().contains(Assumption::ModuleLwe));
    assert!(!disabled_assumptions().contains(Assumption::ModuleSis));

    // The lattice KEM, and both hybrids with it: a hybrid is refused rather
    // than quietly running on its classical half.
    for id in ["ml-kem-768", "x-wing", "mlkem1024-p384", "ml-dsa-65"] {
        let e = check(id).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AssumptionDisabled, "{id}");
        assert!(format!("{e:?}").contains("module-lwe"), "{id}: {e:?}");
        assert_eq!(
            guarded(id, || ()).unwrap_err().kind(),
            ErrorKind::AssumptionDisabled,
            "{id}"
        );
    }

    // The three-way hybrid rests on it too, but keeps FrodoKEM and P-384,
    // two parts and one of them quantum-safe, so it is allowed: a hybrid is
    // refused only when it would run on fewer than two parts, or on none
    // that is quantum-safe (ic_ontology::stands).
    check("mlkem1024-frodokem1344-ecdh-p384").unwrap();
    assert!(rests_on("mlkem1024-frodokem1344-ecdh-p384")
        .unwrap()
        .contains(Assumption::ModuleLwe));

    // What does not rest on it is untouched.
    assert_eq!(check("sha2-256").unwrap(), ServiceIndicator::Approved);
    check("slh-dsa").unwrap();
    check("x25519").unwrap();
    assert!(guarded("sha2-256", || 7).is_ok());
    assert!(!rests_on("slh-dsa").unwrap().contains(Assumption::ModuleLwe));

    // Disabling is one-way and additive: a second call does not undo the first.
    disable_assumption(Assumption::ModuleSis);
    let d = disabled_assumptions();
    assert!(d.contains(Assumption::ModuleLwe) && d.contains(Assumption::ModuleSis));
    assert_eq!(
        check("ml-kem-768").unwrap_err().kind(),
        ErrorKind::AssumptionDisabled
    );

    // Recommendations that go through the helper follow the switch. A
    // changed requirement, not a relaxed test: this asserted
    // NothingSatisfiesPolicy while every post-quantum KEM here rested on
    // Module-LWE; the three-way hybrid now answers, and is allowed.
    let agree = recommend(Intent::AgreeKey, policy_with_disabled(Policy::POST_QUANTUM)).unwrap();
    assert_eq!(agree.primary.id, "mlkem1024-frodokem1344-ecdh-p384");
    check(agree.primary.id).unwrap();
    let sign = recommend(Intent::SignData, policy_with_disabled(Policy::POST_QUANTUM)).unwrap();
    assert!(
        sign.primary.id.starts_with("slh-dsa"),
        "{}",
        sign.primary.id
    );
    check(sign.primary.id).unwrap();

    // With plain LWE disabled as well, FrodoKEM falls too: the hybrid would
    // run on P-384 alone, so it is refused, and nothing is left to answer.
    disable_assumption(Assumption::Lwe);
    let e = check("mlkem1024-frodokem1344-ecdh-p384").unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AssumptionDisabled);
    assert_eq!(
        recommend(Intent::AgreeKey, policy_with_disabled(Policy::POST_QUANTUM)).unwrap_err(),
        NoRecommendation::NothingSatisfiesPolicy
    );
}
