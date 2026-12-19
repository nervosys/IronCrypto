//! One process per transition test. No global reset.
#![cfg(all(ic_experimental, not(ic_approved_only)))]
use ic_core::Zeroizing;
use ironcrypto::{
    its,
    ontology::{Assumption, Assumptions, Intent},
    resilience::{self, Profile},
};

#[test]
fn offline_and_lockdown_are_one_way() {
    assert!(Profile::Standard
        .choose(Intent::HashData, Assumptions::EMPTY)
        .is_ok());
    assert!(Profile::Diversified
        .choose(Intent::AgreeKey, Assumptions::EMPTY)
        .is_ok());
    assert!(Profile::Diversified
        .choose(Intent::HashData, Assumptions::EMPTY)
        .is_err());
    let failure = Assumptions::EMPTY.with(Assumption::OneWayFunctions);
    for profile in [
        Profile::Standard,
        Profile::PostQuantum,
        Profile::Diversified,
        Profile::InformationTheoretic,
        Profile::Lockdown,
    ] {
        for &intent in Intent::ALL {
            assert!(profile.choose(intent, failure).is_err());
        }
    }
    // Public fixture: the custody operation happens before the process switch.
    let mut coefficients = [7; 4];
    let mut shares = [0; 12];
    resilience::split_book(&[1, 2, 3, 4], 2, 3, &mut coefficients, &mut shares).unwrap();
    assert_eq!(coefficients, [0; 4]);
    let mut recovered = [0; 4];
    ic_cipher::shamir::combine(&[(1, &shares[..4]), (3, &shares[8..])], &mut recovered).unwrap();
    assert_eq!(recovered, [1, 2, 3, 4]);
    let mut short = [4; 3];
    assert!(resilience::split_book(&recovered, 2, 3, &mut short, &mut shares).is_err());
    assert_eq!(short, [0; 3]);
    assert_eq!(shares, [0; 12]);
    resilience::offline_only();
    assert!(ic_core::module::operational().is_err());
    assert!(ic_core::entropy::fill(&mut [0; 1]).is_err());
    assert!(!ironcrypto::assumption_allowed("aes-256-gcm"));
    assert!(ironcrypto::recommend(Intent::HashData, ironcrypto::Policy::DEFAULT).is_err());
    let evidence = its::Evidence {
        source: 1,
        batch: 1,
        min_bits: 264,
    };
    let mut out = Zeroizing::new([0; 1]);
    its::extract(&mut [1; 33], &[7; 34], evidence, &mut out).unwrap();
    resilience::lockdown();
    resilience::offline_only();
    assert!(its::extract(&mut [1; 33], &[7; 34], evidence, &mut out).is_err());
    assert_eq!(*out, [0; 1]);
}
