//! A host restricted to information-theoretic operation can still come up.
//!
//! In a file of its own because it is a process of its own: the restriction
//! is global and cannot be lifted, so applying it anywhere else would refuse
//! every computational test that ran afterwards.
//!
//! The restriction's documentation asks a host to apply it on every restart,
//! which is before `initialize`. The computational self-tests refuse under it,
//! and `initialize` used to count that refusal as a failure and latch the
//! error state, which then shut the offline channel down as well.

#![cfg(all(ic_experimental, not(ic_approved_only)))]

use ic_core::its::{extract, Evidence};
use ic_core::module;
use ic_core::{ErrorKind, Zeroizing};

#[test]
fn a_restricted_module_initializes_and_keeps_its_offline_channel() {
    module::restrict_to_information_theoretic();

    let report = ic_fips::initialize().expect("a restricted module comes up");
    assert_eq!(
        report.failed,
        0,
        "{:?}",
        report.failures().collect::<Vec<_>>()
    );
    assert!(!module::in_error_state());

    // The information-theoretic self-tests ran and passed; the others were
    // skipped, not counted as passes.
    for id in ["one-time-pad", "wegman-carter-mac", "toeplitz-extractor"] {
        let outcome = report.outcomes.iter().find(|o| o.algorithm == id).unwrap();
        assert!(outcome.passed, "{id}");
    }
    assert!(report.skipped > 0);
    assert_eq!(
        report.passed + report.failed + report.skipped,
        report.outcomes.len()
    );

    // The offline extractor still works.
    let mut input = [0x5au8; 64];
    let seed = [0xa5u8; 64 + 4];
    let mut out = Zeroizing::new([0u8; 4]);
    let evidence = Evidence {
        source: 1,
        batch: 1,
        min_bits: 8 * 4 + 256,
    };
    extract(&mut input, &seed, evidence, &mut out).unwrap();

    // Computational services stay refused.
    let refused = ic_fips::check("sha2-256").unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::AssumptionDisabled);
}
