//! With nothing excluded, `recommend` answers exactly as it did before
//! hybrids were modelled as alternatives for security.
//!
//! The answers in `recommend_unchanged.txt` (and, for `--cfg
//! ic_approved_only`, `recommend_unchanged_approved_only.txt`) were recorded
//! from commit 975fc80, before `Relation::Combines` and
//! `assumptions::stands` existed: every intent, under every policy in the grid
//! below, which contains every `Policy` constant and its `compat` form. They
//! are what changing the semantics for excluded assumptions must not touch,
//! and they are not to be regenerated to make this test pass: a difference is
//! a changed answer, and the commit that makes one has to say so. An intent
//! added later has its answers appended by the commit that adds it, under a
//! comment saying so, and they are held from then on like the rest.

use ic_ontology::select::{recommend, Intent, NoRecommendation, Policy, Preference};
use ic_ontology::Assumptions;

const SNAPSHOT: &str = if cfg!(ic_approved_only) {
    include_str!("recommend_unchanged_approved_only.txt")
} else {
    include_str!("recommend_unchanged.txt")
};

const CLASSICAL: [u16; 5] = [0, 112, 128, 192, 256];
const QUANTUM: [u16; 4] = [0, 128, 192, 256];
const RANKINGS: [(bool, Preference); 4] = [
    (false, Preference::Cnsa2),
    (true, Preference::Cnsa2),
    (false, Preference::Compat),
    (true, Preference::Compat),
];

fn outcome(intent: Intent, policy: Policy) -> String {
    match recommend(intent, policy) {
        Ok(r) => format!(
            "ok {} {}",
            r.primary.id,
            r.alternative.map_or("-", |a| a.id)
        ),
        Err(NoRecommendation::KnownButUnavailable { id }) => format!("unavailable {id}"),
        Err(NoRecommendation::NothingSatisfiesPolicy) => "nothing".into(),
    }
}

#[test]
fn every_answer_with_nothing_excluded_is_unchanged() {
    let mut outcomes = Vec::new();
    let mut checked = 0;
    for line in SNAPSHOT.lines() {
        let mut f = line.split(' ');
        match f.next() {
            Some("o") => {
                let i: usize = f.next().unwrap().parse().unwrap();
                assert_eq!(i, outcomes.len(), "outcome indices out of order");
                outcomes.push(f.collect::<Vec<_>>().join(" "));
            }
            Some("a") => {
                let intent = Intent::from_id(f.next().unwrap()).expect("a known intent");
                let require_fips = f.next() == Some("1");
                let min_classical_bits: u16 = f.next().unwrap().parse().unwrap();
                let want: Vec<usize> = f.map(|x| x.parse().unwrap()).collect();
                assert_eq!(want.len(), QUANTUM.len() * RANKINGS.len());
                let mut want = want.iter();
                for min_quantum_bits in QUANTUM {
                    for (aes_hardware, prefer) in RANKINGS {
                        let policy = Policy {
                            require_fips,
                            min_classical_bits,
                            min_quantum_bits,
                            aes_hardware,
                            excluded: Assumptions::EMPTY,
                            prefer,
                        };
                        let expected = &outcomes[*want.next().unwrap()];
                        assert_eq!(
                            &outcome(intent, policy),
                            expected,
                            "{} under {policy:?}",
                            intent.id()
                        );
                        checked += 1;
                    }
                }
            }
            _ => assert!(line.starts_with('#') || line.is_empty(), "{line}"),
        }
    }
    // Every intent, both FIPS settings, every point of the grid.
    assert_eq!(
        checked,
        Intent::ALL.len() * 2 * CLASSICAL.len() * QUANTUM.len() * RANKINGS.len()
    );
    // The named policies are points of the grid, so they were checked too.
    for p in [
        Policy::DEFAULT,
        Policy::FIPS_APPROVED,
        Policy::CNSA,
        Policy::POST_QUANTUM,
        Policy::detected(),
        Policy::detected_fips(),
    ] {
        for p in [p, p.compat()] {
            assert!(p.excluded.is_empty());
            assert!(CLASSICAL.contains(&p.min_classical_bits), "{p:?}");
            assert!(QUANTUM.contains(&p.min_quantum_bits), "{p:?}");
        }
    }
}
