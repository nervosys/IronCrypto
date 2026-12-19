//! Emergency policy and side-effect-free assumption failure drills.
//! Selection never silently relaxes an operator's minimum requirements.
use ic_ontology::{assumptions, select::NoRecommendation, Assumption, Assumptions, Intent, Policy};

/// Selection profiles. The last two modes have no ordinary recommendations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// Existing default policy.
    Standard,
    /// Require post-quantum strength.
    PostQuantum,
    /// Require hybrid components with distinct non-shared assumptions.
    Diversified,
    /// Offline provisioned services only.
    InformationTheoretic,
    /// No services.
    Lockdown,
}
impl Profile {
    /// Choose the primary only. Never leak an unfiltered alternative.
    pub fn choose(
        self,
        intent: Intent,
        failed: Assumptions,
    ) -> Result<&'static ic_ontology::Entry, NoRecommendation> {
        let mut policy = match self {
            Self::Standard | Self::Diversified => Policy::DEFAULT,
            Self::PostQuantum => Policy::POST_QUANTUM,
            Self::InformationTheoretic | Self::Lockdown => {
                return Err(NoRecommendation::NothingSatisfiesPolicy)
            }
        };
        policy.excluded = failed.union(ic_fips::disabled_assumptions());
        let e = crate::recommend(intent, policy)?.primary;
        if self == Self::Diversified && !diverse(e.id, policy.excluded) {
            return Err(NoRecommendation::NothingSatisfiesPolicy);
        }
        Ok(e)
    }
}

// Distinct component assumptions do not imply mathematical independence.
// Require each surviving component to have something the other does not.
fn diverse(id: &str, failed: Assumptions) -> bool {
    let viable = || {
        assumptions::components(id)
            .filter(|name| ic_ontology::stands(name, failed) == Some(true))
            .filter_map(ic_ontology::rests_on)
            .map(|a| a.bits() & !Assumption::OneWayFunctions.bit())
    };
    viable().any(|a| viable().any(|b| a & !b != 0 && b & !a != 0))
}

/// One-way process transition. Quiesce workers and discard live contexts
/// first. Persist the operator decision separately for restart. A restricted
/// binary can be built from ic-core alone with --cfg ic_information_only.
pub fn offline_only() {
    ic_core::module::restrict_to_information_theoretic();
    ic_fips::disable_assumption(Assumption::OneWayFunctions);
}

/// Latch the existing module error state, including the offline channel.
pub fn lockdown() {
    ic_fips::enter_error_state()
}

/// Provision threshold custody of a random book **before** entering offline
/// mode. Supply exactly threshold-1 independent extracted coefficient bytes
/// per byte, from a separate batch. Protect each share against substitution.
/// All supplied coefficient bytes are wiped, including on error.
#[cfg(not(ic_approved_only))]
pub fn split_book(
    secret: &[u8],
    threshold: u8,
    count: u8,
    coefficients: &mut [u8],
    out: &mut [u8],
) -> ic_core::Result<()> {
    use ic_core::{traits::RandomSource, Result, Zeroize};
    struct Tape<'a>(&'a [u8]);
    impl RandomSource for Tape<'_> {
        fn fill(&mut self, out: &mut [u8]) -> Result<()> {
            let (bytes, rest) = self
                .0
                .split_at_checked(out.len())
                .ok_or(ic_core::err!(EntropyFailure, "coefficient tape exhausted"))?;
            out.copy_from_slice(bytes);
            self.0 = rest;
            Ok(())
        }
    }
    out.zeroize();
    let result = if threshold < 2
        || secret.len().checked_mul(usize::from(threshold - 1)) != Some(coefficients.len())
    {
        Err(ic_core::err!(InvalidLength, "wrong coefficient budget"))
    } else {
        ic_cipher::shamir::split(secret, threshold, count, &mut Tape(coefficients), out)
    };
    coefficients.zeroize();
    result
}
