//! # ic-fips — the FIPS 140-3 module boundary
//!
//! ## What this is, and what it is not
//!
//! This crate implements the *discipline* FIPS 140-3 asks for: a defined module
//! boundary, pre-operational self-tests, per-algorithm known-answer tests
//! (CASTs), a latching error state, an approved mode of operation that refuses
//! unapproved algorithms, and a service indicator that reports whether each
//! call was approved.
//!
//! **It is not a validated module.** IronCrypto holds no CMVP certificate,
//! and running [`initialize`] does not create one. Validation is a laboratory
//! process against a specific binary on specific platforms. What this crate
//! gives you is a codebase that is *shaped* for that process, and a runtime
//! that tells the truth about its own status — see
//! [`ic_ontology::runtime::has`] with `"fips-validated"`, which returns `false`
//! and will keep returning `false` until a certificate exists.
//!
//! Claiming otherwise to an auditor, a customer, or an agent would be a
//! misrepresentation, so every surface here is written to make the distinction
//! impossible to miss.
//!
//! ## Using it
//!
//! ```
//! use ic_fips::{initialize, Mode, ServiceIndicator};
//!
//! // Runs every known-answer test. Refuses service if any of them fail.
//! initialize()?;
//! ic_fips::set_mode(Mode::Approved)?;
//!
//! // Approved: AES-256-GCM is an approved security function.
//! assert_eq!(ic_fips::check("aes-256-gcm")?, ServiceIndicator::Approved);
//!
//! // Refused: ChaCha20-Poly1305 is not approved, so approved mode blocks it
//! // rather than letting it through with a warning.
//! assert!(ic_fips::check("chacha20-poly1305").is_err());
//! # Ok::<(), ic_core::Error>(())
//! ```
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// The tests allocate, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

#[cfg(not(target_has_atomic = "32"))]
use core::sync::atomic::AtomicBool;
#[cfg(target_has_atomic = "32")]
use core::sync::atomic::AtomicU32;
use core::sync::atomic::{AtomicU8, Ordering};

use ic_core::{ensure, Error, ErrorKind, Result};
use ic_ontology::select::Policy;
use ic_ontology::{FipsStatus, ImplStatus};

pub mod selftest;

/// What [`disable_assumption`] takes and [`disabled_assumptions`] returns,
/// re-exported so a caller of the agility switch needs no other crate.
pub use ic_ontology::{Assumption, Assumptions};
pub use selftest::{run_all_self_tests, SelfTestReport, TestOutcome};

// ---------------------------------------------------------------------------
// Module state machine
// ---------------------------------------------------------------------------

const STATE_UNINITIALIZED: u8 = 0;
const STATE_TESTING: u8 = 1;
const STATE_OPERATIONAL_UNRESTRICTED: u8 = 2;
const STATE_OPERATIONAL_APPROVED: u8 = 3;
const STATE_ERROR: u8 = 4;

static STATE: AtomicU8 = AtomicU8::new(STATE_UNINITIALIZED);

/// The operational state [`initialize`] leaves the module in.
const STATE_INITIAL: u8 = if cfg!(ic_approved_only) {
    STATE_OPERATIONAL_APPROVED
} else {
    STATE_OPERATIONAL_UNRESTRICTED
};

/// The module's operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Only algorithms the ontology marks as permitted in approved mode may be
    /// used. Everything else is refused.
    Approved,
    /// Every implemented algorithm is available.
    Unrestricted,
}

impl Mode {
    /// Stable identifier used in CLI and MCP output.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Unrestricted => "unrestricted",
        }
    }
}

/// The module's lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Self-tests have not run; no cryptographic service is available.
    Uninitialized,
    /// Self-tests are running.
    SelfTestInProgress,
    /// Operating normally in the given mode.
    Operational(Mode),
    /// A self-test failed. The module refuses all service until the process
    /// restarts; FIPS 140-3 requires the error state to latch.
    Error,
}

impl State {
    /// Stable identifier used in CLI and MCP output.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::SelfTestInProgress => "self-test-in-progress",
            Self::Operational(Mode::Approved) => "operational-approved",
            Self::Operational(Mode::Unrestricted) => "operational-unrestricted",
            Self::Error => "error",
        }
    }
}

fn decode(raw: u8) -> State {
    match raw {
        STATE_TESTING => State::SelfTestInProgress,
        STATE_OPERATIONAL_UNRESTRICTED => State::Operational(Mode::Unrestricted),
        STATE_OPERATIONAL_APPROVED => State::Operational(Mode::Approved),
        STATE_ERROR => State::Error,
        _ => State::Uninitialized,
    }
}

/// The module's current state.
///
/// The error state is `ic_core`'s to hold, since every primitive consults it;
/// whatever set it, it is reported here.
pub fn state() -> State {
    if ic_core::module::in_error_state() {
        return State::Error;
    }
    decode(STATE.load(Ordering::SeqCst))
}

/// The current mode, or `None` when the module is not operational.
pub fn mode() -> Option<Mode> {
    match state() {
        State::Operational(m) => Some(m),
        _ => None,
    }
}

/// Run the pre-operational self-tests and bring the module up.
///
/// Idempotent: calling it again once operational is a no-op that preserves the
/// current mode. If any known-answer test fails, the module latches into
/// [`State::Error`] and every subsequent call fails with
/// [`ErrorKind::ModuleErrorState`].
///
/// The module comes up [`Mode::Unrestricted`]; call [`set_mode`] to enter
/// approved mode. That ordering is deliberate — entering approved mode is a
/// decision the operator makes explicitly, never a default the caller might not
/// have noticed.
///
/// Built with `--cfg ic_approved_only`, the module comes up in
/// [`Mode::Approved`] instead, and stays there: that decision was made when the
/// build was configured, and the algorithms unrestricted mode would add are not
/// in the build.
///
/// In a module restricted to information-theoretic operation
/// (`ic_core::module::restrict_to_information_theoretic` with `--cfg ic_experimental`, or a build with
/// `--cfg ic_information_only`), only the self-tests of the constructions the
/// restriction keeps are run; the rest are reported as skipped. A restricted
/// build with none of those constructions in it refuses to come up with
/// [`ErrorKind::AssumptionDisabled`] rather than come up having tested
/// nothing.
pub fn initialize() -> Result<SelfTestReport> {
    match state() {
        State::Error => {
            return Err(Error::new(
                ErrorKind::ModuleErrorState,
                "module in error state",
            ))
        }
        State::Operational(_) => return Ok(run_all_self_tests()),
        _ => {}
    }

    if ic_core::module::information_only() && !selftest::has_information_theoretic_tests() {
        return Err(Error::new(
            ErrorKind::AssumptionDisabled,
            "restricted to information-theoretic operation, which this build does not include",
        ));
    }

    STATE.store(STATE_TESTING, Ordering::SeqCst);
    ic_core::module::self_tests_started();
    let report = run_all_self_tests();

    if report.failed > 0 {
        enter_error_state();
        return Err(Error::new(
            ErrorKind::SelfTestFailed,
            "pre-operational self-test failed; module latched in error state",
        ));
    }

    ic_core::module::self_tests_passed();
    STATE.store(STATE_INITIAL, Ordering::SeqCst);
    Ok(report)
}

/// Switch the operating mode.
///
/// Requires the module to be operational; returns
/// [`ErrorKind::ModuleErrorState`] otherwise.
///
/// In a build with `--cfg ic_approved_only`, [`Mode::Unrestricted`] is
/// refused with [`ErrorKind::NotApprovedInFipsMode`]: there is nothing for it to
/// unlock.
pub fn set_mode(new_mode: Mode) -> Result<()> {
    match state() {
        State::Operational(_) => {
            ensure!(
                !(cfg!(ic_approved_only) && new_mode == Mode::Unrestricted),
                NotApprovedInFipsMode,
                "this build was compiled with ic_approved_only and has no unrestricted mode"
            );
            STATE.store(
                match new_mode {
                    Mode::Approved => STATE_OPERATIONAL_APPROVED,
                    Mode::Unrestricted => STATE_OPERATIONAL_UNRESTRICTED,
                },
                Ordering::SeqCst,
            );
            Ok(())
        }
        State::Error => Err(Error::new(
            ErrorKind::ModuleErrorState,
            "module in error state",
        )),
        _ => Err(Error::new(
            ErrorKind::ModuleErrorState,
            "call initialize() before selecting a mode",
        )),
    }
}

/// Force the module into its error state.
///
/// Exposed so an application that detects corruption elsewhere can bring the
/// module down with it. There is no way back short of restarting the process,
/// by design.
///
/// This reaches past the policy layer. The flag it sets is
/// [`ic_core::module`]'s, which every primitive crate reads, so a cipher, a
/// signature or a key derivation called directly refuses from here on as
/// `check` does. Hash functions do not: see that module for what cannot
/// refuse and why.
pub fn enter_error_state() {
    STATE.store(STATE_ERROR, Ordering::SeqCst);
    ic_core::module::enter_error_state();
}

// ---------------------------------------------------------------------------
// Algorithm agility: stopping a whole assumption family at run time
// ---------------------------------------------------------------------------

/// The assumptions an operator has switched off, as an
/// [`Assumptions::bits`] mask.
#[cfg(target_has_atomic = "32")]
static DISABLED: AtomicU32 = AtomicU32::new(0);

// Cortex-M0 supports atomic loads and stores. Give each assumption its own
// one-way flag so an interrupt can disable another assumption without a lost
// update. Assumption::ALL is ordered by enum discriminant.
#[cfg(not(target_has_atomic = "32"))]
static DISABLED: [AtomicBool; Assumption::ALL.len()] =
    [const { AtomicBool::new(false) }; Assumption::ALL.len()];

/// Stop using everything that rests on `a`, for the rest of the process.
///
/// From here, [`check`] -- and so [`guarded`] -- refuses every algorithm for
/// which [`ic_ontology::rests_on`] contains `a`, with
/// [`ErrorKind::AssumptionDisabled`]. That includes a hybrid left with one
/// component: X-Wing rests on Module-LWE as well as on elliptic curves, and is
/// refused when Module-LWE is disabled. Disabling means "stop using this".
/// Letting such a hybrid through would fall back to its classical half, and
/// nobody would have noticed that the post-quantum half had gone.
///
/// The one exception is the rule [`ic_ontology::stands`] states, which
/// [`ic_ontology::select::recommend`] applies too: a hybrid that keeps at
/// least two components that do not rest on a disabled assumption, one of
/// them quantum-safe if it was, is still a hybrid and is allowed. A hybrid of
/// ML-KEM-1024, FrodoKEM-1344 and ECDH P-384 would be allowed with Module-LWE
/// disabled, running on FrodoKEM and P-384, and refused once plain LWE is
/// disabled too.
///
/// The switch is one-way. Nothing re-enables an assumption, as nothing leaves
/// the error state, so that code which runs later cannot quietly undo an
/// operator's decision. Restart the process to take it back.
///
/// Use it when a result weakens an assumption (see
/// [`ic_ontology::Assumption::findings`]) and a rebuild is too slow. Pair it
/// with [`policy_with_disabled`], so that recommendations stop naming what
/// [`check`] would refuse.
///
/// This gates [`check`] and [`guarded`], which is where the policy layer
/// sits. A primitive called directly does not consult it, as with the approved
/// mode. Code that does not run under the module -- outside FIPS mode, before
/// [`initialize`], or in a protocol layer such as `ic_rustls` -- asks
/// [`assumption_allowed`] or [`check_assumptions`], which answer in every
/// state of the module.
pub fn disable_assumption(a: Assumption) {
    #[cfg(target_has_atomic = "32")]
    DISABLED.fetch_or(a.bit(), Ordering::SeqCst);
    #[cfg(not(target_has_atomic = "32"))]
    DISABLED[a as usize].store(true, Ordering::SeqCst);
}

/// The assumptions disabled so far with [`disable_assumption`].
pub fn disabled_assumptions() -> Assumptions {
    #[cfg(target_has_atomic = "32")]
    {
        Assumptions::from_bits(DISABLED.load(Ordering::SeqCst))
    }
    #[cfg(not(target_has_atomic = "32"))]
    {
        // Two equal scans give a snapshot between the scans. Each retry
        // observes at least one new disabled flag, so retries are bounded.
        let mut previous = read_disabled_flags();
        loop {
            let current = read_disabled_flags();
            if current == previous {
                return current;
            }
            previous = current;
        }
    }
}

#[cfg(not(target_has_atomic = "32"))]
fn read_disabled_flags() -> Assumptions {
    let mut disabled = Assumptions::EMPTY;
    for (&a, flag) in Assumption::ALL.iter().zip(&DISABLED) {
        if flag.load(Ordering::SeqCst) {
            disabled = disabled.with(a);
        }
    }
    disabled
}

/// Whether `algorithm_id` rests on no assumption disabled so far.
///
/// [`check`] refuses an algorithm whose assumptions were disabled, but only
/// once the module is operational, and only for the caller who asks it. This
/// is the same test on its own, answered whatever state the module is in:
/// before [`initialize`], outside approved mode, or with no FIPS policy at
/// all. A protocol layer that negotiates algorithms calls it for each one it
/// would offer or accept. `ic_rustls`'s providers do.
///
/// An identifier the ontology does not know is `false`: an algorithm that
/// cannot be placed under its assumptions cannot be shown to be unaffected.
/// A two-component hybrid is `false` when either half's assumption is
/// disabled, as in [`check`]; a larger one is `true` while
/// [`ic_ontology::stands`] says it does. The answer only changes from `true` to `false`, since nothing
/// re-enables an assumption.
pub fn assumption_allowed(algorithm_id: &str) -> bool {
    check_assumptions(algorithm_id).is_ok()
}

/// [`assumption_allowed`], with the reason: `Unsupported` for an identifier
/// the ontology does not know, and [`ErrorKind::AssumptionDisabled`], naming
/// the assumption, for one that does not [`stand`](ic_ontology::stands)
/// without the disabled assumptions.
pub fn check_assumptions(algorithm_id: &str) -> Result<()> {
    if ic_core::module::information_only() || ic_core::module::in_error_state() {
        ic_core::module::operational()?;
    }
    check_assumptions_under(algorithm_id, disabled_assumptions())
}

/// [`check_assumptions`] against a given set, so that it can be tested
/// without throwing the process-wide switch.
fn check_assumptions_under(algorithm_id: &str, disabled: Assumptions) -> Result<()> {
    let entry = ic_ontology::get(algorithm_id)
        .ok_or(Error::new(ErrorKind::Unsupported, "unknown algorithm"))?;
    if ic_ontology::stands(entry.id, disabled) != Some(false) {
        return Ok(());
    }
    match ic_ontology::rests_on(entry.id).and_then(|r| r.first_in(disabled)) {
        Some(a) => Err(Error::new(
            ErrorKind::AssumptionDisabled,
            disabled_message(a),
        )),
        // Not reached: an entry falls only to an assumption it rests on.
        None => Err(Error::new(
            ErrorKind::AssumptionDisabled,
            "algorithm rests on an assumption that was disabled with disable_assumption",
        )),
    }
}

/// `policy`, also excluding every assumption disabled so far, so that
/// [`ic_ontology::select::recommend`] never names what [`check`] would refuse.
pub fn policy_with_disabled(policy: Policy) -> Policy {
    Policy {
        excluded: policy.excluded.union(disabled_assumptions()),
        ..policy
    }
}

// ---------------------------------------------------------------------------
// Service indicator
// ---------------------------------------------------------------------------

/// FIPS 140-3 requires a module to tell the caller whether the service it just
/// used was an approved one. This is that indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceIndicator {
    /// An approved security function, used in the approved mode.
    Approved,
    /// Permitted, but not itself an approved security function — a raw block
    /// cipher used as a component, for example.
    ApprovedAsComponent,
    /// A non-approved algorithm, used outside approved mode.
    NotApproved,
}

impl ServiceIndicator {
    /// Stable identifier used in CLI and MCP output.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedAsComponent => "approved-as-component",
            Self::NotApproved => "not-approved",
        }
    }
}

/// Check whether `algorithm_id` may be used right now, and report its status.
///
/// This is the function every guarded call routes through. It enforces, in
/// order: the module is operational, the algorithm exists in the ontology, it
/// is implemented in this build, and — in approved mode — that it is permitted.
pub fn check(algorithm_id: &str) -> Result<ServiceIndicator> {
    match state() {
        State::Operational(_) => {}
        State::Error => {
            return Err(Error::new(
                ErrorKind::ModuleErrorState,
                "module in error state",
            ))
        }
        _ => {
            return Err(Error::new(
                ErrorKind::ModuleErrorState,
                "module not initialized; call ic_fips::initialize()",
            ))
        }
    }

    let entry = ic_ontology::get(algorithm_id)
        .ok_or(Error::new(ErrorKind::Unsupported, "unknown algorithm"))?;

    // Said before the availability check, which would also refuse it: the
    // reason it is missing is that it is not approved, and that is the answer
    // a caller can act on.
    if cfg!(ic_approved_only) && !entry.fips.permitted_in_approved_mode() {
        return Err(Error::new(
            ErrorKind::NotApprovedInFipsMode,
            "algorithm is not approved, and this build was compiled with ic_approved_only, which \
             leaves it out",
        ));
    }

    ensure!(
        entry.status == ImplStatus::Available,
        Unsupported,
        "algorithm is described by the ontology but not implemented in this build"
    );

    let approved_mode = mode() == Some(Mode::Approved);
    if approved_mode && !entry.fips.permitted_in_approved_mode() {
        return Err(Error::new(
            ErrorKind::NotApprovedInFipsMode,
            "algorithm is not approved; select an approved alternative or leave approved mode",
        ));
    }

    // Last, so that the answer a caller most needs wins: an algorithm that is
    // unimplemented or unapproved says so before it says it was also switched
    // off. Hybrids left with one component are refused as well: see
    // `disable_assumption`.
    check_assumptions(entry.id)?;

    Ok(match entry.fips {
        FipsStatus::Approved | FipsStatus::Deprecated => ServiceIndicator::Approved,
        FipsStatus::AllowedAsComponent => ServiceIndicator::ApprovedAsComponent,
        FipsStatus::NotApproved | FipsStatus::Disallowed => ServiceIndicator::NotApproved,
    })
}

macro_rules! disabled_messages {
    ($($v:ident => $id:literal),* $(,)?) => {
        /// The message for an algorithm refused because `a` is disabled.
        fn disabled_message(a: Assumption) -> &'static str {
            match a {
                $(Assumption::$v => concat!(
                    "algorithm rests on ", $id, ", which was disabled with disable_assumption"
                ),)*
                _ => "algorithm rests on an assumption that was disabled with disable_assumption",
            }
        }
    };
}

disabled_messages! {
    Rsa => "rsa",
    EcDiscreteLog => "ec-discrete-log",
    FfDiscreteLog => "ff-discrete-log",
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

/// Run `op` only if `algorithm_id` is permitted, returning the result along
/// with the service indicator.
///
/// ```
/// use ic_fips::{guarded, initialize};
/// use ic_core::traits::Digest;
///
/// initialize()?;
/// let (digest, indicator) = guarded("sha2-256", || ic_hash::Sha256::digest(b"data"))?;
/// assert_eq!(indicator, ic_fips::ServiceIndicator::Approved);
/// # let _ = digest;
/// # Ok::<(), ic_core::Error>(())
/// ```
pub fn guarded<T, F: FnOnce() -> T>(algorithm_id: &str, op: F) -> Result<(T, ServiceIndicator)> {
    let indicator = check(algorithm_id)?;
    Ok((op(), indicator))
}

/// A statement of this module's validation status, for display to humans and
/// agents that ask.
///
/// Deliberately blunt: an agent reading capability flags should never be able
/// to conclude that an uncertified module is certified.
pub const VALIDATION_STATEMENT: &str = "\
IronCrypto implements the FIPS 140-3 operational discipline (approved-mode \
policy, pre-operational and conditional self-tests, a latching error state, and \
service indicators). It has NOT been submitted to or validated by the CMVP, and \
holds no certificate number. Do not represent it as FIPS validated.";

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    /// The run-time switch and `recommend` apply one rule. For every entry
    /// and every set of disabled assumptions tried, `check` allows exactly
    /// what `ic_ontology::stands` says stands -- the rule a policy's excluded
    /// set applies in `select::recommend` -- and names an assumption the
    /// entry rests on when it refuses.
    /// The switch against answers written down from the rule, not computed
    /// by `ic_ontology::stands`, which `check_assumptions_under` calls: a
    /// hybrid is allowed only while at least two of its components, one
    /// quantum-safe if the hybrid was, and everything all of them rely on
    /// (the combiner's hash) stand.
    #[test]
    fn the_switch_follows_the_rule_written_out() {
        use Assumption::*;
        let e = Assumptions::EMPTY;
        let triple = "mlkem1024-frodokem1344-ecdh-p384";
        let table: &[(Assumptions, &str, bool)] = &[
            // X-Wing: ML-KEM-768 + X25519, over SHA3-256 and SHAKE256.
            (e, "x-wing", true),
            (e.with(ModuleLwe), "x-wing", false),
            (e.with(EcDiscreteLog), "x-wing", false),
            (e.with(Keccak), "x-wing", false),
            (e.with(ModuleSis), "x-wing", true),
            (e.with(Lwe), "x-wing", true),
            (e.with(Sha2), "x-wing", true),
            // MLKEM1024-P384: ML-KEM-1024 + P-384, over SHA3-256.
            (e, "mlkem1024-p384", true),
            (e.with(ModuleLwe), "mlkem1024-p384", false),
            (e.with(EcDiscreteLog), "mlkem1024-p384", false),
            (e.with(Keccak), "mlkem1024-p384", false),
            (e.with(Lwe), "mlkem1024-p384", true),
            (e.with(Rsa), "mlkem1024-p384", true),
            // The ML-DSA-87 + ECDSA P-384 composite, over SHA-512.
            (e, "mldsa87-ecdsa-p384-sha512", true),
            (e.with(ModuleLwe), "mldsa87-ecdsa-p384-sha512", false),
            (e.with(ModuleSis), "mldsa87-ecdsa-p384-sha512", false),
            (e.with(EcDiscreteLog), "mldsa87-ecdsa-p384-sha512", false),
            (e.with(Sha2), "mldsa87-ecdsa-p384-sha512", false),
            (e.with(Lwe), "mldsa87-ecdsa-p384-sha512", true),
            // ML-KEM-1024 + FrodoKEM-1344-SHAKE + ECDH P-384, over SHA-512.
            (e, triple, true),
            (e.with(ModuleLwe), triple, true),
            (e.with(EcDiscreteLog), triple, true),
            (e.with(Lwe), triple, true),
            (e.with(ModuleSis), triple, true),
            (e.with(ModuleLwe).with(ModuleSis), triple, true),
            (e.with(ModuleLwe).with(Lwe), triple, false),
            (e.with(ModuleLwe).with(EcDiscreteLog), triple, false),
            (e.with(Lwe).with(EcDiscreteLog), triple, false),
            (e.with(Keccak), triple, false),
            (e.with(Sha2), triple, false),
            // Without one-way functions every hardness assumption falls, so
            // every hybrid does, and only what rests on none stands.
            (e.with(OneWayFunctions), "x-wing", false),
            (e.with(OneWayFunctions), triple, false),
            (e.with(OneWayFunctions), "aes-256-gcm", false),
            (e.with(OneWayFunctions), "slh-dsa", false),
            (e.with(OneWayFunctions), "shamir-gf256", true),
            (e.with(OneWayFunctions), "poly1305", true),
            (e.with(Aes), "shamir-gf256", true),
        ];
        for (disabled, id, allowed) in table {
            let got = check_assumptions_under(id, *disabled);
            assert_eq!(got.is_ok(), *allowed, "{id} with {disabled:?}: {got:?}");
            if let Err(err) = got {
                assert_eq!(err.kind(), ErrorKind::AssumptionDisabled, "{id}");
            }
        }
    }

    #[test]
    fn the_switch_agrees_with_the_ontology() {
        use Assumption::*;
        let mut sets: std::vec::Vec<Assumptions> = Assumption::ALL
            .iter()
            .map(|a| Assumptions::EMPTY.with(*a))
            .collect();
        sets.push(Assumptions::EMPTY);
        for (a, b) in [
            (ModuleLwe, Lwe),
            (ModuleLwe, EcDiscreteLog),
            (EcDiscreteLog, Lwe),
        ] {
            sets.push(Assumptions::EMPTY.with(a).with(b));
        }
        for e in ic_ontology::all() {
            for disabled in &sets {
                let stands = ic_ontology::stands(e.id, *disabled).unwrap();
                let got = check_assumptions_under(e.id, *disabled);
                assert_eq!(got.is_ok(), stands, "{} with {disabled:?}", e.id);
                if let Err(err) = got {
                    assert_eq!(err.kind(), ErrorKind::AssumptionDisabled);
                    let named = ic_ontology::rests_on(e.id)
                        .unwrap()
                        .iter()
                        .filter(|a| disabled.contains(*a))
                        .any(|a| format!("{err:?}").contains(a.id()));
                    assert!(named, "{}: {err:?}", e.id);
                }
            }
        }
        // A policy excluding the same set never recommends what the switch
        // refuses.
        for disabled in &sets {
            for base in [Policy::DEFAULT, Policy::POST_QUANTUM] {
                let policy = Policy {
                    excluded: *disabled,
                    ..base
                };
                for intent in ic_ontology::select::Intent::ALL {
                    if let Ok(r) = ic_ontology::select::recommend(*intent, policy) {
                        assert!(check_assumptions_under(r.primary.id, *disabled).is_ok());
                        if let Some(a) = r.alternative {
                            assert!(check_assumptions_under(a.id, *disabled).is_ok());
                        }
                    }
                }
            }
        }
        assert_eq!(
            check_assumptions_under("no-such-algorithm", Assumptions::EMPTY)
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );
    }

    /// The messages are written out by hand, because `Error::new` takes a
    /// static string. Each must name its own assumption, by the id the
    /// ontology and `ic recommend --without` use, so that an assumption added
    /// later cannot fall through to the generic message unnoticed.
    #[test]
    fn each_disabled_message_names_its_assumption() {
        for a in Assumption::ALL {
            let m = disabled_message(*a);
            assert!(
                m.contains(&format!("rests on {},", a.id())),
                "{}: {m:?}",
                a.id()
            );
        }
    }

    /// The module state is process-global, so the state-machine assertions run
    /// as one test rather than racing each other across threads. None of them
    /// enters the error state, which would fail every other test here.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn module_lifecycle_and_policy() {
        assert_eq!(state(), State::Uninitialized);

        // Nothing is permitted before initialization.
        assert_eq!(
            check("sha2-256").unwrap_err().kind(),
            ErrorKind::ModuleErrorState
        );
        assert_eq!(
            set_mode(Mode::Approved).unwrap_err().kind(),
            ErrorKind::ModuleErrorState
        );

        let report = initialize().unwrap();
        assert!(report.passed > 0);
        assert_eq!(report.failed, 0);
        assert_eq!(state(), State::Operational(Mode::Unrestricted));

        // Unrestricted mode permits everything implemented.
        assert_eq!(check("sha2-256").unwrap(), ServiceIndicator::Approved);
        assert_eq!(
            check("chacha20-poly1305").unwrap(),
            ServiceIndicator::NotApproved
        );
        assert_eq!(
            check("aes-256").unwrap(),
            ServiceIndicator::ApprovedAsComponent
        );

        // Unknown and unimplemented algorithms are distinguished from policy
        // refusals.
        assert_eq!(
            check("nonsense").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        // ML-KEM-768 and ML-DSA-65 used to be refused here. They were
        // FIPS-approved algorithms with working code and the status gated them
        // anyway, because approval is about the algorithm while availability is
        // about whether this implementation has been shown to *be* that
        // algorithm -- and only the second gates use. They are checked against
        // ACVP vectors now, so the second condition holds and they are accepted.
        assert!(check("ml-kem-768").is_ok());
        assert!(check("ml-dsa-65").is_ok());

        // AES-GCM-SIV was the last example of the availability gate: working
        // code, no published vector, refused whatever its approval status said.
        // RFC 8452's vectors are in, so it is accepted now -- and returns
        // NotApproved rather than Approved, which is the other half of the
        // point. RFC 8452 is an IETF document; approval is NIST's to give.
        assert_eq!(
            check("aes-256-gcm-siv").unwrap(),
            ServiceIndicator::NotApproved
        );

        // Nothing in the registry is `experimental` any more, so the rule is
        // shown with an `excluded` entry instead. MD5 is described so that a
        // request for it gets a reasoned refusal rather than silence, and
        // describing it must never make it callable.
        assert_eq!(check("md5").unwrap_err().kind(), ErrorKind::Unsupported);
        assert_eq!(check("sha-1").unwrap_err().kind(), ErrorKind::Unsupported);

        // Approved mode refuses unapproved algorithms.
        set_mode(Mode::Approved).unwrap();
        assert_eq!(mode(), Some(Mode::Approved));
        assert_eq!(check("aes-256-gcm").unwrap(), ServiceIndicator::Approved);
        assert_eq!(
            check("chacha20-poly1305").unwrap_err().kind(),
            ErrorKind::NotApprovedInFipsMode
        );
        assert_eq!(
            check("ed25519").unwrap_err().kind(),
            ErrorKind::NotApprovedInFipsMode
        );
        assert_eq!(
            check("x25519").unwrap_err().kind(),
            ErrorKind::NotApprovedInFipsMode
        );

        // `guarded` gates the closure on the same policy.
        let (n, ind) = guarded("sha2-256", || 42).unwrap();
        assert_eq!(n, 42);
        assert_eq!(ind, ServiceIndicator::Approved);
        assert!(guarded("chacha20-poly1305", || 42).is_err());

        // Re-initializing is a no-op that preserves the mode.
        initialize().unwrap();
        assert_eq!(mode(), Some(Mode::Approved));

        set_mode(Mode::Unrestricted).unwrap();
        assert!(check("chacha20-poly1305").is_ok());

        // The error state latches, and takes every primitive in the process
        // with it, so it is entered in a process of its own:
        // `tests/error_state.rs`.
    }

    /// The approved-only build's lifecycle: approved from the start, no way
    /// out, and every algorithm approved mode refuses reported as refused for
    /// that reason rather than as unknown.
    #[cfg(ic_approved_only)]
    #[test]
    fn approved_only_builds_start_approved_and_stay_there() {
        assert_eq!(
            set_mode(Mode::Approved).unwrap_err().kind(),
            ErrorKind::ModuleErrorState
        );

        initialize().unwrap();
        assert_eq!(state(), State::Operational(Mode::Approved));
        assert_eq!(
            set_mode(Mode::Unrestricted).unwrap_err().kind(),
            ErrorKind::NotApprovedInFipsMode
        );
        assert_eq!(mode(), Some(Mode::Approved));
        set_mode(Mode::Approved).unwrap();

        assert_eq!(check("aes-256-gcm").unwrap(), ServiceIndicator::Approved);
        assert_eq!(
            check("aes-256").unwrap(),
            ServiceIndicator::ApprovedAsComponent
        );
        assert!(check("ml-kem-768").is_ok());
        for id in [
            "chacha20-poly1305",
            "ed25519",
            "x25519",
            "x448",
            "argon2id",
            "argon2d",
            "argon2i",
            "blake3",
            "md5",
        ] {
            assert_eq!(
                check(id).unwrap_err().kind(),
                ErrorKind::NotApprovedInFipsMode,
                "{id}"
            );
        }
        assert_eq!(
            check("nonsense").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert!(guarded("chacha20-poly1305", || 42).is_err());
    }

    #[test]
    fn state_identifiers_are_distinct() {
        let ids = [
            State::Uninitialized.id(),
            State::SelfTestInProgress.id(),
            State::Operational(Mode::Approved).id(),
            State::Operational(Mode::Unrestricted).id(),
            State::Error.id(),
        ];
        for (i, a) in ids.iter().enumerate() {
            for b in ids.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn validation_statement_denies_certification() {
        assert!(VALIDATION_STATEMENT.contains("NOT been submitted"));
        assert!(!ic_ontology::runtime::has("fips-validated"));
    }
}
