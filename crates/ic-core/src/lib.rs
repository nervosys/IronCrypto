//! # ic-core — foundational types for IronCrypto
//!
//! Zero-dependency, `no_std`-first building blocks shared by every other crate in
//! the workspace:
//!
//! * [`Error`] / [`Result`] — a single, exhaustive, non-panicking error domain.
//! * [`ct`] — constant-time comparison and selection primitives.
//! * [`Zeroizing`] — scope-bound secret erasure with a compiler-fence barrier.
//! * [`traits`] — the object-safe algorithm contracts (`Digest`, `Mac`, `Aead`, …).
//! * [`codec`] — hex / base64 / base64url encoding used by the agent-facing surfaces.
//! * [`cpu`] — CPU feature detection, shared by the backends and the ontology.
//! * [`entropy`] — OS entropy acquisition (SP 800-90B conditioned input).
//!
//! Every public function in this crate is total: it returns `Result` rather than
//! panicking, so an autonomous agent can drive the library without tripping an
//! abort in a sandbox.
#![cfg_attr(not(feature = "std"), no_std)]
// Unsafe is confined to the two modules that cannot avoid it, each of which
// carries an explicit allowance and says why. Anywhere else in this crate it is
// a compile error rather than a review comment.
#![deny(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// `codec`'s `String` and `Vec` helpers, with `std` or `alloc`, and in this
// crate's own tests, which a build without either still runs.
#[cfg(any(test, feature = "std", feature = "alloc"))]
extern crate alloc;

// The tests unwind, time and print, which a build without `std` still runs.
#[cfg(all(test, not(feature = "std")))]
extern crate std;

pub mod codec;
pub mod cpu;
pub mod ct;
// Setting Arm's data-independent timing mode is a system-register write, which
// only inline assembly can do.
#[allow(unsafe_code)]
pub mod dit;
// The operating system's entropy source is a syscall; there is no safe way to
// ask for it.
#[allow(unsafe_code)]
pub mod entropy;
// Experimental and unreviewed (docs/RESILIENCE.md), so built only on request:
// `--cfg ic_experimental`. A cfg rather than a Cargo feature, as for
// `ic_approved_only`: a feature any dependency turned on would turn this on
// for the whole build, and the ontology and self-tests could not follow it.
#[cfg(all(ic_experimental, not(ic_approved_only)))]
pub mod its;
// Intel's MXCSR mitigation is a register load, which only inline assembly
// can do.
#[allow(unsafe_code)]
pub mod mcdt;
pub mod module;
pub mod sig;
pub mod traits;
// Zeroing a vector register the compiler does not know about is inline
// assembly, which is unsafe by construction.
#[allow(unsafe_code)]
pub mod vregs;
// CPUID and XGETBV, for the two modules above.
#[cfg(all(target_arch = "x86_64", target_feature = "sse"))]
#[allow(unsafe_code)]
mod x86_state;

mod error;
// Zeroing must survive the optimiser, which means volatile writes, which are
// unsafe by construction. A safe loop here would be deleted as dead stores and
// the secret would stay in memory -- the exact failure this module exists to
// prevent.
#[allow(unsafe_code)]
mod zeroize;

pub use error::{Error, ErrorKind, Result};
pub use zeroize::{stack_scrub, WipedSlot, Zeroize, Zeroizing};

/// The semantic version of the IronCrypto core contract.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whether this build leaves out every algorithm FIPS 140-3 approved mode does
/// not permit.
///
/// Set by building with `--cfg ic_approved_only` in `RUSTFLAGS`, and in
/// `RUSTDOCFLAGS` for the documentation tests. A cfg rather than a Cargo
/// feature, for two reasons. Removing API is not additive, and Cargo unifies
/// features across a dependency graph, so a feature that any dependency turned
/// on would strip these algorithms from every other crate in the build; a cfg
/// is set only by whoever builds the final binary, which is who decides where a
/// module boundary lies. And `--all-features`, which tooling and this
/// repository's own checks use, would otherwise build only the restricted
/// configuration.
pub const APPROVED_ONLY: bool = cfg!(ic_approved_only);
