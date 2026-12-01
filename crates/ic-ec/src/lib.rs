//! # ic-ec — elliptic-curve cryptography
//!
//! Curve25519 in two guises:
//!
//! * [`X25519`] — RFC 7748 key agreement.
//! * [`Ed25519`] — RFC 8032 signatures.
//!
//! And [`Ed448`], RFC 8032 signatures on edwards448, on a field of its own.
//!
//! Both are built on a shared constant-time field implementation
//! (`field::Fe`) with 51-bit limbs, and on x86-64 CPUs with BMI2 and ADX on a
//! four-limb field (`fe64::Fe64`) whose multiplication is `MULX`/`ADX`
//! assembly. The second is chosen at run time, once per operation; the first
//! is the fallback and the reference the second is tested against.
//!
//! ```
//! # #[cfg(not(ic_approved_only))]
//! # fn main() -> ic_core::Result<()> {
//! use ic_ec::X25519;
//! use ic_core::traits::KeyAgreement;
//!
//! let alice_sk = [0x11u8; 32];
//! let bob_sk = [0x22u8; 32];
//! let (mut alice_pk, mut bob_pk) = ([0u8; 32], [0u8; 32]);
//! X25519::public_key(&alice_sk, &mut alice_pk)?;
//! X25519::public_key(&bob_sk, &mut bob_pk)?;
//!
//! let (mut s1, mut s2) = ([0u8; 32], [0u8; 32]);
//! X25519::agree(&alice_sk, &bob_pk, &mut s1)?;
//! X25519::agree(&bob_sk, &alice_pk, &mut s2)?;
//! assert_eq!(s1, s2);
//! # Ok(())
//! # }
//! # #[cfg(ic_approved_only)]
//! # fn main() {}
//! ```
//!
//! ## FIPS position
//!
//! Curve25519 is **not** on the FIPS 186-5 / SP 800-186 approved list for
//! signatures, and X25519 is not an approved SP 800-56A scheme. They are here
//! because modern protocols require them, and the ontology marks them
//! accordingly so `ic-fips` blocks them in approved mode, and the
//! `ic_approved_only` cfg leaves them out of the build. The approved curves
//! are here too: ECDSA and ECDH over P-256, P-384 and P-521, in [`p256`],
//! [`p384`] and [`p521`]. Beside them, for interoperability, are secp256k1
//! ([`secp256k1`]) and the Brainpool `r1` curves ([`brainpool`]), which SP
//! 800-186 allows in its Appendix H but which this library does not count as
//! approved.
#![cfg_attr(not(feature = "std"), no_std)]
// `deny` rather than `forbid`, so that the x86-64 assembly can be allowed it
// and nothing else: `fe64` and `f51x4` for Curve25519, `avx512` to ask the
// CPU, and `nist::p256_x86`, `nist::p384_x86`, the generated
// `nist::p256_x86_point`, `nist::p384_x86_point`, `nist::mont_x86` and
// `nist::ifma_kernels`, and `nist::ifma`, for P-256 and P-384. Each is
// `asm!` and so `unsafe` by construction; everywhere else in this crate
// `unsafe` is a compile error.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![warn(clippy::all)]

// Each `not(ic_approved_only)` below is an algorithm FIPS approved mode does
// not permit, left out of that build; see `ic_core::APPROVED_ONLY`.
#[cfg(not(ic_approved_only))]
pub mod ed25519;
#[cfg(not(ic_approved_only))]
pub mod ed448;
#[cfg(not(ic_approved_only))]
pub mod hash_to_curve;
#[cfg(not(ic_approved_only))]
pub mod oprf;
// GF(2^255 - 19). Five 51-bit limbs where a 64x64 multiply is cheap; ten limbs
// of 26 and 25 bits on 32-bit RISC-V, where 128-bit arithmetic compiles to
// branches on secret carries. `--cfg ic_limb32` selects the second anywhere, so
// the Curve25519 vectors can be run against it on a host.
#[cfg(all(not(ic_approved_only), not(any(target_arch = "riscv32", ic_limb32))))]
mod field;
#[cfg(all(not(ic_approved_only), any(target_arch = "riscv32", ic_limb32)))]
#[path = "field32.rs"]
mod field;
// Compiled beside the five-limb field under test, to be compared with it.
#[cfg(all(
    test,
    not(ic_approved_only),
    not(any(target_arch = "riscv32", ic_limb32))
))]
mod field32;
// GF(2^255 - 19) in four 64-bit limbs, for x86-64 CPUs with BMI2 and ADX,
// selected at run time; see `field_ops::dispatch!`. Not under `ic_limb32`,
// whose purpose is to run the curve vectors against the ten-limb field, nor
// under `ic_ec_portable`, which runs everything on the portable field, nor on
// an x86-64 target without SSE2 (`x86_64-unknown-none`), where LLVM cannot
// lower `f51x4`'s vector assembly and no_std detection would never select
// these anyway. Every gate below on `ic_ec_portable` carries the same term.
#[cfg(all(
    not(ic_approved_only),
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
pub(crate) mod fe64;
// Four field elements at once on AVX-512 IFMA, and the Edwards operations on
// them; selected at run time where the CPU has it. Same conditions as `fe64`,
// which it converts through.
#[cfg(all(
    not(ic_approved_only),
    target_arch = "x86_64",
    not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
))]
#[allow(unsafe_code)]
// Its unsafe functions are `#[target_feature]` leaves, each a few lines of
// IFMA asm, whose one contract -- the CPU has AVX-512 IFMA -- is the
// function's own and is discharged once, by the `Ifma` token. A separate
// `unsafe` block around each of the 149 operations inside them would restate
// that contract and add nothing; the rest of the crate keeps the lint.
#[allow(unsafe_op_in_unsafe_fn)]
pub(crate) mod f51x4;
#[cfg(not(ic_approved_only))]
mod field_ops;
// Whether the CPU runs AVX-512 IFMA, for `f51x4` and `nist::ifma`.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
pub(crate) mod avx512;

#[cfg(feature = "ct-probes")]
#[doc(hidden)]
pub mod ct_probes;
mod nist;
// The instantiation macro for the prime curves that are not NIST's.
#[cfg(not(ic_approved_only))]
mod weierstrass;
// brainpoolP256r1, P384r1 and P512r1 (RFC 5639), and secp256k1 (SEC 2): both
// outside the approved set the ontology records, so left out of
// `ic_approved_only` builds.
#[cfg(not(ic_approved_only))]
pub mod brainpool;
pub mod p256;
pub mod p384;
pub mod p521;
#[cfg(not(ic_approved_only))]
mod scalar;
#[cfg(not(ic_approved_only))]
pub mod secp256k1;
#[cfg(not(ic_approved_only))]
pub mod x25519;
#[cfg(not(ic_approved_only))]
pub mod x448;

#[cfg(not(ic_approved_only))]
pub use brainpool::p256r1::{EcdhBrainpoolP256r1, EcdsaBrainpoolP256r1Sha256};
#[cfg(not(ic_approved_only))]
pub use brainpool::p384r1::{EcdhBrainpoolP384r1, EcdsaBrainpoolP384r1Sha384};
#[cfg(not(ic_approved_only))]
pub use brainpool::p512r1::{EcdhBrainpoolP512r1, EcdsaBrainpoolP512r1Sha512};
#[cfg(not(ic_approved_only))]
pub use ed25519::{Ed25519, Ed25519Key, Ed25519VerifyKey};
#[cfg(not(ic_approved_only))]
pub use ed448::{Ed448, Ed448Key, Ed448VerifyKey};
pub use p256::{EcdhP256, EcdsaP256Sha256};
pub use p384::{EcdhP384, EcdsaP384Sha384};
#[cfg(not(ic_approved_only))]
pub use secp256k1::{EcdhSecp256k1, EcdsaSecp256k1Sha256};
#[cfg(not(ic_approved_only))]
pub use x25519::X25519;
#[cfg(not(ic_approved_only))]
pub use x448::X448;

/// The implementation P-256's and P-384's scalar multiplications run on here.
///
/// A published vector passes whichever implementation runs, so it cannot tell
/// which one did; this can. P-521 runs the generic field everywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NistBackend {
    /// Four field elements at once on AVX-512 IFMA (x86-64): ECDH's, a
    /// prepared key's and ECDSA signing's scalar multiplications; the rest,
    /// verification among it, on MULX/ADX.
    Ifma,
    /// The field and the point formulas in MULX/ADCX/ADOX assembly (x86-64
    /// with BMI2 and ADX).
    MulxAdx,
    /// Without BMI2 and ADX: on x86-64 P-256's field in baseline `MUL`/`ADC`
    /// assembly and P-384's generic word loop; elsewhere the portable
    /// arithmetic.
    Portable,
}

/// Which [`NistBackend`] this CPU and build run, chosen at run time on the
/// CPU's features alone; `--cfg ic_no_avx512` takes `Ifma` away.
#[must_use]
pub fn nist_backend() -> NistBackend {
    #[cfg(target_arch = "x86_64")]
    {
        if nist::ifma::Ifma::get().is_some() {
            return NistBackend::Ifma;
        }
        if nist::p256_x86::has_adx() {
            return NistBackend::MulxAdx;
        }
    }
    NistBackend::Portable
}

/// The implementation of GF(2^255 - 19) that X25519 and Ed25519 run on here.
///
/// A published vector passes whichever implementation runs, so it cannot tell
/// which one did; this can.
#[cfg(not(ic_approved_only))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve25519Backend {
    /// Four elements at once on AVX-512 IFMA (x86-64), for X25519 and, under
    /// `std`, Ed25519's scalar multiplications; the MULX/ADX field for the
    /// rest.
    Ifma,
    /// Four 64-bit limbs on MULX and ADX (x86-64).
    MulxAdx,
    /// The portable field: five 51-bit limbs, or ten of 26 and 25 bits on
    /// 32-bit RISC-V and under `--cfg ic_limb32`.
    Portable,
}

/// Which [`Curve25519Backend`] this CPU and build run, chosen at run time on
/// the CPU's features alone.
#[cfg(not(ic_approved_only))]
#[must_use]
pub fn curve25519_backend() -> Curve25519Backend {
    #[cfg(all(
        target_arch = "x86_64",
        not(any(ic_limb32, ic_ec_portable, not(target_feature = "sse2")))
    ))]
    {
        if f51x4::Ifma::get().is_some() {
            return Curve25519Backend::Ifma;
        }
        if fe64::available() {
            return Curve25519Backend::MulxAdx;
        }
    }
    Curve25519Backend::Portable
}

/// Digest widths ECDSA's `verify_prehash` accepts.
pub use nist::ecdsa::PREHASH_LENS;

/// The narrowest digest ECDSA's `verify_prehash` accepts on a curve.
pub use nist::ecdsa::min_prehash_len;

/// Build every precomputed table now, rather than on first use.
///
/// Under `std`, the generator tables for P-256, P-384 and P-521 and the
/// Ed25519 and Ed448 basepoint tables are built the first time an operation
/// needs them: about one scalar multiplication per curve, a few hundred
/// microseconds in all on a host, and for Ed448's 57 windows one to two
/// milliseconds more. They live in statics, so building them allocates nothing
/// whenever it happens. What this changes is *when* the time is spent: a
/// caller that wants its first handshake to cost what every later one does can
/// pay it at start-up instead.
///
/// Safe to call more than once and from several threads: the work is done
/// once, and a second caller waits for the first. Under `no_std` there are no
/// tables, and this does nothing.
pub fn prepare() {
    use nist::gentable::HasGeneratorTable;
    p256::P256::prepare_generator_table();
    p384::P384::prepare_generator_table();
    p521::P521::prepare_generator_table();
    #[cfg(not(ic_approved_only))]
    {
        secp256k1::Secp256k1::prepare_generator_table();
        brainpool::p256r1::BrainpoolP256r1::prepare_generator_table();
        brainpool::p384r1::BrainpoolP384r1::prepare_generator_table();
        brainpool::p512r1::BrainpoolP512r1::prepare_generator_table();
    }
    #[cfg(all(feature = "std", not(ic_approved_only)))]
    ed25519::prepare_tables();
    #[cfg(all(feature = "std", not(ic_approved_only)))]
    ed448::prepare_table();
}

/// Ontology identifiers for the schemes implemented here.
pub const EC_IDS: &[&str] = &[
    #[cfg(not(ic_approved_only))]
    "x25519",
    #[cfg(not(ic_approved_only))]
    "x448",
    #[cfg(not(ic_approved_only))]
    "ed25519",
    #[cfg(not(ic_approved_only))]
    "ed448",
    "ecdh-p256",
    "ecdsa-p256-sha256",
    "ecdh-p384",
    "ecdsa-p384-sha384",
    #[cfg(not(ic_approved_only))]
    "ecdh-secp256k1",
    #[cfg(not(ic_approved_only))]
    "ecdsa-secp256k1-sha256",
    #[cfg(not(ic_approved_only))]
    "ecdh-brainpoolp256r1",
    #[cfg(not(ic_approved_only))]
    "ecdsa-brainpoolp256r1-sha256",
    #[cfg(not(ic_approved_only))]
    "ecdh-brainpoolp384r1",
    #[cfg(not(ic_approved_only))]
    "ecdsa-brainpoolp384r1-sha384",
    #[cfg(not(ic_approved_only))]
    "ecdh-brainpoolp512r1",
    #[cfg(not(ic_approved_only))]
    "ecdsa-brainpoolp512r1-sha512",
];
