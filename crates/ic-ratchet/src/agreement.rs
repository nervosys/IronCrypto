//! Key agreement through an interface, so the identity's agreement key (P-384
//! for the CNSA suite, X25519 for the fallback) need not be in memory.
//!
//! The shape mirrors `ironkeys::KeyAgreement` (IronKeys, downstream of
//! IronCrypto, so not a dependency): one algorithm per key, a DER
//! `SubjectPublicKeyInfo` public key, the custody, and `agree` into a caller
//! buffer returning the length. An adapter from an IronKeys key is one
//! `impl` forwarding four methods. Signing uses `ic_core::sig::Signer`, which
//! IronKeys already implements.
//!
//! The shared secret is the primitive's raw output. ic-ratchet never uses it
//! as a key: it goes through PQXDH's HKDF with the transcript hash.

use ic_core::sig::Custody;
use ic_core::Result;

/// A key-agreement algorithm: one per [`crate::Suite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgreementAlgorithm {
    /// X25519 (RFC 7748), the X25519 suite's.
    X25519,
    /// ECDH over P-384 (SP 800-56A), the CNSA 2.0 suite's. Public keys are
    /// SEC1 uncompressed (97 bytes); the shared secret is the x-coordinate
    /// (48 bytes).
    EcdhP384,
}

impl AgreementAlgorithm {
    /// The IronCrypto ontology identifier of the algorithm.
    pub const fn id(self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::EcdhP384 => "ecdh-p384",
        }
    }

    /// Length of the raw shared secret in bytes.
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::EcdhP384 => 48,
        }
    }
}

/// A private key that agrees on a shared secret, wherever it lives.
///
/// # What an implementation promises
///
/// - `agree` takes the peer's key in the algorithm's wire form (32 bytes for
///   X25519, 97-byte SEC1 uncompressed for P-384), writes the raw shared
///   secret to the front of `out`, and returns its length.
/// - A peer key of the wrong length, a low-order X25519 key (one giving an
///   all-zero output, RFC 7748 section 6.1), or a P-384 key that fails
///   SP 800-56A's full public-key validation (a coordinate not below `p`, a
///   point not on the curve), is refused with `InvalidParameter`. `out` shorter than
///   [`AgreementAlgorithm::shared_secret_len`] is refused with
///   `InvalidLength`, nothing written. The caller wipes `out`.
/// - A key held elsewhere reports `ProviderUnavailable` or `ProviderRefused`,
///   as an `ic_core::sig::Signer` does.
///
/// ic-ratchet checks an X25519 output for all zeros again, so a provider that
/// skips the low-order refusal is caught. For P-384 it validates every peer
/// key itself before the provider sees it: each one has first been through a
/// software ECDH (`ic_ec::EcdhP384`, which validates) with the same peer key,
/// so a provider that skipped validation could not be led into an
/// invalid-curve attack on the identity key.
pub trait KeyAgreement: Send + Sync {
    /// The algorithm this key agrees with.
    fn algorithm(&self) -> AgreementAlgorithm;

    /// The public key, as a DER `SubjectPublicKeyInfo`.
    fn public_key(&self) -> &[u8];

    /// Where the private key lives.
    fn custody(&self) -> Custody;

    /// Agree with `peer_public`, writing the raw shared secret to the front of
    /// `out` and returning its length.
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize>;
}
