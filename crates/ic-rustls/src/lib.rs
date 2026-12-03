//! IronCrypto as a [rustls] `CryptoProvider`.
//!
//! ```
//! # fn main() -> Result<(), rustls::Error> {
//! let roots = rustls::RootCertStore::empty();
//! let config = rustls::ClientConfig::builder_with_provider(ic_rustls::arc_provider())
//!     .with_safe_default_protocol_versions()?
//!     .with_root_certificates(roots)
//!     .with_no_client_auth();
//! # let _ = config;
//! # Ok(())
//! # }
//! ```
//!
//! Or install it once, for every rustls configuration in the process:
//!
//! ```no_run
//! ic_rustls::provider()
//!     .install_default()
//!     .expect("a provider was already installed in this process");
//! ```
//!
//! # This crate has a third-party dependency, and it is the only one that does
//!
//! Every other crate in this workspace depends on nothing outside it. That is
//! asserted on each build by `scripts/no-third-party.sh`, and the SBOM,
//! CWE-1104 and T1195.001 all rest on it.
//!
//! A rustls provider cannot: it exists to implement rustls's traits, so it must
//! depend on rustls, and rustls brings `rustls-pki-types`, `rustls-webpki`,
//! `subtle`, `untrusted`, `once_cell` and `zeroize` with it -- seven crates in
//! total, which is what `scripts/no-third-party.sh` allows by name and
//! `scripts/advisories.sh` holds to a version floor. Rather than weaken the check, the boundary
//! is drawn here. This crate is excluded by name, the exclusion is one line
//! with a reason beside it, and everything cryptographic stays on the other
//! side: `ic-core`, `ic-hash`, `ic-mac`, `ic-cipher`, `ic-drbg`, `ic-ec` and
//! `ic-pkix` are unchanged and still depend on nothing.
//!
//! So the guarantee narrows honestly instead of quietly. If you need it whole,
//! do not depend on this crate; the algorithms are reachable directly.
//!
//! # What is provided
//!
//! | | |
//! |---|---|
//! | AEAD | AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, for TLS 1.3 and TLS 1.2 |
//! | Hash | SHA-256, SHA-384 |
//! | MAC | HMAC-SHA256, HMAC-SHA384 |
//! | KDF | HKDF, as rustls's `HkdfUsingHmac` over the above |
//! | Signatures | ECDSA P-256/SHA-256, P-384/SHA-384 and P-521/SHA-512; Ed25519; RSA PKCS#1 v1.5 and PSS over SHA-256/384/512. All verified and produced |
//! | Key exchange | X25519, ECDH P-256, ECDH P-384, in [`compat_provider`] and [`hybrid_preferred_provider`] only |
//! | Hybrid key exchange | TLS 1.3 SecP384r1MLKEM1024, X25519MLKEM768 and SecP256r1MLKEM768 (RFC 10024), the default; see below |
//! | Session tickets | AES-256-GCM, keys from the OS-seeded DRBG, rotated: [`ticketer::Ticketer`] |
//! | Randomness | SP 800-90A HMAC\_DRBG, seeded from the OS |
//! | QUIC | Packet and header protection for all three AEADs, RFC 9001 |
//!
//! HKDF is rustls's own extract-and-expand over IronCrypto's HMAC, which is the
//! right split: HKDF is a construction and HMAC is the primitive. The result is
//! checked against RFC 5869 in the `hmac` module's tests, so the composition is verified
//! and not just assumed.
//!
//! # The default: CNSA 2.0 first, post-quantum fallback
//!
//! [`provider`] follows NSA's CNSA 2.0 profile first and falls back only to
//! another post-quantum hybrid, never to classical key exchange:
//!
//! | | the default, in the order offered |
//! |---|---|
//! | protocol | TLS 1.3 only |
//! | key exchange | SecP384r1MLKEM1024 (0x11ED, RFC 10024), then X25519MLKEM768 and SecP256r1MLKEM768 |
//! | cipher suites | `TLS13_AES_256_GCM_SHA384`, then `TLS13_CHACHA20_POLY1305_SHA256`; no AES-128 |
//! | signatures verified | ECDSA P-384, P-521 and P-256, Ed25519, RSA PKCS#1 v1.5 and PSS, for the web PKI |
//! | signature schemes advertised | ECDSA P-384 first |
//!
//! It still *verifies* classical peer signatures and certificates, because
//! signatures are not open to harvest-now-decrypt-later and the public web
//! PKI is classical. [`diagnostics::assess`] reports, after a handshake,
//! whether it reached the CNSA 2.0 choice, fell back to another hybrid or
//! suite, or accepted a classical peer certificate, and recommends the CNSA
//! option to the peer. A peer that offers only classical groups, or only TLS
//! 1.2, cannot connect to it, so it is what a server should run. The ML-KEM
//! is `ic_mlkem`'s.
//!
//! # Clients: the same preference, and a flagged classical last resort
//!
//! Much of the public web offers no post-quantum hybrid yet, and some of it
//! only TLS 1.2. [`client_provider`] is for the client side only: it offers
//! [`provider`]'s hybrids and suites first, then classical key exchange
//! (P-384, X25519, P-256) and, as a last resort, TLS 1.2 with ECDHE and an
//! AEAD (AES-256-GCM, then ChaCha20-Poly1305; no AES-128, no CBC, no RSA key
//! transport). A connection that ends up classical is reported by
//! [`diagnostics::assess`] as `not-quantum-safe`, with what was negotiated,
//! why, and what the server can enable. Do not build a server from it:
//! servers stay post-quantum only with [`provider`], and [`cnsa2_provider`]
//! stays CNSA 2.0 only for both roles. [`compat_provider`] is the classical
//! opt-out for a server that must accept classical clients.
//!
//! # Every provider
//!
//! Eight providers, by what they ask of the peer:
//!
//! | provider | key exchange groups, in the order a client offers them | TLS 1.2 |
//! |---|---|---|
//! | [`provider`] | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, with AES-256-GCM then ChaCha20-Poly1305 | no |
//! | [`client_provider`], client side only | [`provider`]'s, then P-384, X25519, P-256, reported not quantum-safe | client last resort, ECDHE + AES-256-GCM or ChaCha20-Poly1305 |
//! | [`cnsa2_provider`] | SecP384r1MLKEM1024, with TLS13\_AES\_256\_GCM\_SHA384 and ECDSA P-384 alone | no |
//! | [`compat_provider`] | X25519, P-256, P-384, every suite: the default before CNSA 2.0 | yes |
//! | [`hybrid_preferred_provider`] | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, then the three classical groups | yes, over the classical groups |
//! | [`hybrid_provider`] | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768 | no |
//! | [`post_quantum_provider`] | SecP384r1MLKEM1024 | no |
//!
//! Wherever a provider prefers post-quantum key exchange, SecP384r1MLKEM1024
//! comes first. After the 2026 quantum result on Module-LWE, CIRG recommends
//! the highest security level each application can carry, and this library's
//! ontology answers post-quantum questions at category 5. The two ML-KEM-768
//! hybrids, category 3, are there for peers that implement nothing else:
//! X25519MLKEM768 is the hybrid browsers and most servers deploy, and RFC 10024
//! marks it Recommended. That is why this crate offers a category-3 group at
//! all, which the ontology's `prefer-the-highest-security-level` constraint
//! asks to be told.
//!
//! The order governs what this crate *offers* as a client. A rustls 0.23
//! server picks from the client's list in the client's order, so a server
//! running [`provider`] answers a browser that offers X25519MLKEM768 first
//! with X25519MLKEM768: browsers get the post-quantum fallback, and
//! SecP384r1MLKEM1024 needs a client that offers it, such as this crate or
//! OpenSSL 3.5 and later. A server that must have category 5 should run
//! [`post_quantum_provider`] or [`cnsa2_provider`].
//!
//! [`provider`] and [`compat_provider`] use `ic_mlkem`. For the generic
//! providers the ML-KEM implementation is the application's: pass
//! `ic_mlkem::MlKem1024` and `ic_mlkem::MlKem768`, or any other
//! implementation of the `ic_core::traits` interfaces. Under
//! `ic_approved_only` X25519MLKEM768 is left out, with X25519 and
//! ChaCha20-Poly1305.
//!
//! # Disabled assumptions
//!
//! An assumption switched off with `ic_fips::disable_assumption` is honoured
//! by every provider here, whether or not the application runs under the FIPS
//! module: a suite or group that rests on it is not offered by a provider
//! built afterwards, and a key exchange, a signature verification or a
//! signature that rests on it is refused by a provider built before. A hybrid
//! group goes when either half's assumption does. See
//! `ic_fips::assumption_allowed`.
//!
//! # What is not provided
//!
//! - **ML-KEM alone.** verified-garbage's provider also offers the pure
//!   MLKEM768 and MLKEM1024 groups. This one does not, deliberately: that is
//!   lattice cryptography alone, which the ontology's `no-lattice-alone` rule,
//!   at critical severity, forbids. Every post-quantum group here is a hybrid.
//! - **ML-DSA in TLS.** draft-ietf-tls-mldsa signs the handshake with ML-DSA
//!   alone, which the same rule forbids, so it is neither produced nor
//!   verified. Verification is no exception: a certificate whose only
//!   signature is ML-DSA authenticates the peer on lattices alone. The
//!   composite ML-DSA schemes of `ic_sig::composite` are the policy's answer,
//!   but their TLS codepoints are still TBD in draft-ietf-tls-composite-mldsa-00,
//!   and a guessed codepoint interoperates with nothing, so they are not
//!   offered either.
//! - **RSA above 4096 bits.** `ic_rsa` takes moduli of 2048 to 4096 bits, so a
//!   chain with an RSA-8192 key fails here where verified-garbage's provider
//!   accepts it.
//! - **RSA below 2048 bits.** Refused, deliberately, when verifying and when
//!   loading a key to sign with. See `crate::verify`.
//! - **The mismatched ECDSA pairings.** A P-256 key signed with SHA-384, or
//!   the reverse. See `crate::verify`.
//! - **FIPS validation.** Every `fips()` in this crate returns `false`, because
//!   rustls is asking about a certificate and IronCrypto holds none.
//!
//! [rustls]: https://docs.rs/rustls

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::all)]

extern crate alloc;

mod aead;
mod agility;
mod hash;
mod hmac;
mod hybrid_kx;
mod kx;
mod quic;
mod sign;
mod verify;

pub mod diagnostics;

use alloc::sync::Arc;
use alloc::vec::Vec;

use ic_core::traits::{MlKem1024, MlKem768};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::{SignatureScheme, SupportedCipherSuite};

pub mod random;
pub mod suites;
pub mod ticketer;

/// The default provider: CNSA 2.0 first, post-quantum fallback, TLS 1.3.
///
/// Key exchange offers SecP384r1MLKEM1024 first, then X25519MLKEM768 and
/// SecP256r1MLKEM768, and no classical group; the cipher suites are
/// `TLS13_AES_256_GCM_SHA384`, then `TLS13_CHACHA20_POLY1305_SHA256`, and no
/// AES-128. A peer that offers only classical groups, or only TLS 1.2, is
/// refused; [`compat_provider`] is the opt-out for those. Classical peer
/// signatures still verify, for the web PKI, and [`diagnostics::assess`]
/// says when a connection fell short of the CNSA 2.0 choice and why. See the
/// crate documentation.
///
/// Until CNSA 2.0 became the default this was what [`compat_provider`] is
/// now. It follows the profile and the NSA advisory PP-26-4956; it is not a
/// validated module.
pub fn provider() -> CryptoProvider {
    agility::honour_disabled(CryptoProvider {
        cipher_suites: default_cipher_suites().to_vec(),
        kx_groups: default_kx_groups().to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &random::Random,
        key_provider: &sign::Keys,
    })
}

/// The compatibility provider: the default before CNSA 2.0, for peers that
/// offer only classical key exchange or only TLS 1.2.
///
/// X25519, P-256 and P-384 key exchange, all nine suites of [`suites::ALL`]
/// (AES-128 and TLS 1.2 included), and the same signature verification as
/// [`provider`]. Nothing here is post-quantum: traffic it protects is open to
/// harvest-now-decrypt-later. Choose it by name, for a peer that cannot be
/// upgraded, and prefer [`hybrid_preferred_provider`], which offers the
/// hybrids first and still reaches a classical peer.
pub fn compat_provider() -> CryptoProvider {
    agility::honour_disabled(CryptoProvider {
        cipher_suites: suites::ALL.to_vec(),
        kx_groups: classical_kx_groups().to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &random::Random,
        key_provider: &sign::Keys,
    })
}

/// [`compat_provider`], ready to hand to a rustls builder.
pub fn arc_compat_provider() -> Arc<CryptoProvider> {
    Arc::new(compat_provider())
}

/// The default for the client side: [`provider`]'s preference, with a
/// classical last resort that is reported. **Client side only.**
///
/// Key exchange offers SecP384r1MLKEM1024, X25519MLKEM768 and
/// SecP256r1MLKEM768 first, then P-384, X25519 and P-256 for a server that
/// offers no post-quantum hybrid. Suites are `TLS13_AES_256_GCM_SHA384` and
/// `TLS13_CHACHA20_POLY1305_SHA256`, then, for a TLS 1.2-only server, ECDHE
/// with AES-256-GCM or ChaCha20-Poly1305 under an ECDSA or RSA certificate.
/// No AES-128, no CBC, no RSA key transport, no finite-field DH. TLS 1.3 is
/// preferred whenever the server has it, as rustls always does.
///
/// Classical key exchange is not quantum-safe: traffic recorded now could be
/// decrypted by a future quantum computer. [`diagnostics::assess`] reports
/// such a connection as [`diagnostics::Outcome::NotQuantumSafe`], with what
/// was negotiated, why, and what the server can enable; check it after each
/// handshake and log or refuse as the application decides.
///
/// Do not build a `ServerConfig` from this provider: a server built from it
/// would accept classical clients. Servers run [`provider`] (post-quantum
/// only) or [`cnsa2_provider`] (CNSA 2.0 only); a server that must accept
/// classical clients names [`compat_provider`] instead.
pub fn client_provider() -> CryptoProvider {
    agility::honour_disabled(CryptoProvider {
        cipher_suites: CLIENT_SUITES.to_vec(),
        kx_groups: client_kx_groups().to_vec(),
        signature_verification_algorithms: SUPPORTED_SIG_ALGS,
        secure_random: &random::Random,
        key_provider: &sign::Keys,
    })
}

/// [`client_provider`], ready to hand to a rustls `ClientConfig` builder.
pub fn arc_client_provider() -> Arc<CryptoProvider> {
    Arc::new(client_provider())
}

/// The TLS 1.3 provider that requires category-5 hybrid key exchange.
///
/// Uses SecP384r1MLKEM1024 ([RFC 10024]) as the sole key exchange group.
/// Supply the `ic_mlkem::MlKem1024` backend from the application. A peer that
/// offers only classical groups, or only the ML-KEM-768 hybrids, cannot
/// negotiate with this provider.
///
/// Authentication continues to use the configured certificates and
/// signature schemes.
///
/// Use fresh client and server configurations, session stores, and ticket
/// keys when enabling this policy. Keep early data disabled for data that
/// requires the protection of a fresh hybrid handshake.
///
/// [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024.html
pub fn post_quantum_provider<K: MlKem1024 + 'static>() -> CryptoProvider {
    tls13_only_with(alloc::vec![secp384r1_mlkem1024::<K>()])
}

/// The exclusive CNSA 2.0 profile, for national security systems.
///
/// Nothing outside the profile is offered, accepted, verified or signed:
///
/// | | the one choice |
/// |---|---|
/// | protocol | TLS 1.3 |
/// | cipher suite | `TLS13_AES_256_GCM_SHA384` |
/// | key exchange | SecP384r1MLKEM1024 ([RFC 10024]): ML-KEM-1024 with ECDH on P-384 |
/// | signatures, verified and made | `ecdsa_secp384r1_sha384` |
///
/// This is the profile the NSA's cybersecurity advisory PP-26-4956
/// ("Immediate Actions to Push Toward Post-Quantum", December 2026,
/// <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>)
/// asks for in its action 5, "configure the product to exclusively use the
/// approved cryptography profile", built from its Table I (CNSA 2.0: AES-256,
/// ML-KEM-1024, SHA-384) with P-384 from its Table II (CNSA 1.0) as the
/// hybrid's classical half and as the signature, since this library deploys
/// no lattice scheme alone. Authentication is ECDSA P-384, CNSA 1.0, until a
/// composite ML-DSA-87 + ECDSA P-384 signature has a TLS codepoint; ML-DSA
/// alone is never offered. RSA is not accepted at all, at any size.
///
/// Its key provider loads ECDSA P-384 keys only, and refuses any other with
/// an error that says so. The ML-KEM-1024 implementation is the
/// application's, as for [`post_quantum_provider`].
///
/// A profile built from CNSA 2.0 algorithms is not a CNSA 2.0 deployment:
/// that also needs validated modules, and IronCrypto holds no CMVP
/// certificate. Nothing here implies NSA approval or endorsement.
///
/// [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024.html
pub fn cnsa2_provider<K: MlKem1024 + 'static>() -> CryptoProvider {
    agility::honour_disabled(CryptoProvider {
        cipher_suites: alloc::vec![suites::TLS13_AES_256_GCM_SHA384],
        kx_groups: alloc::vec![secp384r1_mlkem1024::<K>()],
        signature_verification_algorithms: CNSA2_SIG_ALGS,
        secure_random: &random::Random,
        key_provider: &sign::Cnsa2Keys,
    })
}

/// [`cnsa2_provider`], ready to hand to a rustls builder.
pub fn arc_cnsa2_provider<K: MlKem1024 + 'static>() -> Arc<CryptoProvider> {
    Arc::new(cnsa2_provider::<K>())
}

/// [`cnsa2_provider`]'s signature verification: ECDSA P-384 with SHA-384,
/// for certificate chains and for the handshake, and nothing else.
pub static CNSA2_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&verify::ECDSA_P384_SHA384 as &dyn SignatureVerificationAlgorithm],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP384_SHA384,
        &[&verify::ECDSA_P384_SHA384 as &dyn SignatureVerificationAlgorithm],
    )],
};

/// The hybrid-only provider, ready to hand to a rustls builder.
pub fn arc_post_quantum_provider<K: MlKem1024 + 'static>() -> Arc<CryptoProvider> {
    Arc::new(post_quantum_provider::<K>())
}

/// The TLS 1.3 provider that requires hybrid key exchange: category 5 where
/// the peer has it, category 3 where it does not.
///
/// Offers [`hybrid_kx_groups`]: SecP384r1MLKEM1024 first, then
/// X25519MLKEM768 and SecP256r1MLKEM768 for peers that implement only those.
/// A peer that offers only classical groups cannot negotiate with it. The
/// crate documentation says why the category-3 groups are here, and what the
/// order does and does not decide.
pub fn hybrid_provider<K1024, K768>() -> CryptoProvider
where
    K1024: MlKem1024 + 'static,
    K768: MlKem768 + 'static,
{
    tls13_only_with(hybrid_kx_groups::<K1024, K768>())
}

/// [`hybrid_provider`], ready to hand to a rustls builder.
pub fn arc_hybrid_provider<K1024, K768>() -> Arc<CryptoProvider>
where
    K1024: MlKem1024 + 'static,
    K768: MlKem768 + 'static,
{
    Arc::new(hybrid_provider::<K1024, K768>())
}

/// The provider that prefers hybrid key exchange and falls back to classical.
///
/// Every suite of [`compat_provider`], with the groups of [`hybrid_kx_groups`]
/// ahead of [`classical_kx_groups`]. Against a peer with a hybrid group it negotiates
/// one; against a classical peer, or over TLS 1.2, it negotiates a classical
/// group. So it does not *require* post-quantum key exchange: use
/// [`hybrid_provider`] or [`post_quantum_provider`] for that.
pub fn hybrid_preferred_provider<K1024, K768>() -> CryptoProvider
where
    K1024: MlKem1024 + 'static,
    K768: MlKem768 + 'static,
{
    let mut p = compat_provider();
    let mut groups = hybrid_kx_groups::<K1024, K768>();
    groups.extend_from_slice(classical_kx_groups());
    p.kx_groups = groups;
    agility::honour_disabled(p)
}

/// [`hybrid_preferred_provider`], ready to hand to a rustls builder.
pub fn arc_hybrid_preferred_provider<K1024, K768>() -> Arc<CryptoProvider>
where
    K1024: MlKem1024 + 'static,
    K768: MlKem768 + 'static,
{
    Arc::new(hybrid_preferred_provider::<K1024, K768>())
}

/// The RFC 10024 hybrid groups, strongest first: SecP384r1MLKEM1024, then
/// X25519MLKEM768 and SecP256r1MLKEM768.
///
/// X25519MLKEM768 is left out under `ic_approved_only`, with X25519. To build
/// a provider of your own from these, keep SecP384r1MLKEM1024 first.
pub fn hybrid_kx_groups<K1024, K768>() -> Vec<&'static dyn SupportedKxGroup>
where
    K1024: MlKem1024 + 'static,
    K768: MlKem768 + 'static,
{
    alloc::vec![
        secp384r1_mlkem1024::<K1024>(),
        #[cfg(not(ic_approved_only))]
        x25519_mlkem768::<K768>(),
        secp256r1_mlkem768::<K768>(),
    ]
}

/// SecP384r1MLKEM1024, `NamedGroup` 0x11ED: ECDH on P-384 and ML-KEM-1024,
/// security category 5 ([RFC 10024] §7.3). TLS 1.3 only.
///
/// [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024.html
pub fn secp384r1_mlkem1024<K: MlKem1024 + 'static>() -> &'static dyn SupportedKxGroup {
    hybrid_kx::group::<hybrid_kx::Kem1024<K>, hybrid_kx::SecP384r1MlKem1024>()
}

/// X25519MLKEM768, `NamedGroup` 0x11EC: ML-KEM-768 and X25519, security
/// category 3 ([RFC 10024] §7.1). TLS 1.3 only. ML-KEM's part comes first, in
/// both shares and in the secret.
///
/// [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024.html
#[cfg(not(ic_approved_only))]
pub fn x25519_mlkem768<K: MlKem768 + 'static>() -> &'static dyn SupportedKxGroup {
    hybrid_kx::group::<hybrid_kx::Kem768<K>, hybrid_kx::X25519MlKem768>()
}

/// SecP256r1MLKEM768, `NamedGroup` 0x11EB: ECDH on P-256 and ML-KEM-768,
/// security category 3 ([RFC 10024] §7.2). TLS 1.3 only.
///
/// [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024.html
pub fn secp256r1_mlkem768<K: MlKem768 + 'static>() -> &'static dyn SupportedKxGroup {
    hybrid_kx::group::<hybrid_kx::Kem768<K>, hybrid_kx::SecP256r1MlKem768>()
}

/// [`compat_provider`]'s TLS 1.3 suites, with `groups` as its only key
/// exchange. These providers keep AES-128, as they had it before CNSA 2.0
/// became the default.
fn tls13_only_with(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
    let mut p = compat_provider();
    p.cipher_suites
        .retain(|suite| matches!(suite, SupportedCipherSuite::Tls13(_)));
    p.kx_groups = groups;
    agility::honour_disabled(p)
}

/// The cipher suites [`provider`] offers: `TLS13_AES_256_GCM_SHA384`, CNSA
/// 2.0's, then `TLS13_CHACHA20_POLY1305_SHA256` (left out under
/// `ic_approved_only`). No AES-128 and no TLS 1.2.
pub fn default_cipher_suites() -> &'static [SupportedCipherSuite] {
    DEFAULT_SUITES
}

static DEFAULT_SUITES: &[SupportedCipherSuite] = &[
    suites::TLS13_AES_256_GCM_SHA384,
    #[cfg(not(ic_approved_only))]
    suites::TLS13_CHACHA20_POLY1305_SHA256,
];

/// The key exchange groups [`provider`] offers, over `ic_mlkem`:
/// SecP384r1MLKEM1024, CNSA 2.0's ML-KEM-1024 with P-384, then the
/// post-quantum fallbacks X25519MLKEM768 (left out under `ic_approved_only`)
/// and SecP256r1MLKEM768. No classical group.
pub fn default_kx_groups() -> &'static [&'static dyn SupportedKxGroup] {
    DEFAULT_KX_GROUPS
}

static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &hybrid_kx::DEFAULT_SECP384R1_MLKEM1024,
    #[cfg(not(ic_approved_only))]
    &hybrid_kx::DEFAULT_X25519_MLKEM768,
    &hybrid_kx::DEFAULT_SECP256R1_MLKEM768,
];

/// The key exchange groups [`client_provider`] offers: [`default_kx_groups`],
/// then the classical last resort in the order P-384, X25519 (left out under
/// `ic_approved_only`), P-256.
pub fn client_kx_groups() -> &'static [&'static dyn SupportedKxGroup] {
    CLIENT_KX_GROUPS
}

static CLIENT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    &hybrid_kx::DEFAULT_SECP384R1_MLKEM1024,
    #[cfg(not(ic_approved_only))]
    &hybrid_kx::DEFAULT_X25519_MLKEM768,
    &hybrid_kx::DEFAULT_SECP256R1_MLKEM768,
    &kx::SECP384R1,
    #[cfg(not(ic_approved_only))]
    &kx::X25519,
    &kx::SECP256R1,
];

/// [`client_provider`]'s suites: the default's two TLS 1.3 suites, then
/// TLS 1.2 ECDHE with an AEAD, AES-256-GCM before ChaCha20-Poly1305.
static CLIENT_SUITES: &[SupportedCipherSuite] = &[
    suites::TLS13_AES_256_GCM_SHA384,
    #[cfg(not(ic_approved_only))]
    suites::TLS13_CHACHA20_POLY1305_SHA256,
    suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    #[cfg(not(ic_approved_only))]
    suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    #[cfg(not(ic_approved_only))]
    suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// The classical key exchange groups, for [`compat_provider`] and
/// [`hybrid_preferred_provider`]: what the default offered before CNSA 2.0.
///
/// X25519 first: it is fast, has no point validation to get wrong, and no
/// invalid-curve attack surface. The NIST curves follow for peers that require
/// them.
pub fn classical_kx_groups() -> &'static [&'static dyn SupportedKxGroup] {
    KX_GROUPS
}

static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    #[cfg(not(ic_approved_only))]
    &kx::X25519,
    &kx::SECP256R1,
    &kx::SECP384R1,
];

/// Signature verification algorithms, for certificate chains and for the
/// handshake.
/// `all` is what certificate chains are verified with, and `mapping` is what
/// the handshake signature is looked up in. Both are needed: a chain signed
/// with PKCS#1 v1.5 can carry a key that then signs the handshake with PSS, and
/// TLS 1.3 requires exactly that combination.
pub static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &verify::ECDSA_P256_SHA256 as &dyn SignatureVerificationAlgorithm,
        &verify::ECDSA_P384_SHA384 as &dyn SignatureVerificationAlgorithm,
        &verify::ECDSA_P521_SHA512 as &dyn SignatureVerificationAlgorithm,
        // In parentheses because a cast cannot carry an attribute.
        #[cfg(not(ic_approved_only))]
        (&verify::ED25519 as &dyn SignatureVerificationAlgorithm),
        &verify::RSA_PKCS1_SHA256 as &dyn SignatureVerificationAlgorithm,
        &verify::RSA_PKCS1_SHA384 as &dyn SignatureVerificationAlgorithm,
        &verify::RSA_PKCS1_SHA512 as &dyn SignatureVerificationAlgorithm,
        &verify::RSA_PSS_SHA256 as &dyn SignatureVerificationAlgorithm,
        &verify::RSA_PSS_SHA384 as &dyn SignatureVerificationAlgorithm,
        &verify::RSA_PSS_SHA512 as &dyn SignatureVerificationAlgorithm,
    ],
    // The order rustls advertises the schemes in: ECDSA P-384 first, CNSA
    // 1.0's and the composite's classical half, then P-521, then the rest the
    // web PKI needs. There is no post-quantum scheme to put ahead of it: ML-DSA
    // alone is refused, and the composite has no TLS codepoint yet.
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&verify::ECDSA_P384_SHA384 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[&verify::ECDSA_P521_SHA512 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&verify::ECDSA_P256_SHA256 as &dyn SignatureVerificationAlgorithm],
        ),
        #[cfg(not(ic_approved_only))]
        (
            SignatureScheme::ED25519,
            &[&verify::ED25519 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[&verify::RSA_PSS_SHA512 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[&verify::RSA_PSS_SHA384 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PSS_SHA256,
            &[&verify::RSA_PSS_SHA256 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA512,
            &[&verify::RSA_PKCS1_SHA512 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[&verify::RSA_PKCS1_SHA384 as &dyn SignatureVerificationAlgorithm],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA256,
            &[&verify::RSA_PKCS1_SHA256 as &dyn SignatureVerificationAlgorithm],
        ),
    ],
};

/// [`provider`], ready to hand to a rustls builder.
pub fn arc_provider() -> Arc<CryptoProvider> {
    Arc::new(provider())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid_kx::doubles::{TestKem1024, TestKem768};

    /// Everything the module documentation promises must actually be offered.
    ///
    /// A provider that silently omits a suite does not fail; it negotiates
    /// something else, or nothing, and the reason is several layers away from
    /// whoever has to debug it.
    #[cfg(not(ic_approved_only))]
    #[test]
    fn the_compat_provider_offers_what_it_says_it_does() {
        let p = compat_provider();

        // Nine suites: three AEADs for TLS 1.3, and the same three for TLS 1.2
        // once with an ECDSA certificate and once with an RSA one. The literal
        // is here to catch a *removal*, which the list below cannot: dropping a
        // suite and its expectation together would otherwise pass.
        assert_eq!(p.cipher_suites.len(), 9, "{:?}", p.cipher_suites);
        let names: alloc::vec::Vec<_> = p
            .cipher_suites
            .iter()
            .map(|s| alloc::format!("{:?}", s.suite()))
            .collect();
        for want in [
            "TLS13_AES_256_GCM_SHA384",
            "TLS13_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS13_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ] {
            assert!(
                names.iter().any(|n| n == want),
                "{want} is missing: {names:?}"
            );
        }

        // Three key exchange groups, X25519 preferred.
        assert_eq!(p.kx_groups.len(), 3);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519);

        // Three ECDSA pairings, Ed25519, and six RSA ones, with a mapping each.
        assert_eq!(p.signature_verification_algorithms.all.len(), 10);
        assert_eq!(p.signature_verification_algorithms.mapping.len(), 10);
    }

    /// Under `ic_approved_only` the provider offers AES-GCM, the NIST curves and
    /// ECDSA and RSA, and nothing else: no ChaCha20-Poly1305 suite, no X25519,
    /// no Ed25519 in either direction.
    ///
    /// An Ed25519 key cannot be refused at compile time, since it arrives as
    /// data, so loading one is refused with a message that says why.
    #[cfg(ic_approved_only)]
    #[test]
    fn an_approved_only_provider_offers_only_approved_algorithms() {
        use rustls::crypto::KeyProvider;

        let p = compat_provider();
        let names: alloc::vec::Vec<_> = p
            .cipher_suites
            .iter()
            .map(|s| alloc::format!("{:?}", s.suite()))
            .collect();
        assert_eq!(
            names,
            [
                "TLS13_AES_256_GCM_SHA384",
                "TLS13_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            ]
        );

        let groups: alloc::vec::Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [rustls::NamedGroup::secp256r1, rustls::NamedGroup::secp384r1]
        );

        // Three ECDSA pairings and six RSA ones.
        assert_eq!(p.signature_verification_algorithms.all.len(), 9);
        assert_eq!(p.signature_verification_algorithms.mapping.len(), 9);
        assert!(p
            .signature_verification_algorithms
            .mapping
            .iter()
            .all(|(scheme, _)| *scheme != rustls::SignatureScheme::ED25519));

        // The default: AES-256-GCM alone, and the two hybrids without X25519.
        let d = provider();
        let names: alloc::vec::Vec<_> = d.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(names, [rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]);
        assert_eq!(
            group_codepoints(&d),
            [SECP384R1_MLKEM1024, SECP256R1_MLKEM768]
        );

        let mut der = [0u8; 128];
        let n = ic_pkix::PrivateKeyInfo::Ed25519(&[9u8; 32])
            .to_der(&mut der)
            .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(der[..n].to_vec().into());
        let refused = sign::Keys.load_private_key(key).unwrap_err();
        assert!(
            alloc::format!("{refused}").contains("ic_approved_only"),
            "{refused}"
        );
    }

    fn group_codepoints(p: &CryptoProvider) -> Vec<u16> {
        p.kx_groups.iter().map(|g| u16::from(g.name())).collect()
    }

    /// RFC 10024's codepoints, written out rather than read from the groups.
    const SECP384R1_MLKEM1024: u16 = 0x11ed;
    const X25519_MLKEM768: u16 = 0x11ec;
    const SECP256R1_MLKEM768: u16 = 0x11eb;

    /// The pure ML-KEM groups of draft-ietf-tls-mlkem. No provider may offer
    /// them: that is lattice cryptography alone.
    const PURE_MLKEM: [u16; 3] = [0x0200, 0x0201, 0x0202];

    fn tls13_only(p: &Arc<CryptoProvider>) {
        assert!(p
            .cipher_suites
            .iter()
            .all(|suite| suite.version() == &rustls::version::TLS13));
        assert!(
            rustls::ClientConfig::builder_with_provider(Arc::clone(p))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .is_err(),
            "a TLS 1.3-only provider accepted TLS 1.2"
        );
    }

    /// The default is CNSA 2.0 first with a post-quantum fallback: TLS 1.3,
    /// SecP384r1MLKEM1024 first, then the other hybrids and no classical
    /// group; AES-256-GCM first, ChaCha20-Poly1305 second, no AES-128; and
    /// ECDSA P-384 first among the schemes it advertises. Classical peer
    /// signatures still verify.
    #[test]
    fn the_default_provider_is_cnsa_first_with_a_pq_fallback() {
        let p = arc_provider();
        let hybrids: &[u16] = if cfg!(ic_approved_only) {
            &[SECP384R1_MLKEM1024, SECP256R1_MLKEM768]
        } else {
            &[SECP384R1_MLKEM1024, X25519_MLKEM768, SECP256R1_MLKEM768]
        };
        assert_eq!(group_codepoints(&p), hybrids);
        for group in &p.kx_groups {
            let ids = agility::group_ids(group.name()).unwrap();
            assert!(ids.len() == 2, "{:?} is not a hybrid", group.name());
        }

        let suites: Vec<rustls::CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        let want: &[rustls::CipherSuite] = if cfg!(ic_approved_only) {
            &[rustls::CipherSuite::TLS13_AES_256_GCM_SHA384]
        } else {
            &[
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ]
        };
        assert_eq!(suites, want);
        tls13_only(&p);

        let algs = &p.signature_verification_algorithms;
        assert_eq!(algs.mapping[0].0, SignatureScheme::ECDSA_NISTP384_SHA384);
        assert!(algs
            .mapping
            .iter()
            .any(|(s, _)| *s == SignatureScheme::RSA_PSS_SHA256));
        assert!(algs
            .mapping
            .iter()
            .any(|(s, _)| *s == SignatureScheme::ECDSA_NISTP256_SHA256));

        // The same, through the two functions it is built from.
        assert_eq!(default_kx_groups().len(), hybrids.len());
        assert_eq!(default_cipher_suites().len(), want.len());
    }

    /// The client-side default (owner amendment D5a): the default's hybrids
    /// and suites first, then P-384, X25519, P-256, then TLS 1.2 ECDHE with
    /// AES-256-GCM or ChaCha20-Poly1305 only.
    #[test]
    fn the_client_provider_adds_a_classical_last_resort_in_order() {
        let p = client_provider();
        let mut want: Vec<u16> = group_codepoints(&provider());
        if cfg!(ic_approved_only) {
            want.extend([0x0018, 0x0017]);
        } else {
            want.extend([0x0018, 0x001d, 0x0017]);
        }
        assert_eq!(group_codepoints(&p), want);

        let suites: Vec<rustls::CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        let tls13 = provider().cipher_suites.len();
        assert_eq!(&p.cipher_suites[..tls13], &provider().cipher_suites[..]);
        use rustls::CipherSuite as C;
        let want_tls12: &[C] = if cfg!(ic_approved_only) {
            &[
                C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ]
        } else {
            &[
                C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ]
        };
        assert_eq!(&suites[tls13..], want_tls12);
        for s in &suites {
            let name = s.as_str().unwrap();
            assert!(!name.contains("AES_128"), "{name}");
            assert!(!name.contains("CBC"), "{name}");
        }
        assert_eq!(client_kx_groups().len(), want.len());
    }

    /// The compat provider is the default before CNSA 2.0, unchanged: the
    /// three classical groups and every suite, TLS 1.2 included.
    #[test]
    fn the_compat_provider_is_the_old_default() {
        let p = compat_provider();
        let classical: Vec<u16> = classical_kx_groups()
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(group_codepoints(&p), classical);
        assert!(classical.iter().all(|g| !(0x11eb..=0x11ed).contains(g)));
        assert_eq!(p.cipher_suites, suites::ALL);
        assert!(p
            .cipher_suites
            .iter()
            .any(|s| matches!(s, SupportedCipherSuite::Tls12(_))));
    }

    #[test]
    fn the_post_quantum_provider_offers_only_the_category_5_hybrid_in_tls13() {
        let p = arc_post_quantum_provider::<TestKem1024>();
        assert_eq!(group_codepoints(&p), [SECP384R1_MLKEM1024]);
        tls13_only(&p);
    }

    /// Every provider that prefers post-quantum key exchange puts
    /// SecP384r1MLKEM1024 first: category 3 does not displace category 5.
    #[test]
    fn every_hybrid_provider_puts_secp384r1_mlkem1024_first() {
        let hybrid = arc_hybrid_provider::<TestKem1024, TestKem768>();
        let preferred = arc_hybrid_preferred_provider::<TestKem1024, TestKem768>();
        let pq = arc_post_quantum_provider::<TestKem1024>();
        let default = arc_provider();
        for p in [&hybrid, &preferred, &pq, &default] {
            assert_eq!(
                u16::from(p.kx_groups[0].name()),
                SECP384R1_MLKEM1024,
                "{:?}",
                p.kx_groups
            );
        }

        let hybrids: &[u16] = if cfg!(ic_approved_only) {
            &[SECP384R1_MLKEM1024, SECP256R1_MLKEM768]
        } else {
            &[SECP384R1_MLKEM1024, X25519_MLKEM768, SECP256R1_MLKEM768]
        };
        assert_eq!(group_codepoints(&hybrid), hybrids);
        tls13_only(&hybrid);

        // The hybrids, then the classical groups in their own order, and every
        // suite, TLS 1.2's included.
        let classical: Vec<u16> = classical_kx_groups()
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(group_codepoints(&preferred), [hybrids, &classical].concat());
        assert_eq!(preferred.cipher_suites, compat_provider().cipher_suites);
    }

    /// CSA action 5, "configure the product to exclusively use the approved
    /// cryptography profile": everything the CNSA 2.0 provider offers or
    /// accepts is enumerated, and anything outside the profile fails.
    ///
    /// The profile is written out here, from PP-26-4956 Table I and Table II
    /// and decision D3 (ECDSA P-384 authentication until a composite has a
    /// TLS codepoint), rather than read from the provider; and every
    /// component's ontology entries must also be members of
    /// `ic_ontology::profile::CNSA_2_0`. The key provider's half is
    /// `sign::tests::the_cnsa2_key_provider_signs_with_p384_alone`.
    #[test]
    fn the_cnsa2_provider_offers_and_accepts_nothing_outside_the_profile() {
        use rustls::pki_types::alg_id;
        use rustls::CipherSuite;
        const SUITES: [CipherSuite; 1] = [CipherSuite::TLS13_AES_256_GCM_SHA384];
        const GROUPS: [u16; 1] = [SECP384R1_MLKEM1024];
        const SCHEMES: [SignatureScheme; 1] = [SignatureScheme::ECDSA_NISTP384_SHA384];
        let cnsa = &ic_ontology::profile::CNSA_2_0;
        let in_profile = |ids: Option<&[&str]>| {
            let ids = ids.expect("an ontology mapping for every component");
            for id in ids {
                assert!(cnsa.permits(id), "{id} is outside CNSA 2.0");
            }
        };

        let p = arc_cnsa2_provider::<TestKem1024>();
        for suite in &p.cipher_suites {
            assert!(
                SUITES.contains(&suite.suite()),
                "{:?} offered",
                suite.suite()
            );
            in_profile(agility::suite_ids(suite.suite()));
        }
        for group in &p.kx_groups {
            let codepoint = u16::from(group.name());
            assert!(GROUPS.contains(&codepoint), "{codepoint:#06x} offered");
            in_profile(agility::group_ids(group.name()));
        }
        let algs = &p.signature_verification_algorithms;
        let p384_sha384 = |a: &&dyn SignatureVerificationAlgorithm| {
            a.public_key_alg_id() == alg_id::ECDSA_P384
                && a.signature_alg_id() == alg_id::ECDSA_SHA384
        };
        for a in algs.all {
            assert!(
                p384_sha384(a),
                "a chain signature outside the profile is accepted: {:?}",
                a.signature_alg_id()
            );
        }
        for (scheme, verifiers) in algs.mapping {
            assert!(SCHEMES.contains(scheme), "{scheme:?} accepted");
            in_profile(agility::scheme_id(*scheme));
            assert!(verifiers.iter().all(p384_sha384), "{scheme:?}");
        }
        // And each of the profile's is there: an empty provider is not
        // exclusive, it is broken.
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(group_codepoints(&p), GROUPS);
        assert_eq!(algs.all.len(), 1);
        assert_eq!(algs.mapping.len(), 1);
        tls13_only(&p);
        assert!(!p.fips());
    }

    #[test]
    fn no_provider_offers_ml_kem_alone() {
        for p in [
            cnsa2_provider::<TestKem1024>(),
            provider(),
            compat_provider(),
            post_quantum_provider::<TestKem1024>(),
            hybrid_provider::<TestKem1024, TestKem768>(),
            hybrid_preferred_provider::<TestKem1024, TestKem768>(),
        ] {
            for codepoint in group_codepoints(&p) {
                assert!(!PURE_MLKEM.contains(&codepoint), "{codepoint:#06x}");
            }
        }
    }

    /// Nothing in the provider may report FIPS validation.
    ///
    /// rustls surfaces this to applications, some of which gate behaviour on
    /// it. IronCrypto holds no CMVP certificate, so every answer here is false
    /// and must stay false -- the same rule
    /// `ic_ontology::runtime::has("fips-validated")` follows.
    #[test]
    fn nothing_claims_fips_validation() {
        assert!(!provider().fips(), "the default provider claims validation");
        assert!(provider().kx_groups.iter().all(|g| !g.fips()));
        let p = compat_provider();
        assert!(!p.fips(), "the provider as a whole claims validation");

        let mut checked = 0;
        for suite in &p.cipher_suites {
            assert!(!suite.fips(), "{:?} claims validation", suite.suite());
            checked += 1;
        }
        for group in &p.kx_groups {
            assert!(!group.fips(), "{:?} claims validation", group.name());
            checked += 1;
        }
        for alg in p.signature_verification_algorithms.all {
            assert!(!alg.fips(), "a signature algorithm claims validation");
            checked += 1;
        }
        // Nine suites, three key exchange groups, ten signature algorithms.
        let floor = if cfg!(ic_approved_only) { 17 } else { 22 };
        assert!(checked >= floor, "only {checked} components examined");

        let hybrid = hybrid_preferred_provider::<TestKem1024, TestKem768>();
        assert!(!hybrid.fips());
        assert!(hybrid.kx_groups.iter().all(|g| !g.fips()));
    }

    /// The suites must name the hash and HMAC this crate provides, or the key
    /// schedule is someone else's.
    #[test]
    fn the_suites_use_this_provider_for_the_key_schedule() {
        use rustls::crypto::hash::HashAlgorithm;

        for suite in suites::ALL {
            let hash = match suite {
                SupportedCipherSuite::Tls13(t) => t.common.hash_provider,
                SupportedCipherSuite::Tls12(t) => t.common.hash_provider,
            };
            assert!(
                matches!(
                    hash.algorithm(),
                    HashAlgorithm::SHA256 | HashAlgorithm::SHA384
                ),
                "{:?} uses an unexpected hash",
                suite.suite()
            );
            assert!(!hash.fips());
        }
    }
}
