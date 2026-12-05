//! Disabled assumptions, honoured in every provider.
//!
//! `ic_fips::disable_assumption` switches off every algorithm that rests on an
//! assumption, for the rest of the process. `ic_fips::check` enforces it only
//! for a caller running under the FIPS module, and a TLS stack mostly is not,
//! so this crate asks `ic_fips::assumption_allowed` itself, which answers in
//! any state of the module:
//!
//! - **When a provider is built**, a cipher suite or key exchange group that
//!   rests on a disabled assumption is left out, so it is not offered and
//!   cannot be negotiated.
//! - **When it is used**, a key exchange refuses to start, a signature
//!   refuses to verify, and a key refuses to sign, if what it rests on has
//!   been disabled since the provider was built. Signature verification
//!   algorithms sit in rustls's `&'static` tables, which cannot be filtered
//!   at run time, so this is where they are refused.
//!
//! A hybrid group is refused when either half's assumption is: falling back
//! to the classical half without saying so is what disabling forbids. For
//! the two-part groups TLS defines this is the answer `ic_ontology::stands`
//! gives, since with one half gone a single part is left and a hybrid needs
//! two. It checks the halves one by one rather than asking `stands`, because
//! no TLS group has an ontology entry of its own, and that is stricter than
//! `stands` on purpose: a group of three parts, should one appear, would be
//! refused when any part fell, until it is given an entry. The key
//! schedule's hash is checked with the cipher suite.

use rustls::crypto::CryptoProvider;
use rustls::{CipherSuite, NamedGroup, SignatureScheme, SupportedCipherSuite};

/// Whether every one of `ids` rests on no disabled assumption. `None`, an
/// algorithm this crate cannot place in the ontology, is refused.
pub(crate) fn allowed(ids: Option<&[&str]>) -> bool {
    ids.is_some_and(|ids| ids.iter().all(|id| ic_fips::assumption_allowed(id)))
}

/// The ontology entries a key exchange group is built from.
pub(crate) fn group_ids(group: NamedGroup) -> Option<&'static [&'static str]> {
    Some(match u16::from(group) {
        0x001d => &["x25519"],
        0x0017 => &["ecdh-p256"],
        0x0018 => &["ecdh-p384"],
        // RFC 10024: SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024.
        0x11eb => &["ml-kem-768", "ecdh-p256"],
        0x11ec => &["ml-kem-768", "x25519"],
        0x11ed => &["ml-kem-1024", "ecdh-p384"],
        _ => return None,
    })
}

/// The ontology entries a cipher suite is built from: its AEAD, and the HKDF
/// (TLS 1.3) or HMAC (TLS 1.2's PRF) of its key schedule.
pub(crate) fn suite_ids(suite: CipherSuite) -> Option<&'static [&'static str]> {
    use CipherSuite as C;
    Some(match suite {
        C::TLS13_AES_256_GCM_SHA384 => &["aes-256-gcm", "hkdf-sha2-384"],
        C::TLS13_AES_128_GCM_SHA256 => &["aes-128-gcm", "hkdf-sha2-256"],
        C::TLS13_CHACHA20_POLY1305_SHA256 => &["chacha20-poly1305", "hkdf-sha2-256"],
        C::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | C::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            &["aes-256-gcm", "hmac-sha2-384"]
        }
        C::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | C::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            &["aes-128-gcm", "hmac-sha2-256"]
        }
        C::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        | C::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => &["chacha20-poly1305", "hmac-sha2-256"],
        _ => return None,
    })
}

/// The ontology entry a signature scheme names.
pub(crate) fn scheme_id(scheme: SignatureScheme) -> Option<&'static [&'static str]> {
    use SignatureScheme as S;
    Some(match scheme {
        S::ECDSA_NISTP256_SHA256 => &["ecdsa-p256-sha256"],
        S::ECDSA_NISTP384_SHA384 => &["ecdsa-p384-sha384"],
        S::ECDSA_NISTP521_SHA512 => &["ecdsa-p521-sha512"],
        S::ED25519 => &["ed25519"],
        S::RSA_PKCS1_SHA256 => &["rsa-pkcs1-sha256"],
        S::RSA_PKCS1_SHA384 => &["rsa-pkcs1-sha384"],
        S::RSA_PKCS1_SHA512 => &["rsa-pkcs1-sha512"],
        S::RSA_PSS_SHA256 => &["rsa-pss-sha256"],
        S::RSA_PSS_SHA384 => &["rsa-pss-sha384"],
        S::RSA_PSS_SHA512 => &["rsa-pss-sha512"],
        _ => return None,
    })
}

/// The refusal a key exchange or a signer returns.
pub(crate) fn refused(what: &str) -> rustls::Error {
    rustls::Error::General(alloc::format!(
        "{what} rests on an assumption disabled with ic_fips::disable_assumption"
    ))
}

/// `p` without the suites and groups that rest on a disabled assumption.
pub(crate) fn honour_disabled(mut p: CryptoProvider) -> CryptoProvider {
    p.cipher_suites
        .retain(|s: &SupportedCipherSuite| allowed(suite_ids(s.suite())));
    p.kx_groups.retain(|g| allowed(group_ids(g.name())));
    p
}
