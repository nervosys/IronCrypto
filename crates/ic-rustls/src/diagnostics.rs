//! What a handshake negotiated, measured against the CNSA 2.0 choice.
//!
//! [`crate::provider`] prefers CNSA 2.0 and falls back to another
//! post-quantum hybrid, or to ChaCha20-Poly1305, when the peer has nothing
//! better, and it still accepts the classical certificates of the web PKI.
//! [`crate::client_provider`] goes one step further on the client side and
//! connects to a server that offers only classical key exchange, or only TLS
//! 1.2. Each of those is a decision the application should be able to see.
//! After a handshake, [`assess`] reads the connection and says which it
//! reached; a classical one is `not-quantum-safe`:
//!
//! ```
//! # fn show(conn: &rustls::ClientConnection) {
//! let report = ic_rustls::diagnostics::assess(conn);
//! if report.outcome != ic_rustls::diagnostics::Outcome::Cnsa2 {
//!     eprintln!("{}", report.to_json());
//! }
//! # }
//! ```
//!
//! For each shortfall the report says what was negotiated, why CNSA 2.0 was
//! not reached, and what the peer can enable to reach it. This is diagnostics
//! only: nothing here changes what is sent on the wire.
//!
//! The CNSA 2.0 choice, for TLS: TLS 1.3, SecP384r1MLKEM1024 (0x11ED, RFC
//! 10024), `TLS13_AES_256_GCM_SHA384`, and, where the peer presented a
//! certificate, an ECDSA P-384 key. That follows NSA's advisory PP-26-4956
//! and the CNSA 2.0 profile in `ic_ontology::profile`; it is not a validation.

use alloc::string::String;
use alloc::vec::Vec;

use rustls::{CipherSuite, CommonState, ProtocolVersion};

/// How close a handshake came to the CNSA 2.0 choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// SecP384r1MLKEM1024, `TLS13_AES_256_GCM_SHA384`, and a P-384 peer key
    /// where the peer presented one.
    Cnsa2,
    /// Post-quantum key exchange, but short of the CNSA 2.0 choice: another
    /// hybrid group, another cipher suite, or a classical peer certificate.
    PqFallback,
    /// Classical key exchange alone: **not quantum-safe**. Traffic recorded
    /// now could be decrypted by a future quantum computer.
    /// [`crate::provider`] and [`crate::cnsa2_provider`] never negotiate it;
    /// [`crate::client_provider`] does as a last resort, against a server
    /// that offers nothing better, and [`crate::compat_provider`] and
    /// [`crate::hybrid_preferred_provider`] can.
    NotQuantumSafe,
    /// The handshake has not finished, so there is nothing to assess yet.
    Incomplete,
}

impl Outcome {
    /// Stable identifier, as [`Assessment::to_json`] writes it.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Cnsa2 => "cnsa-2.0",
            Self::PqFallback => "pq-fallback",
            Self::NotQuantumSafe => "not-quantum-safe",
            Self::Incomplete => "incomplete",
        }
    }
}

/// One way the handshake fell short of the CNSA 2.0 choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// What was negotiated.
    pub negotiated: &'static str,
    /// Why CNSA 2.0 was not reached.
    pub why: &'static str,
    /// What the peer can enable to reach it.
    pub recommendation: &'static str,
}

/// What a handshake negotiated, and how it compares with CNSA 2.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// The overall answer.
    pub outcome: Outcome,
    /// The protocol version, once negotiated.
    pub protocol: Option<ProtocolVersion>,
    /// The key exchange group's codepoint, once negotiated.
    pub group: Option<u16>,
    /// The cipher suite, once negotiated.
    pub suite: Option<CipherSuite>,
    /// The algorithm of the peer's end-entity key, as `ic_pkix` names it
    /// (`p384`, `p256`, `rsa`, `ed25519`, ...), or `None` when the peer
    /// presented no certificate, as a client usually does not.
    pub peer_key: Option<&'static str>,
    /// Each shortfall, empty for [`Outcome::Cnsa2`].
    pub findings: Vec<Finding>,
}

/// SecP384r1MLKEM1024, RFC 10024 §7.3.
pub const CNSA2_GROUP: u16 = 0x11ed;

const RECOMMEND_GROUP: &str = "The peer can enable SecP384r1MLKEM1024 (0x11ED, RFC 10024): \
    ic_rustls's default provider offers it first, as do IronSocketLayer's cnsa-2 and \
    post-quantum-hybrid profiles, and OpenSSL 3.5 and later offer it when configured to.";

/// Read what `conn` negotiated. A `ClientConnection` or `ServerConnection`
/// passes as it is, by deref.
pub fn assess(conn: &CommonState) -> Assessment {
    let protocol = conn.protocol_version();
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| u16::from(g.name()));
    let suite = conn.negotiated_cipher_suite().map(|s| s.suite());
    let peer_key = conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|leaf| end_entity_key(leaf.as_ref()));

    let mut findings = Vec::new();
    let (Some(group), Some(suite)) = (group, suite) else {
        return Assessment {
            outcome: Outcome::Incomplete,
            protocol,
            group,
            suite,
            peer_key,
            findings,
        };
    };

    let classical = !matches!(group, 0x11eb..=0x11ed);
    if let Some(f) = group_finding(group) {
        findings.push(f);
    }
    if protocol == Some(ProtocolVersion::TLSv1_2) {
        findings.push(TLS12_FINDING);
    }
    if suite != CipherSuite::TLS13_AES_256_GCM_SHA384 {
        findings.push(suite_finding(suite));
    }
    if let Some(key) = peer_key.filter(|k| *k != "p384") {
        findings.push(peer_key_finding(key));
    }
    let outcome = if classical {
        Outcome::NotQuantumSafe
    } else if findings.is_empty() {
        Outcome::Cnsa2
    } else {
        Outcome::PqFallback
    };
    Assessment {
        outcome,
        protocol,
        group: Some(group),
        suite: Some(suite),
        peer_key,
        findings,
    }
}

/// The name RFC 10024 or RFC 8446 gives a group, for the codepoints this
/// crate can negotiate.
pub fn group_name(codepoint: u16) -> &'static str {
    match codepoint {
        0x11ed => "SecP384r1MLKEM1024",
        0x11ec => "X25519MLKEM768",
        0x11eb => "SecP256r1MLKEM768",
        0x001d => "x25519",
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        _ => "unknown",
    }
}

fn group_finding(group: u16) -> Option<Finding> {
    let negotiated = match group {
        CNSA2_GROUP => return None,
        0x11ec => {
            "Key exchange X25519MLKEM768 (0x11EC): ML-KEM-768 with X25519, a post-quantum hybrid \
             at security category 3, outside CNSA 2.0."
        }
        0x11eb => {
            "Key exchange SecP256r1MLKEM768 (0x11EB): ML-KEM-768 with P-256, a post-quantum \
             hybrid at security category 3, outside CNSA 2.0."
        }
        0x0018 => {
            "Not quantum-safe: key exchange on secp384r1 (P-384) alone, with no post-quantum \
             half. Traffic recorded now could be decrypted by a future quantum computer."
        }
        0x001d => {
            "Not quantum-safe: key exchange on x25519 alone, with no post-quantum half. Traffic \
             recorded now could be decrypted by a future quantum computer."
        }
        0x0017 => {
            "Not quantum-safe: key exchange on secp256r1 (P-256) alone, with no post-quantum \
             half. Traffic recorded now could be decrypted by a future quantum computer."
        }
        _ => {
            "Not quantum-safe: key exchange on a classical group alone, with no post-quantum \
             half. Traffic recorded now could be decrypted by a future quantum computer."
        }
    };
    let why = if matches!(group, 0x11eb | 0x11ec) {
        "CNSA 2.0 was not reached because the peer did not offer SecP384r1MLKEM1024, or chose \
         another group it preferred."
    } else {
        "CNSA 2.0 was not reached, nor any post-quantum hybrid, because the peer offered none: \
         the connection fell back to classical key exchange, which a client provider allows as \
         a last resort. Servers built from the default provider refuse it."
    };
    Some(Finding {
        negotiated,
        why,
        recommendation: RECOMMEND_GROUP,
    })
}

const TLS12_FINDING: Finding = Finding {
    negotiated: "Not quantum-safe: TLS 1.2, which has no post-quantum key exchange, with ECDHE \
                 and an AEAD.",
    why: "The peer does not offer TLS 1.3, so the client fell back to TLS 1.2 as a last resort.",
    recommendation: "The peer can enable TLS 1.3 with SecP384r1MLKEM1024 (0x11ED, RFC 10024), \
                     as ic_rustls's default provider and IronSocketLayer's cnsa-2 profile do.",
};

fn suite_finding(suite: CipherSuite) -> Finding {
    let negotiated = match suite {
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
            "Cipher suite TLS13_CHACHA20_POLY1305_SHA256: a 256-bit key, the default's second \
             option, outside CNSA 2.0."
        }
        CipherSuite::TLS13_AES_128_GCM_SHA256 => {
            "Cipher suite TLS13_AES_128_GCM_SHA256: AES with a 128-bit key, outside CNSA 2.0."
        }
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            "A TLS 1.2 cipher suite, ECDHE with AES-256-GCM: the cipher is CNSA 2.0's, the \
             protocol and key exchange are not."
        }
        _ => "A cipher suite outside CNSA 2.0, which names TLS13_AES_256_GCM_SHA384.",
    };
    Finding {
        negotiated,
        why: "CNSA 2.0 was not reached because the peer did not offer TLS_AES_256_GCM_SHA384, or \
              preferred another suite.",
        recommendation: "The peer can enable TLS_AES_256_GCM_SHA384 and prefer it, as \
                         ic_rustls's default provider and IronSocketLayer's cnsa-2 profile do.",
    }
}

fn peer_key_finding(key: &'static str) -> Finding {
    let negotiated = match key {
        "p256" => "The peer's certificate key is ECDSA P-256, classical, accepted for the web PKI.",
        "p521" => "The peer's certificate key is ECDSA P-521, accepted for the web PKI.",
        "rsa" => "The peer's certificate key is RSA, classical, accepted for the web PKI.",
        "ed25519" => {
            "The peer's certificate key is Ed25519, classical EdDSA, accepted for the web PKI."
        }
        _ => "The peer's certificate key is not ECDSA P-384; it was accepted for the web PKI.",
    };
    Finding {
        negotiated,
        why: "CNSA 2.0 authenticates TLS with ECDSA P-384 until a composite ML-DSA-87 + ECDSA \
              P-384 signature has a TLS codepoint, and the peer's certificate is not P-384. \
              Signatures are not open to harvest-now-decrypt-later, so the default accepts it.",
        recommendation: "The peer can present an ECDSA P-384 certificate chain signed with \
                         SHA-384; ic_rustls::cnsa2_provider accepts nothing else.",
    }
}

/// The end-entity certificate's key algorithm, or `unknown` when it cannot
/// be read. Certificate, then TBSCertificate: version, serial, signature,
/// issuer, validity and subject come before the SubjectPublicKeyInfo.
fn end_entity_key(cert: &[u8]) -> &'static str {
    fn spki(cert: &[u8]) -> Option<&'static str> {
        let mut outer = ic_pkix::der::Reader::new(cert);
        let mut c = outer.sequence().ok()?;
        let mut tbs = c.sequence().ok()?;
        if tbs.peek_tag() == Some(0xa0) {
            tbs.expect(0xa0).ok()?;
        }
        tbs.expect(0x02).ok()?;
        for _ in 0..4 {
            tbs.sequence().ok()?;
        }
        let before = tbs.remaining();
        tbs.sequence().ok()?;
        let der = &before[..before.len() - tbs.remaining().len()];
        let key = ic_pkix::PublicKeyInfo::from_der(der).ok()?;
        Some(key.algorithm().id())
    }
    spki(cert).unwrap_or("unknown")
}

impl Assessment {
    /// Whether the handshake reached the CNSA 2.0 choice.
    pub fn reached_cnsa2(&self) -> bool {
        self.outcome == Outcome::Cnsa2
    }

    /// Whether the key exchange was post-quantum: `Some(false)` for
    /// [`Outcome::NotQuantumSafe`], `None` before the handshake finishes.
    pub fn quantum_safe(&self) -> Option<bool> {
        match self.outcome {
            Outcome::Cnsa2 | Outcome::PqFallback => Some(true),
            Outcome::NotQuantumSafe => Some(false),
            Outcome::Incomplete => None,
        }
    }

    /// The report as one JSON object, for logs and tools:
    ///
    /// ```text
    /// {"outcome":"pq-fallback","cnsa2":false,"quantumSafe":true,"protocol":"TLSv1_3",
    ///  "keyExchange":{"group":"X25519MLKEM768","codepoint":4588,"cnsa2":false},
    ///  "cipherSuite":{"name":"TLS13_AES_256_GCM_SHA384","cnsa2":true},
    ///  "peerKey":null,
    ///  "findings":[{"negotiated":"...","why":"...","recommendation":"..."}]}
    /// ```
    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        field(&mut out, "outcome", &string(self.outcome.id()));
        field(&mut out, "cnsa2", bool_str(self.reached_cnsa2()));
        if let Some(safe) = self.quantum_safe() {
            field(&mut out, "quantumSafe", bool_str(safe));
        } else {
            field(&mut out, "quantumSafe", "null");
        }
        let protocol = self
            .protocol
            .and_then(|p| p.as_str())
            .map(string)
            .unwrap_or_else(|| "null".into());
        field(&mut out, "protocol", &protocol);
        let kx = match self.group {
            Some(g) => alloc::format!(
                "{{\"group\":{},\"codepoint\":{g},\"cnsa2\":{}}}",
                string(group_name(g)),
                bool_str(g == CNSA2_GROUP)
            ),
            None => "null".into(),
        };
        field(&mut out, "keyExchange", &kx);
        let suite = match self.suite {
            Some(s) => alloc::format!(
                "{{\"name\":{},\"cnsa2\":{}}}",
                string(s.as_str().unwrap_or("unknown")),
                bool_str(s == CipherSuite::TLS13_AES_256_GCM_SHA384)
            ),
            None => "null".into(),
        };
        field(&mut out, "cipherSuite", &suite);
        let peer = match self.peer_key {
            Some(k) => alloc::format!(
                "{{\"algorithm\":{},\"cnsa2\":{}}}",
                string(k),
                bool_str(k == "p384")
            ),
            None => "null".into(),
        };
        field(&mut out, "peerKey", &peer);
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                alloc::format!(
                    "{{\"negotiated\":{},\"why\":{},\"recommendation\":{}}}",
                    string(f.negotiated),
                    string(f.why),
                    string(f.recommendation)
                )
            })
            .collect();
        out.push_str("\"findings\":[");
        out.push_str(&findings.join(","));
        out.push_str("]}");
        out
    }
}

fn field(out: &mut String, name: &str, value: &str) {
    out.push('"');
    out.push_str(name);
    out.push_str("\":");
    out.push_str(value);
    out.push(',');
}

fn bool_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// A JSON string literal. Every string here is this crate's own or a rustls
/// enum name, but the escaping is done anyway.
fn string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&alloc::format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(string("a\"b\\c\n"), "\"a\\\"b\\\\c\\u000a\"");
    }

    #[test]
    fn every_negotiable_group_has_a_name() {
        for g in [0x11ed, 0x11ec, 0x11eb, 0x001d, 0x0017, 0x0018] {
            assert_ne!(group_name(g), "unknown", "{g:#06x}");
        }
        assert!(group_finding(CNSA2_GROUP).is_none());
        assert!(group_finding(0x11ec)
            .unwrap()
            .negotiated
            .contains("X25519MLKEM768"));
        for g in [0x0018, 0x001d, 0x0017] {
            let f = group_finding(g).unwrap();
            assert!(f.negotiated.starts_with("Not quantum-safe"), "{g:#06x}");
            assert!(f.negotiated.contains(group_name(g)), "{g:#06x}");
            assert!(f.why.contains("offered none"), "{g:#06x}");
        }
    }

    #[test]
    fn the_recommendation_names_the_cnsa_group_and_does_not_claim_approval() {
        for f in [
            group_finding(0x11ec).unwrap(),
            suite_finding(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
            peer_key_finding("rsa"),
            group_finding(0x001d).unwrap(),
            TLS12_FINDING,
        ] {
            for text in [f.negotiated, f.why, f.recommendation] {
                let lower = text.to_ascii_lowercase();
                for word in ["complian", "validated", "certified", "approved by nsa"] {
                    assert!(!lower.contains(word), "{text}");
                }
            }
        }
        assert!(RECOMMEND_GROUP.contains("SecP384r1MLKEM1024"));
    }
}
