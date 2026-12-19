//! Named algorithm suites: what a profile permits, and nothing else.
//!
//! [`crate::select::Policy`] chooses by thresholds -- a strength floor, a FIPS
//! requirement. Some rules are not thresholds. CNSA 2.0 does not say "at least
//! 192 bits"; it names algorithms, and an algorithm of equal strength that it
//! does not name is not in it. A profile here is that list, each member with
//! the role the profile gives it, tied to registry entries so that it cannot
//! name something this library does not describe.
//!
//! # CNSA 2.0
//!
//! The list is NSA's, as its Cybersecurity Advisory PP-26-4956, *Immediate
//! Actions to Push Toward Post-Quantum* (December 2026, Ver 1.0,
//! <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>;
//! the copy read has SHA-256
//! `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`) states
//! it in its appendix. Table I, "CNSA 2.0 algorithms from CNSS Policy 15
//! (March 2025)": AES with 256-bit keys, ML-KEM-1024, ML-DSA-87, SHA-384 or
//! SHA-512; LMS and XMSS for signing firmware and software, "All parameters
//! approved for all classification levels. LMS SHA-256/192 is recommended.";
//! and SHA3-384 or SHA3-512 "allowed for internal hardware functionality only
//! (e.g., boot-up integrity checks)". Table II, "CNSA 1.0 algorithms from CNSS
//! Policy 15 (October 2016)", gives ECDH and ECDSA on P-384, SHA-384, and
//! RSA and Diffie-Hellman at 3072 bits or more. The NSA-authored IETF
//! drafts `draft-jenkins-cnsa2-pkix-profile-05` and
//! `draft-becker-cnsa2-tls-profile-05`, read on 2026-10-08, agree, and add
//! AES-256 in GCM and SHA-384 for HKDF in TLS.
//!
//! # Hybrid, never lattice alone
//!
//! The profile here is CNSA 2.0's algorithms deployed under this library's
//! rule `no-lattice-alone`: ML-KEM-1024 and ML-DSA-87 are members, because
//! the suite names them, but [`Profile::choose`] never answers with either
//! alone. Key agreement is ML-KEM-1024 with ECDH on P-384, and signing is
//! the composite of ML-DSA-87 and ECDSA on P-384, each half secure on its
//! own. P-384 is Table II's, CNSA 1.0's, and is a member for those halves:
//! ECDH on P-384 never alone, and ECDSA on P-384 alone only to authenticate
//! TLS and SSH until a composite signature has a codepoint there, as the
//! advisory's interim "update to use CNSA 1.0 algorithms" allows. A hybrid
//! is stricter than CNSA 2.0 as listed, not a reading of it.
//!
//! In TLS that is SecP384r1MLKEM1024 (RFC 10024), whose shared secret enters
//! the TLS 1.3 key schedule's HKDF-SHA-384; `ic_rustls::cnsa2_provider` is
//! the exclusive provider. Outside TLS it is MLKEM1024-P384, whose combiner
//! is a bare SHA3-256, and Table I allows SHA-3 only inside hardware: the
//! entry carries that as a serious constraint, so prefer the TLS group where
//! there is a choice, and ask an assessor before using the combiner for a
//! national security system.
//!
//! To encrypt to a public key it is HPKE with MLKEM1024-P384
//! (draft-ietf-hpke-pq-05, KEM 0x0051), as `ic_hpke::pq::Suite::CNSA`:
//! HKDF-SHA384 and AES-256-GCM, the profile's KDF and AEAD. Its KEM is the
//! same MLKEM1024-P384, combiner and all, so it is a member on exactly the
//! same footing and carries the same serious constraint: where a TLS
//! connection would serve, use SecP384r1MLKEM1024 there, and ask an assessor
//! before a national security system relies on it. HPKE with ML-KEM-1024
//! alone is not a member (`no-lattice-alone`), nor HPKE with X-Wing, at
//! category 3 on X25519, nor any of RFC 9180's DHKEM suites, on a curve
//! alone.
//!
//! Being in the list is not being fit for a national security system.
//! IronCrypto is not CMVP validated and is not an NSA-approved product, and
//! nothing here is endorsed by NSA: the advisory itself says it "shall not be
//! used for advertising or product endorsement purposes". The profile says
//! which algorithms a design built on CNSA 2.0 uses, so that code written
//! here chooses them.

use crate::query::get;
use crate::select::Intent;
use crate::types::{Entry, ImplStatus};

/// One algorithm a profile permits.
#[derive(Debug, Clone, Copy)]
pub struct Member {
    /// The registry identifier.
    pub id: &'static str,
    /// What the profile uses it for.
    pub role: &'static str,
    /// Anything the profile says about how.
    pub note: &'static str,
}

/// A named suite of algorithms.
#[derive(Debug, Clone, Copy)]
pub struct Profile {
    /// Stable identifier, e.g. `cnsa-2.0`.
    pub id: &'static str,
    /// The profile's name.
    pub name: &'static str,
    /// What it is and who sets it.
    pub summary: &'static str,
    /// Where the list was taken from, and when.
    pub source: &'static str,
    /// The algorithms it permits.
    pub members: &'static [Member],
    /// What the profile leaves out that a caller might expect, and why.
    pub exclusions: &'static str,
}

impl Profile {
    /// Whether the profile permits the algorithm with this registry id.
    #[must_use = "whether the algorithm is in the profile; discarding it enforces nothing"]
    pub fn permits(&self, id: &str) -> bool {
        self.members.iter().any(|m| m.id == id)
    }

    /// The profile's members as registry entries.
    pub fn entries(&self) -> impl Iterator<Item = (&'static Member, &'static Entry)> + '_ {
        self.members
            .iter()
            .filter_map(|m| get(m.id).map(|entry| (m, entry)))
    }

    /// The profile's algorithm for an intent that this build implements, if
    /// the profile names one.
    ///
    /// `None` is an answer: the profile does not cover that intent, and a
    /// caller under the profile should not reach for something else that
    /// happens to be approved.
    pub fn choose(&self, intent: Intent) -> Option<&'static Entry> {
        let id = match (self.id, intent) {
            ("cnsa-2.0", Intent::EncryptMessage) => "aes-256-gcm",
            ("cnsa-2.0", Intent::HashData) => "sha2-384",
            ("cnsa-2.0", Intent::AuthenticateMessage) => "hmac-sha2-384",
            ("cnsa-2.0", Intent::DeriveKey) => "hkdf-sha2-384",
            // Hybrids, never ML-KEM-1024 or ML-DSA-87 alone. Neither is in
            // an approved-only build, and then there is no answer: `None`,
            // not the lattice half.
            ("cnsa-2.0", Intent::AgreeKey) => "mlkem1024-p384",
            ("cnsa-2.0", Intent::EncryptToPublicKey) => "hpke-mlkem1024-p384",
            ("cnsa-2.0", Intent::SignData) => "mldsa87-ecdsa-p384-sha512",
            _ => return None,
        };
        get(id).filter(|e| self.permits(e.id) && e.status == ImplStatus::Available)
    }
}

/// The Commercial National Security Algorithm Suite 2.0, deployed hybrid.
pub const CNSA_2_0: Profile = Profile {
    id: "cnsa-2.0",
    name: "Commercial National Security Algorithm Suite 2.0",
    summary: "The algorithms NSA selects for protecting US national security systems against \
              an adversary with a quantum computer: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384 \
              or SHA-512, and the stateful hash-based signatures LMS and XMSS. Deployed here \
              hybrid: ML-KEM-1024 and ML-DSA-87 each paired with P-384 from CNSA 1.0, never \
              alone.",
    source: "NSA Cybersecurity Advisory PP-26-4956, Immediate Actions to Push Toward \
             Post-Quantum, December 2026, Ver 1.0, Appendix Tables I (CNSA 2.0) and II (CNSA \
             1.0), \
             https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF \
             (PDF SHA-256 5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a). \
             Consistent with draft-jenkins-cnsa2-pkix-profile-05 section 3 and \
             draft-becker-cnsa2-tls-profile-05 sections 3 and 4, both NSA-authored, read on \
             2026-10-08. NSA Press Release Article 4662430 (2026-12-02) says NSS owners and \
             operators \"must prioritize implementation of\" CNSA 2.0; the advisory, its \
             companion, was read \
             on 2026-12-03. NSA's FAQ is not a source here, and no transition date is recorded. \
             The advisory's disclaimer: it shall not be used for advertising or product \
             endorsement purposes.",
    members: &[
        Member {
            id: "mlkem1024-p384",
            role: "key establishment",
            note: "ML-KEM-1024 with ECDH on P-384, secure while either holds: what choose answers. \
                   Its combiner is SHA3-256, and Table I allows SHA-3 only for internal hardware \
                   functionality, so in TLS use SecP384r1MLKEM1024 (RFC 10024), whose secret \
                   enters HKDF-SHA-384; ic_rustls::cnsa2_provider offers it alone.",
        },
        Member {
            id: "hpke-mlkem1024-p384",
            role: "encryption to a public key",
            note: "HPKE's base mode with MLKEM1024-P384 (draft-ietf-hpke-pq-05), as \
                   ic_hpke::pq::Suite::CNSA only: HKDF-SHA384 and AES-256-GCM, never \
                   ChaCha20-Poly1305, AES-128-GCM or HKDF-SHA256. What choose answers. Its KEM \
                   is MLKEM1024-P384's, combiner and all: SHA3-256, which Table I allows only \
                   for internal hardware functionality, so where a TLS connection would serve, \
                   use SecP384r1MLKEM1024 there, and ask an assessor before a national security \
                   system relies on it.",
        },
        Member {
            id: "mldsa87-ecdsa-p384-sha512",
            role: "digital signature",
            note: "The composite of ML-DSA-87 and ECDSA P-384, both required: what choose \
                   answers. Where a protocol has no codepoint for it, sign with both separately \
                   and require both.",
        },
        Member {
            id: "ml-kem-1024",
            role: "key establishment, as the hybrid's post-quantum half",
            note: "Table I's key-establishment algorithm. Never alone: rule no-lattice-alone.",
        },
        Member {
            id: "ml-dsa-87",
            role: "digital signature, as the composite's post-quantum half",
            note: "Table I's signature algorithm, pure ML-DSA. Never alone: rule \
                   no-lattice-alone.",
        },
        Member {
            id: "ecdh-p384",
            role: "key establishment, as the hybrid's classical half",
            note: "Table II (CNSA 1.0). Only beside ML-KEM-1024, never alone.",
        },
        Member {
            id: "ecdsa-p384-sha384",
            role: "digital signature, as the composite's classical half",
            note: "Table II (CNSA 1.0). Alone only to authenticate TLS and SSH until a \
                   composite signature has a codepoint there, the advisory's interim use of \
                   CNSA 1.0; ic_rustls::cnsa2_provider verifies and signs with it alone for \
                   that reason.",
        },
        Member {
            id: "aes-256-gcm",
            role: "authenticated encryption",
            note: "AES with 256-bit keys; the TLS profile names GCM.",
        },
        Member {
            id: "aes-256",
            role: "block cipher",
            note: "The cipher itself, for the modes built on it.",
        },
        Member {
            id: "sha2-384",
            role: "hashing",
            note: "Preferred.",
        },
        Member {
            id: "sha2-512",
            role: "hashing",
            note: "The permitted alternative to SHA-384.",
        },
        Member {
            id: "hmac-sha2-384",
            role: "message authentication",
            note: "Not named by Table I; it is HMAC over the suite's preferred hash.",
        },
        Member {
            id: "hkdf-sha2-384",
            role: "key derivation",
            note: "The TLS profile requires SHA-384 for HKDF.",
        },
        Member {
            id: "hss-lms",
            role: "firmware and software signature verification",
            note: "Table I: all parameters approved, and LMS SHA-256/192 is recommended; \
                   ic_lms verifies it. Verification only here; signing belongs in hardware.",
        },
        Member {
            id: "xmss",
            role: "firmware and software signature verification",
            note: "Verification only here, XMSS and XMSS^MT; signing belongs in hardware.",
        },
    ],
    exclusions: "No lattice scheme alone: ML-KEM-1024 and ML-DSA-87 are members, and choose \
                 never answers with either. Nothing classical but P-384, and P-384 only as the \
                 classical half of a hybrid or, for ECDSA, to authenticate TLS and SSH: no RSA \
                 or Diffie-Hellman, though Table II allows them at 3072 bits, no other curve, no \
                 Ed25519 or X25519, and none of RFC 9180's HPKE suites, each of which \
                 establishes keys on a curve alone. Of the post-quantum HPKE suites only \
                 MLKEM1024-P384's with HKDF-SHA384 and AES-256-GCM: not ML-KEM-1024 alone, and \
                 not X-Wing. No ML-KEM or ML-DSA parameter set below the largest. No SHA-256 or \
                 SHA-3 as a general-purpose hash: Table I allows SHA3-384 and SHA3-512 for \
                 internal hardware functionality only, such as boot-up integrity checks, which \
                 is a device's to do, and LMS and XMSS use SHA-256 or SHAKE256 inside them, \
                 which is theirs to do. No ChaCha20-Poly1305. It names no password hash and no \
                 random bit generator, so the profile has no answer for those intents.",
};

/// Every profile.
pub const PROFILES: &[Profile] = &[CNSA_2_0];

/// Look a profile up by its identifier.
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id.eq_ignore_ascii_case(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::FipsStatus;

    /// Members that are a family of suites, each with the parts of the family
    /// the profile does not use: the registry entry is built on every AEAD
    /// the family offers, and the member is one suite of it.
    const SUITE_PARTS_OUTSIDE: &[(&str, &str, &[&str])] = &[(
        "hpke-mlkem1024-p384",
        "ic_hpke::pq::Suite::CNSA only",
        &["chacha20-poly1305"],
    )];

    /// A profile cannot name something the registry does not describe, and
    /// everything CNSA 2.0 names is a FIPS-approved algorithm -- or a hybrid
    /// built from approved algorithms, whose construction is not itself an
    /// approved scheme, or from members that are. A family of suites is held
    /// to that for the suite the member names: the parts it leaves out are
    /// outside the profile, and the member's note says which suite.
    #[test]
    fn every_member_is_a_registry_entry_and_approved() {
        use crate::types::Relation;
        let approved = |e: &Entry| {
            matches!(
                e.fips,
                FipsStatus::Approved | FipsStatus::AllowedAsComponent
            )
        };
        for p in PROFILES {
            assert_eq!(p.entries().count(), p.members.len(), "{}", p.id);
            for (m, e) in p.entries() {
                assert!(!m.role.is_empty() && !m.note.is_empty(), "{}", m.id);
                if approved(e) {
                    continue;
                }
                let outside: &[&str] = match SUITE_PARTS_OUTSIDE.iter().find(|s| s.0 == e.id) {
                    Some((_, suite, parts)) => {
                        assert!(m.note.contains(suite), "{}'s note names no suite", m.id);
                        for part in *parts {
                            assert!(!p.permits(part), "{part} is in {}", p.id);
                        }
                        parts
                    }
                    None => &[],
                };
                let parts: std::vec::Vec<_> = e
                    .edges
                    .iter()
                    .filter(|edge| matches!(edge.relation, Relation::BuiltOn | Relation::Combines))
                    .filter(|edge| !outside.contains(&edge.target))
                    .map(|edge| get(edge.target).expect("an edge to a registry entry"))
                    .collect();
                // A part that is a member is held to this test in its own turn.
                assert!(
                    parts.len() >= 2 && parts.iter().all(|c| approved(c) || p.permits(c.id)),
                    "{} is in {} and is neither approved nor built from approved parts",
                    e.id,
                    p.id
                );
            }
        }
        // Each family listed is a member, so the list cannot go stale.
        for (id, _, _) in SUITE_PARTS_OUTSIDE {
            assert!(CNSA_2_0.permits(id), "{id}");
        }
    }

    /// The suite as the advisory states it, with P-384 for the hybrids'
    /// classical halves: these and no others of their kind.
    #[test]
    fn cnsa_2_0_permits_what_it_names_and_nothing_classical_but_p384() {
        let p = profile("CNSA-2.0").unwrap();
        for id in [
            "ml-kem-1024",
            "ml-dsa-87",
            "mlkem1024-p384",
            "hpke-mlkem1024-p384",
            "mldsa87-ecdsa-p384-sha512",
            "ecdh-p384",
            "ecdsa-p384-sha384",
            "aes-256-gcm",
            "sha2-384",
            "sha2-512",
            "hss-lms",
            "xmss",
        ] {
            assert!(p.permits(id), "{id}");
        }
        for id in [
            "ml-kem-768",
            "ml-dsa-65",
            "x-wing",
            "mldsa87-ed448-shake256",
            "ecdsa-p256-sha256",
            "ecdh-p256",
            "ecdsa-p521-sha512",
            "rsa-pss-sha384",
            "rsa-pkcs1-sha384",
            "ed25519",
            "x25519",
            "aes-128-gcm",
            "sha2-256",
            "sha3-384",
            "sha3-512",
            "chacha20-poly1305",
            "hpke-x25519-sha256",
            "hpke-p256-sha256",
            "hpke-p384-sha384",
            // HPKE with ML-KEM-1024 alone (no-lattice-alone), and with X-Wing,
            // at category 3 on X25519.
            "hpke-ml-kem-1024",
            "hpke-x-wing",
        ] {
            assert!(!p.permits(id), "{id} must not be in CNSA 2.0");
        }
    }

    /// HPKE with MLKEM1024-P384 is a member on exactly the footing of its
    /// KEM: it carries the same serious constraint on the SHA3-256 combiner,
    /// and its note says to prefer the TLS group and to ask an assessor.
    #[test]
    fn hpke_with_mlkem1024_p384_is_a_member_on_its_kems_footing() {
        use crate::types::Severity;
        let p = &CNSA_2_0;
        let combiner = |id: &str| {
            *get(id)
                .unwrap()
                .constraints
                .iter()
                .find(|c| c.id == "sha3-combiner-under-cnsa-2.0")
                .unwrap_or_else(|| panic!("{id} lacks the combiner constraint"))
        };
        let (kem, hpke) = (combiner("mlkem1024-p384"), combiner("hpke-mlkem1024-p384"));
        assert_eq!(hpke.severity, Severity::Serious);
        assert_eq!(
            (hpke.requirement, hpke.consequence, hpke.severity),
            (kem.requirement, kem.consequence, kem.severity)
        );
        let member = p
            .members
            .iter()
            .find(|m| m.id == "hpke-mlkem1024-p384")
            .unwrap();
        for words in [
            "Suite::CNSA",
            "SecP384r1MLKEM1024",
            "assessor",
            "internal hardware functionality",
        ] {
            assert!(member.note.contains(words), "{words}: {}", member.note);
        }
        // Only the suite's own KDF and AEAD are members.
        assert!(p.permits("hkdf-sha2-384") && p.permits("aes-256-gcm"));
    }

    #[test]
    fn choose_answers_from_the_suite_or_not_at_all() {
        let p = &CNSA_2_0;
        let chosen = |i| p.choose(i).map(|e| e.id);
        assert_eq!(chosen(Intent::EncryptMessage), Some("aes-256-gcm"));
        assert_eq!(chosen(Intent::HashData), Some("sha2-384"));
        assert_eq!(chosen(Intent::AuthenticateMessage), Some("hmac-sha2-384"));
        assert_eq!(chosen(Intent::DeriveKey), Some("hkdf-sha2-384"));
        if cfg!(ic_approved_only) {
            // Neither hybrid is in that build, and the lattice half alone
            // is not offered in its place.
            assert_eq!(chosen(Intent::AgreeKey), None);
            assert_eq!(chosen(Intent::EncryptToPublicKey), None);
            assert_eq!(chosen(Intent::SignData), None);
        } else {
            assert_eq!(chosen(Intent::AgreeKey), Some("mlkem1024-p384"));
            assert_eq!(
                chosen(Intent::EncryptToPublicKey),
                Some("hpke-mlkem1024-p384")
            );
            assert_eq!(chosen(Intent::SignData), Some("mldsa87-ecdsa-p384-sha512"));
        }
        // The suite names neither, so the profile does not answer.
        assert_eq!(chosen(Intent::HashPassword), None);
        assert_eq!(chosen(Intent::GenerateRandom), None);
    }

    /// Rule `no-lattice-alone`: whatever the intent, the profile never answers
    /// with ML-KEM or ML-DSA alone, though both are members.
    #[test]
    fn a_lattice_member_is_never_the_choice() {
        let p = &CNSA_2_0;
        assert!(p.permits("ml-kem-1024") && p.permits("ml-dsa-87"));
        for &intent in Intent::ALL {
            if let Some(e) = p.choose(intent) {
                assert!(
                    !e.id.starts_with("ml-kem")
                        && !e.id.starts_with("ml-dsa")
                        && e.id != "hpke-ml-kem-1024",
                    "{intent:?} chose {} alone",
                    e.id
                );
            }
        }
    }

    /// The source is the advisory, read: its number and its address, the
    /// recommendation for LMS, and SHA-3 confined to hardware.
    #[test]
    fn the_profile_cites_the_advisory_it_was_read_from() {
        let p = &CNSA_2_0;
        assert!(p.source.contains("PP-26-4956"));
        assert!(p.source.contains(
            "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF"
        ));
        for text in [p.summary, p.source, p.exclusions] {
            assert!(!text.contains("not read") && !text.contains("not been read"));
        }
        let lms = p.members.iter().find(|m| m.id == "hss-lms").unwrap();
        assert!(lms.note.contains("LMS SHA-256/192 is recommended"));
        assert!(p
            .exclusions
            .contains("internal hardware functionality only"));
    }

    /// The claim this module must never make.
    #[test]
    fn the_profile_does_not_claim_fitness() {
        for p in PROFILES {
            for text in [p.summary, p.source, p.exclusions] {
                let lower = text.to_ascii_lowercase();
                assert!(
                    !lower.contains("validated") || lower.contains("not"),
                    "{}",
                    p.id
                );
                assert!(!lower.contains("nsa-approved product"), "{}", p.id);
            }
        }
    }
}
