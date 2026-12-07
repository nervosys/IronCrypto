//! The rules that hold for every algorithm, as data.
//!
//! The registry's constraints belong to entries: GCM's nonce rule is on GCM.
//! These are the rules that hold whichever entry is chosen, and that an agent
//! writing code against this library needs before it writes the first call.
//!
//! They lived in the repository's `AGENTS.md`, which is not in any published
//! package, so an agent that found this library on crates.io never saw them.
//! Here they ship with every build: the MCP server sends them when a client
//! connects, `ic rules` prints them, and the `ironcrypto` documentation lists
//! them. A test in `ironcrypto` fails if `AGENTS.md` or that documentation
//! drifts from this list.

use crate::types::Severity;

/// A rule that holds whichever algorithm is chosen.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// Stable identifier.
    pub id: &'static str,
    /// The rule, as one imperative sentence.
    pub rule: &'static str,
    /// What breaks if it is not followed.
    pub why: &'static str,
    /// What to call instead, by Rust path, CLI command or MCP tool.
    pub instead: &'static str,
    /// How much it matters, on the registry's scale.
    pub severity: Severity,
}

/// Every rule, most severe first.
pub const RULES: &[Rule] = &[
    Rule {
        id: "no-nonce-reuse",
        rule: "Never reuse a (key, nonce) pair.",
        why: "Under GCM a repeated nonce leaks the authentication subkey and allows forgery; \
              under ChaCha20-Poly1305 it XORs the two plaintexts.",
        instead: "ic_cipher::Sealer chooses each nonce and ic_cipher::Opener refuses replays. \
                  For datagrams, which arrive reordered, open with \
                  ic_cipher::WindowedOpener, which accepts each counter once within an \
                  RFC 4303 anti-replay window; keep one per key, and keep the previous \
                  key's opener through a rekey's grace period. The rule is per (key, \
                  nonce): counters restarting at zero under a fresh key are correct. \
                  For a store that can be restored from a backup or cloned, use \
                  ic_cipher::Sealer::derive: a fresh salt gives each opening of the store its \
                  own key, so a restored copy cannot repeat a nonce. \
                  Through MCP, omit crypto_seal's nonce and one is drawn; a nonce you pass \
                  is refused unless you also set protocol_nonce: true, for a protocol that \
                  dictates it.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-unauthenticated-mode",
        rule: "Never use an unauthenticated mode alone.",
        why: "CBC and CTR ciphertexts are malleable and expose padding and chosen-ciphertext \
              oracles.",
        instead: "An AEAD: ic_cipher::Aes256Gcm through ic_cipher::Sealer.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-tag-equality",
        rule: "Never compare tags or MACs with ==.",
        why: "An early-exit comparison reveals how many leading bytes matched, which lets a \
              forger find a valid tag a byte at a time.",
        instead: "ic_core::ct::verify, or the Mac and Aead verify and open methods.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-plain-password-hash",
        rule: "Never hash a password with a plain hash.",
        why: "A fast hash lets an attacker who has the hash try billions of guesses per second.",
        instead: "ic_kdf::pbkdf2 with at least 600000 iterations and 16 bytes of fresh salt, \
                  or Argon2id.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-literal-key",
        rule: "Never write a key into the code.",
        why: "A key in source is in every copy of the source, its history and its binaries, and \
              is the same for every deployment.",
        instead: "A key from a key exchange and a KDF, from ic_drbg::Rng::from_os(), or loaded \
                  from a secret store at run time.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-lattice-alone",
        rule: "Never deploy ML-KEM or ML-DSA alone.",
        why: "Lattice cryptanalysis is young: a quantum algorithm of 2026 already solves \
              Module-LWE at large ring degrees, though not at the standards' own. A hybrid \
              stays secure while either half does, so a break of Module-LWE leaves the \
              classical half's security standing; a lattice scheme alone bets everything on \
              the newer assumption.",
        instead: "ic_hpke::mlkem1024_p384 (ML-KEM-1024 with ECDH on P-384, category 5) or \
                  ic_hpke::xwing (X-Wing, ML-KEM-768 with X25519, smaller) for key agreement; \
                  ic_sig::composite (ML-DSA with Ed25519 or Ed448, both required) for \
                  signatures, or ic_slhdsa, which rests on hash functions alone. Under FIPS, \
                  run ECDH on P-256 or P-384 beside ML-KEM and derive the key from both, and \
                  sign with ECDSA beside ML-DSA and require both.",
        severity: Severity::Critical,
    },
    Rule {
        id: "no-raw-os-bytes",
        rule: "Never use raw OS bytes as key material.",
        why: "OS entropy is the input to an approved DRBG, not a replacement for one; reading \
              it directly skips the SP 800-90A generator and the self-tests that guard it.",
        instead: "ic_drbg::Rng::from_os(), or crypto_random through MCP.",
        severity: Severity::Serious,
    },
    Rule {
        id: "no-raw-shared-secret",
        rule: "Never use a raw X25519 or ECDH shared secret as a key.",
        why: "The shared secret is not uniformly random and is not bound to who agreed it.",
        instead: "HKDF over the shared secret, with both public keys in info; or ic_hpke, which \
                  does this.",
        severity: Severity::Serious,
    },
    Rule {
        id: "wrap-secrets",
        rule: "Wrap secrets in Zeroizing.",
        why: "A key left in freed memory outlives its use and can be read back from a crash \
              dump, swap or a later allocation.",
        instead: "ic_core::Zeroizing around keys, derived keys and shared secrets.",
        severity: Severity::Advisory,
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_every_field_is_filled() {
        for (i, r) in RULES.iter().enumerate() {
            assert!(
                !r.rule.is_empty() && !r.why.is_empty() && !r.instead.is_empty(),
                "{}",
                r.id
            );
            assert!(
                RULES[..i].iter().all(|o| o.id != r.id),
                "duplicate {}",
                r.id
            );
        }
    }

    #[test]
    fn prose_has_no_whitespace_runs() {
        // A string continued without its trailing backslash keeps the next
        // line's indentation, and the rule then prints with a gap in it.
        for r in RULES {
            for text in [r.rule, r.why, r.instead] {
                assert!(!text.contains("  "), "{}: {text:?}", r.id);
            }
        }
    }

    #[test]
    fn most_severe_first() {
        let rank = |s: Severity| match s {
            Severity::Critical => 0,
            Severity::Serious => 1,
            Severity::Advisory => 2,
        };
        assert!(RULES
            .windows(2)
            .all(|w| rank(w[0].severity) <= rank(w[1].severity)));
    }
}
